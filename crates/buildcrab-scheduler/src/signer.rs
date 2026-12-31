//! Publisher signing over the canonical publish index.
//!
//! Concrete custody is the keyring module: an algorithm-agile key file
//! judged by permission before it is read, plus a public keyring
//! with rotation and revocation. The [`Signer`]/[`Verifier`] traits
//! remain the seam for external custody services; either way only
//! deterministic payload bytes cross it, and this module fixes what
//! is signed, how the record serializes, and when a signature
//! counts as valid.
//!
//! Validity is judged at signing time. A signature is valid when
//! `signed_at` falls inside the key's validity window; the key
//! expiring later does not invalidate it, so verification takes no
//! current-time input at all. `signed_at`, the key id, and the
//! algorithm are part of the signed payload, so a third party
//! cannot alter them or transplant a record to another key. The
//! binding does not prove when signing happened: the key holder
//! can sign a payload claiming any `signed_at` inside the window
//! at any later time. Revocation is judged by the keyring against the claimed
//! signing time. Trusted timestamping and freshness/rollback
//! checks are consumer policy.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{PublishSet, SchedulerError, validate_name};

/// First line of the signed payload and of the serialized record.
/// A format change gets a new header, never a silent reinterpretation.
const RECORD_HEADER: &str = "buildcrab-publish-signature-v1";

/// Canonical signing-algorithm family, the unit target policy
/// judges. External custody reports a free-form algorithm
/// name; the family is derived from that name by
/// [`SigningAlgorithmFamily::from_algorithm_name`] and judged
/// at the stricter of the derived family and any family the
/// signer or verifier declares explicitly through
/// [`Signer::algorithm_family`] / [`Verifier::algorithm_family`].
/// A digest or size suffix (`openpgp-rsa-sha256`, `rsa2048`)
/// never changes the family, so the same algorithm spelled
/// two ways gets the same target decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningAlgorithmFamily {
    /// Legacy OpenPGP RSA, in any spelling carrying the RSA
    /// family marker.
    LegacyRsa,
    /// Legacy OpenPGP DSA, in any spelling carrying the DSA
    /// family marker. ECDSA, EdDSA, ML-DSA, SLH-DSA, and
    /// FN-DSA are not this family.
    LegacyDsa,
    /// Everything else: modern algorithms, including names
    /// that merely contain the legacy letters (`ecdsa-p256`,
    /// `ml-dsa-65+ed25519`).
    Modern,
}

impl SigningAlgorithmFamily {
    /// Derive the canonical family from a reported algorithm
    /// name. Judged per name segment (split on
    /// non-alphanumerics): a segment carrying the `rsa` or
    /// `dsa` marker anywhere — alone, glued to a digest or
    /// size (`rsa2048`, `rsasha256`), behind an `openpgp`
    /// prefix, or inside a composite spelling
    /// (`sha256withrsaandmgf1`) — names that legacy family.
    /// The modern families whose names contain the DSA marker
    /// are exempt and never match it. One set of family
    /// markers (`ec`, `ed`, `ml`, `slh`, `fn`) derives every
    /// exempt spelling, so the forms cannot drift apart: the
    /// glued form (`ecdsa`, `mldsa`), the segmented form
    /// (`ml-dsa`, `slh_dsa`, `fn.dsa`), the pre-hash form
    /// (`hashml-dsa`), and the digest form
    /// (`sha256withml-dsa`, `shake256withslh-dsa`). A
    /// separator inside the digest (`sha-256withml-dsa`,
    /// `sha3_256withslh-dsa`) rejoins before judging, so
    /// segmentation never changes the family. The digest
    /// form is bound to a digest name: a marker behind any
    /// other prefix (`xwithml-dsa`, `xwithmldsa`,
    /// `xml-dsa`) is not exempt. Judgement is fail-closed:
    /// an unrecognised name carrying a legacy marker is
    /// legacy.
    pub fn from_algorithm_name(algorithm: &str) -> Self {
        /// Prefixes of the modern DSA families, the single
        /// source every exempt spelling derives from.
        const MODERN_DSA_MARKERS: [&str; 5] = ["ec", "ed", "ml", "slh", "fn"];

        // A digest name in glued form: `sha256`, `sha3256`
        // (segmented `sha3_256` rejoined), `shake256`.
        fn is_digest_name(name: &str) -> bool {
            ["sha", "shake"].iter().any(|prefix| {
                name.strip_prefix(prefix).is_some_and(|digits| {
                    !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit())
                })
            })
        }

        // True when the `dsa` in `segments[index]` belongs to
        // a modern family: glued behind a marker in the same
        // segment, or segmented behind a marker ending the
        // previous segment. Either way a `with` between the
        // digest and the marker must be preceded by a digest
        // name, rejoined across any separators inside it.
        fn is_modern_dsa(segments: &[&str], index: usize, segment: &str) -> bool {
            // The digest may carry the same `openpgp` prefix
            // a legacy segment may (`openpgp-sha-256withml-dsa`).
            let joined_is_digest =
                |joined: String| is_digest_name(joined.strip_prefix("openpgp").unwrap_or(&joined));
            MODERN_DSA_MARKERS.iter().any(|marker| {
                // Glued form: the marker and `dsa` share the
                // segment (`mldsa`, `sha256withmldsa`,
                // `256withmldsa` behind a segmented digest).
                if let Some(prefix) = segment
                    .find(&format!("{marker}dsa"))
                    .map(|at| &segment[..at])
                {
                    return match prefix.strip_suffix("with") {
                        Some(digest) => {
                            joined_is_digest(format!("{}{digest}", segments[..index].concat()))
                        }
                        None => true,
                    };
                }
                // Segmented form: `dsa` starts this segment
                // and the marker ends the previous one
                // (`ml-dsa`, `hashml-dsa`, `256withml-dsa`
                // behind a segmented digest).
                if !segment.starts_with("dsa") || index == 0 {
                    return false;
                }
                let previous = segments[index - 1];
                let previous = previous.strip_prefix("openpgp").unwrap_or(previous);
                let Some(prefix) = previous.strip_suffix(marker) else {
                    return false;
                };
                if prefix.is_empty() || prefix == "hash" {
                    return true;
                }
                match prefix.strip_suffix("with") {
                    Some(digest) => {
                        joined_is_digest(format!("{}{digest}", segments[..index - 1].concat()))
                    }
                    None => false,
                }
            })
        }

        let lowered = algorithm.to_ascii_lowercase();
        let segments: Vec<&str> = lowered
            .split(|c: char| !c.is_ascii_alphanumeric())
            .filter(|segment| !segment.is_empty())
            .collect();
        for (index, segment) in segments.iter().enumerate() {
            let segment = segment.strip_prefix("openpgp").unwrap_or(segment);
            if segment.contains("rsa") {
                return SigningAlgorithmFamily::LegacyRsa;
            }
            if segment.is_empty() || is_modern_dsa(&segments, index, segment) {
                continue;
            }
            if segment.contains("dsa") {
                return SigningAlgorithmFamily::LegacyDsa;
            }
        }
        SigningAlgorithmFamily::Modern
    }

    /// True for the legacy families target policy restricts.
    pub fn is_legacy(self) -> bool {
        !matches!(self, SigningAlgorithmFamily::Modern)
    }

    /// The stricter of a declared family and the family the
    /// reported name derives: declaring `Modern` cannot
    /// launder a name that spells a legacy family, and
    /// declaring legacy restricts a modern-sounding name.
    fn effective(declared: Self, algorithm: &str) -> Self {
        let derived = Self::from_algorithm_name(algorithm);
        if derived.is_legacy() {
            derived
        } else {
            declared
        }
    }
}

/// Baked-in algorithm policy: which algorithms may sign or
/// verify a publish target, judged from the target identity the
/// signed index itself binds (`project`/`repository`).
///
/// Modern algorithms are allowed everywhere. Legacy OpenPGP
/// RSA/DSA is allowed only for a target that names itself an
/// old-distro or PTF target — SLE/SLES 11 or 12, Leap 15, or a
/// PTF project/repository — because those are the targets whose
/// installed keyring cannot be changed and which must be signed
/// in the format they already trust. Every other target is
/// modern by default and refuses legacy signing and legacy
/// verification alike, so a legacy signature can never be
/// downgraded onto Factory, Tumbleweed, Leap 16, SLE 16, or an
/// unnamed target; a target naming both a modern and a legacy
/// marker is refused as modern. There is no configuration knob:
/// widening this list is a code change with review, never an
/// operator setting.
pub fn algorithm_allowed_for_publish_target(
    algorithm: &str,
    project: &str,
    repository: &str,
) -> bool {
    algorithm_family_allowed_for_publish_target(
        SigningAlgorithmFamily::from_algorithm_name(algorithm),
        project,
        repository,
    )
}

/// [`algorithm_allowed_for_publish_target`] judged on the
/// canonical family directly, for a signer or verifier that
/// declares its family explicitly.
pub fn algorithm_family_allowed_for_publish_target(
    family: SigningAlgorithmFamily,
    project: &str,
    repository: &str,
) -> bool {
    if !family.is_legacy() {
        return true;
    }
    let tokens: Vec<String> = format!("{project} {repository}")
        .to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|token| !token.is_empty())
        .map(str::to_owned)
        .collect();
    let has = |token: &str| tokens.iter().any(|held| held == token);
    let pair = |first: &str, second: &str| {
        tokens
            .windows(2)
            .any(|window| window[0] == first && window[1] == second)
    };
    // Glued spellings (Factory2024, SLES16SP1, Leap160) name
    // the same modern targets as separated ones; judge prefixes
    // so spelling cannot flip the mixed-target refusal.
    let glued = |prefix: &str| tokens.iter().any(|token| token.starts_with(prefix));
    let contains = |marker: &str| tokens.iter().any(|token| token.contains(marker));
    let modern = contains("factory")
        || contains("tumbleweed")
        || contains("slowroll")
        || contains("leap16")
        || pair("leap", "16")
        || contains("sle16")
        || contains("sles16")
        || pair("sle", "16")
        || pair("sles", "16");
    if modern {
        return false;
    }
    // Legacy glue must not swallow a longer version number:
    // SLES12SP5 is SLE 12, SLE120 is not.
    let legacy_glued = |prefix: &str| {
        tokens.iter().any(|token| {
            token
                .strip_prefix(prefix)
                .is_some_and(|rest| !rest.starts_with(|c: char| c.is_ascii_digit()))
        })
    };
    has("ptf")
        || has("ptfs")
        || legacy_glued("sle11")
        || legacy_glued("sle12")
        || legacy_glued("sles11")
        || legacy_glued("sles12")
        || pair("sle", "11")
        || pair("sle", "12")
        || pair("sles", "11")
        || pair("sles", "12")
        || glued("leap15")
        || pair("leap", "15")
}

fn judge_algorithm_policy(
    declared: SigningAlgorithmFamily,
    algorithm: &str,
    set: &PublishSet,
) -> Result<(), SigningError> {
    let family = SigningAlgorithmFamily::effective(declared, algorithm);
    if algorithm_family_allowed_for_publish_target(family, &set.project, &set.repository) {
        Ok(())
    } else {
        Err(SigningError::LegacyAlgorithmRefused {
            algorithm: algorithm.to_owned(),
            project: set.project.clone(),
            repository: set.repository.clone(),
        })
    }
}

/// Inclusive validity window of a signing key, in Unix seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyValidity {
    /// Earliest signing time the key counts as valid, inclusive.
    pub not_before: i64,
    /// Latest signing time the key counts as valid, inclusive.
    pub not_after: i64,
}

impl KeyValidity {
    fn validate(&self) -> Result<(), SigningError> {
        if self.not_before > self.not_after {
            return Err(SigningError::InvalidValidityWindow {
                not_before: self.not_before,
                not_after: self.not_after,
            });
        }
        Ok(())
    }

    /// True when `signed_at` falls inside the window, bounds included.
    pub fn contains(&self, signed_at: i64) -> bool {
        self.not_before <= signed_at && signed_at <= self.not_after
    }

    fn judge(&self, signed_at: i64) -> Result<(), SigningError> {
        self.validate()?;
        if self.contains(signed_at) {
            Ok(())
        } else {
            Err(SigningError::KeyNotValidAtSigning {
                signed_at,
                not_before: self.not_before,
                not_after: self.not_after,
            })
        }
    }
}

/// A signing key held outside the core. Implementations own custody
/// of the private key; the core passes only payload bytes in and
/// takes signature bytes back.
pub trait Signer {
    /// Opaque key identifier recorded in the signature record.
    fn key_id(&self) -> &str;
    /// Algorithm name recorded in the signature record. The
    /// name is free-form, but target policy judges its
    /// canonical family, so a legacy family spelled with a
    /// digest suffix is still legacy.
    fn algorithm(&self) -> &str;
    /// Canonical family target policy judges. Defaults to the
    /// family derived from [`Signer::algorithm`]; override to
    /// declare the family explicitly when the reported name
    /// does not spell it. Declaring `Modern` never overrides
    /// a name that spells a legacy family.
    fn algorithm_family(&self) -> SigningAlgorithmFamily {
        SigningAlgorithmFamily::from_algorithm_name(self.algorithm())
    }
    /// Validity window judged against the signing time.
    fn validity(&self) -> KeyValidity;
    /// Public key material as lowercase hex, in the encoding the
    /// signer's algorithm defines, when the signer exposes it.
    /// The keyring's current-key signing binds the offered signer
    /// against its entry by this material and refuses a signer
    /// that exposes none; plain [`sign_publish_set`] does not
    /// consult it.
    fn public_key_hex(&self) -> Option<String> {
        None
    }
    /// Sign the payload bytes. The error string is the signer's own
    /// failure report (custody service down, key locked, …).
    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, String>;
}

/// The verification side of a signing key: public material and the
/// same validity window, so a consumer can judge a record without
/// holding any private key.
pub trait Verifier {
    /// Opaque key identifier; must match the record's.
    fn key_id(&self) -> &str;
    /// Algorithm name; must match the record's.
    fn algorithm(&self) -> &str;
    /// Canonical family target policy judges, as on
    /// [`Signer::algorithm_family`].
    fn algorithm_family(&self) -> SigningAlgorithmFamily {
        SigningAlgorithmFamily::from_algorithm_name(self.algorithm())
    }
    /// Validity window judged against the record's signing time.
    fn validity(&self) -> KeyValidity;
    /// True when `signature` is this key's signature over `payload`.
    /// A malformed signature is false, never a panic or a pass.
    fn verify(&self, payload: &[u8], signature: &[u8]) -> bool;
    /// Verify judging key expiry/revocation at `signed_at`, for
    /// verifiers whose material carries its own expiry. The
    /// default judges as [`Verifier::verify`] does.
    fn verify_at(&self, payload: &[u8], signature: &[u8], _signed_at: i64) -> bool {
        self.verify(payload, signature)
    }
}

/// One signature over one publish set's canonical index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureRecord {
    /// Key that produced the signature, opaque to the core.
    pub key_id: String,
    /// Signature algorithm name; target policy judges its
    /// canonical family.
    pub algorithm: String,
    /// Signing time, Unix seconds. Judged against the key validity
    /// window; part of the signed payload.
    pub signed_at: i64,
    /// Lowercase hex SHA-256 of the publish set's canonical index.
    pub index_sha256: String,
    /// Lowercase hex signature over the signing payload.
    pub signature: String,
}

impl SignatureRecord {
    /// Check every field's shape; does not judge the signature.
    pub fn validate(&self) -> Result<(), SigningError> {
        validate_name("key_id", &self.key_id)?;
        validate_name("algorithm", &self.algorithm)?;
        if !is_lower_hex(&self.index_sha256, Some(64)) {
            return Err(SchedulerError::InvalidField {
                field: "index_sha256",
                reason: "must be 64 lowercase hex characters",
            }
            .into());
        }
        if self.signature.is_empty() || !is_lower_hex(&self.signature, None) {
            return Err(SchedulerError::InvalidField {
                field: "signature",
                reason: "must be non-empty lowercase hex of even length",
            }
            .into());
        }
        Ok(())
    }

    /// Deterministic text form: header line, then one
    /// `field=value` line per field in declaration order, each line
    /// newline-terminated. The same record always serializes to the
    /// same bytes.
    pub fn to_canonical_text(&self) -> Result<String, SigningError> {
        self.validate()?;
        Ok(format!(
            "{}signature={}\n",
            signing_payload(
                &self.key_id,
                &self.algorithm,
                self.signed_at,
                &self.index_sha256
            ),
            self.signature
        ))
    }

    /// Parse the canonical text form. Anything that is not exactly
    /// what [`SignatureRecord::to_canonical_text`] emits — reordered
    /// or extra lines or non-canonical numbers — is refused rather
    /// than normalized as [`SigningError::MalformedRecord`]. A
    /// field that breaks its shape rule (uppercase hex, an invalid
    /// name) keeps its typed [`SignatureRecord::validate`] error,
    /// so the operator corrects the field that is actually wrong.
    pub fn from_canonical_text(text: &str) -> Result<Self, SigningError> {
        let malformed = |reason| SigningError::MalformedRecord(reason);
        let mut lines = text.split_inclusive('\n');
        let mut next = |reason: &'static str| -> Result<&str, SigningError> {
            lines
                .next()
                .and_then(|line| line.strip_suffix('\n'))
                .ok_or_else(|| malformed(reason))
        };
        if next("missing header line")? != RECORD_HEADER {
            return Err(malformed("unknown header line"));
        }
        let field = |line: &str, name: &str| -> Result<String, SigningError> {
            line.strip_prefix(name)
                .and_then(|rest| rest.strip_prefix('='))
                .map(str::to_owned)
                .ok_or_else(|| malformed("field line out of order or missing"))
        };
        let key_id = field(next("missing key_id line")?, "key_id")?;
        let algorithm = field(next("missing algorithm line")?, "algorithm")?;
        let signed_at = field(next("missing signed_at line")?, "signed_at")?
            .parse::<i64>()
            .map_err(|_| malformed("signed_at is not an integer"))?;
        let index_sha256 = field(next("missing index_sha256 line")?, "index_sha256")?;
        let signature = field(next("missing signature line")?, "signature")?;
        if lines.next().is_some() {
            return Err(malformed("extra content after the signature line"));
        }
        let record = SignatureRecord {
            key_id,
            algorithm,
            signed_at,
            index_sha256,
            signature,
        };
        record.validate()?;
        // Exactness: the input must be byte-identical to the
        // canonical serialization of the parsed record.
        let canonical = record.to_canonical_text()?;
        if canonical != text {
            return Err(malformed("not in canonical form"));
        }
        Ok(record)
    }
}

/// Lowercase hex SHA-256 of the publish set's canonical index: the
/// digest a signature record binds.
pub fn publish_index_digest(set: &PublishSet) -> Result<String, SigningError> {
    let index = set.canonical_index()?;
    Ok(Sha256::digest(index.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect())
}

/// Sign a publish set at `signed_at`. Refused when the signing time
/// falls outside the signer's validity window: an expired or
/// not-yet-valid key produces no record.
pub fn sign_publish_set<S: Signer + ?Sized>(
    signer: &S,
    set: &PublishSet,
    signed_at: i64,
) -> Result<SignatureRecord, SigningError> {
    validate_name("key_id", signer.key_id())?;
    validate_name("algorithm", signer.algorithm())?;
    judge_algorithm_policy(signer.algorithm_family(), signer.algorithm(), set)?;
    signer.validity().judge(signed_at)?;
    let index_sha256 = publish_index_digest(set)?;
    let payload = signing_payload(
        signer.key_id(),
        signer.algorithm(),
        signed_at,
        &index_sha256,
    );
    let signature = signer
        .sign(payload.as_bytes())
        .map_err(SigningError::SignerFailed)?;
    if signature.is_empty() {
        return Err(SigningError::EmptySignature);
    }
    Ok(SignatureRecord {
        key_id: signer.key_id().to_owned(),
        algorithm: signer.algorithm().to_owned(),
        signed_at,
        index_sha256,
        signature: signature.iter().map(|byte| format!("{byte:02x}")).collect(),
    })
}

/// Verify a signature record against a publish set. Every mismatch
/// refuses: a different key or algorithm than the record names, a
/// signing time outside the key's validity window, an index digest
/// that is not this set's, or a signature that does not verify.
/// The key having expired since signing is not a mismatch and is
/// never consulted.
pub fn verify_publish_set<V: Verifier + ?Sized>(
    verifier: &V,
    set: &PublishSet,
    record: &SignatureRecord,
) -> Result<(), SigningError> {
    record.validate()?;
    // The record's own family is judged first: a legacy record
    // transplanted onto a modern target refuses as legacy even
    // when the verifier would also mismatch it. The verifier's
    // declared family is judged after the identity checks, so
    // a verifier naming a different algorithm reports the
    // mismatch rather than a policy refusal about a record it
    // does not claim.
    judge_algorithm_policy(
        SigningAlgorithmFamily::from_algorithm_name(&record.algorithm),
        &record.algorithm,
        set,
    )?;
    if verifier.key_id() != record.key_id {
        return Err(SigningError::KeyMismatch {
            record_key_id: record.key_id.clone(),
            verifier_key_id: verifier.key_id().to_owned(),
        });
    }
    if verifier.algorithm() != record.algorithm {
        return Err(SigningError::AlgorithmMismatch {
            record_algorithm: record.algorithm.clone(),
            verifier_algorithm: verifier.algorithm().to_owned(),
        });
    }
    judge_algorithm_policy(verifier.algorithm_family(), &record.algorithm, set)?;
    verifier.validity().judge(record.signed_at)?;
    let index_digest = publish_index_digest(set)?;
    if index_digest != record.index_sha256 {
        return Err(SigningError::IndexDigestMismatch {
            record_digest: record.index_sha256.clone(),
            index_digest,
        });
    }
    let payload = signing_payload(
        &record.key_id,
        &record.algorithm,
        record.signed_at,
        &record.index_sha256,
    );
    // Field validation above already proved the encoding; a decode
    // failure here is still a refusal, never a panic.
    let Some(signature) = decode_hex(&record.signature) else {
        return Err(SigningError::SignatureInvalid);
    };
    if verifier.verify_at(payload.as_bytes(), &signature, record.signed_at) {
        Ok(())
    } else {
        Err(SigningError::SignatureInvalid)
    }
}

/// The exact bytes a signer signs: header, key id, algorithm,
/// signing time, and index digest, one per line. Binding the
/// signing time and key identity into the payload is what makes
/// the validity-at-signing judgement unforgeable after the fact.
fn signing_payload(key_id: &str, algorithm: &str, signed_at: i64, index_sha256: &str) -> String {
    format!(
        "{RECORD_HEADER}\nkey_id={key_id}\nalgorithm={algorithm}\nsigned_at={signed_at}\nindex_sha256={index_sha256}\n"
    )
}

fn is_lower_hex(value: &str, exact_len: Option<usize>) -> bool {
    exact_len.is_none_or(|len| value.len() == len)
        && value.len().is_multiple_of(2)
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn decode_hex(value: &str) -> Option<Vec<u8>> {
    if !is_lower_hex(value, None) {
        return None;
    }
    let nibble = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    value
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| Some((nibble(pair[0])? << 4) | nibble(pair[1])?))
        .collect()
}

/// Why signing or verification refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SigningError {
    /// A publish set or record field is malformed.
    Invalid(SchedulerError),
    /// The key validity window ends before it starts.
    InvalidValidityWindow {
        /// Window start, Unix seconds.
        not_before: i64,
        /// Window end, Unix seconds.
        not_after: i64,
    },
    /// The signing time falls outside the key validity window.
    KeyNotValidAtSigning {
        /// Signing time judged, Unix seconds.
        signed_at: i64,
        /// Window start, Unix seconds.
        not_before: i64,
        /// Window end, Unix seconds.
        not_after: i64,
    },
    /// The verifier is not the key the record names.
    KeyMismatch {
        /// Key id in the record.
        record_key_id: String,
        /// Key id of the verifier offered.
        verifier_key_id: String,
    },
    /// The verifier's algorithm is not the record's.
    AlgorithmMismatch {
        /// Algorithm in the record.
        record_algorithm: String,
        /// Algorithm of the verifier offered.
        verifier_algorithm: String,
    },
    /// The record binds a different publish index than this set's:
    /// the set changed after signing, or the record belongs to
    /// another set.
    IndexDigestMismatch {
        /// Digest in the record.
        record_digest: String,
        /// Digest of the set offered.
        index_digest: String,
    },
    /// The signature does not verify over the signing payload.
    SignatureInvalid,
    /// The external signer failed; carries its own report.
    SignerFailed(String),
    /// A legacy algorithm was offered for a target the baked-in
    /// policy does not name as old-distro/PTF.
    LegacyAlgorithmRefused {
        /// Legacy algorithm refused.
        algorithm: String,
        /// Publish project refused for.
        project: String,
        /// Publish repository refused for.
        repository: String,
    },
    /// The external signer returned no signature bytes.
    EmptySignature,
    /// Canonical record text is not in canonical form.
    MalformedRecord(&'static str),
}

impl std::fmt::Display for SigningError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SigningError::Invalid(error) => write!(f, "{error}"),
            SigningError::InvalidValidityWindow {
                not_before,
                not_after,
            } => write!(
                f,
                "key validity window {not_before}..={not_after} ends before it starts"
            ),
            SigningError::KeyNotValidAtSigning {
                signed_at,
                not_before,
                not_after,
            } => write!(
                f,
                "key not valid at signing time {signed_at} (window {not_before}..={not_after})"
            ),
            SigningError::KeyMismatch {
                record_key_id,
                verifier_key_id,
            } => write!(
                f,
                "record names key {record_key_id}, verifier is key {verifier_key_id}"
            ),
            SigningError::AlgorithmMismatch {
                record_algorithm,
                verifier_algorithm,
            } => write!(
                f,
                "record names algorithm {record_algorithm}, verifier is {verifier_algorithm}"
            ),
            SigningError::IndexDigestMismatch {
                record_digest,
                index_digest,
            } => write!(
                f,
                "record binds index {record_digest}, publish set index is {index_digest}"
            ),
            SigningError::SignatureInvalid => {
                write!(f, "signature does not verify over the signing payload")
            }
            SigningError::SignerFailed(report) => write!(f, "signer failed: {report}"),
            SigningError::LegacyAlgorithmRefused {
                algorithm,
                project,
                repository,
            } => write!(
                f,
                "legacy algorithm {algorithm} is refused for {project}/{repository}: \
                 only named old-distro or PTF targets may use it"
            ),
            SigningError::EmptySignature => write!(f, "signer returned an empty signature"),
            SigningError::MalformedRecord(reason) => {
                write!(f, "malformed signature record: {reason}")
            }
        }
    }
}

impl std::error::Error for SigningError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            SigningError::Invalid(error) => Some(error),
            _ => None,
        }
    }
}

impl From<SchedulerError> for SigningError {
    fn from(error: SchedulerError) -> Self {
        SigningError::Invalid(error)
    }
}
