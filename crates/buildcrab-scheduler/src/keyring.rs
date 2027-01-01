//! Concrete, algorithm-agile key custody for publisher signing,
//! including legacy OpenPGP RSA/DSA keys held by system GnuPG so
//! updates for old distributions can be signed in the format
//! those distributions already trust.
//!
//! This is the production counterpart of the trait layer in
//! `signer`: a [`KeyFileSigner`] holds one private key loaded
//! from a permission-restricted key file, and a [`PublicKeyring`]
//! holds the public side of every key a consumer trusts, current
//! and rotated-out alike. Signing goes through the keyring's
//! current key; verification looks the record's key id up in the
//! keyring, so records signed by an older key keep verifying after
//! rotation.
//!
//! Which algorithms exist is a code-side allowlist,
//! [`SUPPORTED_KEY_ALGORITHMS`]: validation, verification, and
//! key-file loading all dispatch per algorithm through it, and an
//! algorithm the allowlist does not name fails closed everywhere —
//! an entry naming one does not validate, a record naming one does
//! not verify, and a key file carrying its PKCS#8 OID does not
//! load. Adding an algorithm is an allowlist entry plus its
//! dispatch arms; nothing in the stored formats changes shape.
//!
//! The stored `public_key` is lowercase hex whose decoding the
//! entry's `algorithm` selects, defined per algorithm (Ed25519:
//! the raw 32-byte public key; legacy OpenPGP: the binary
//! certificate). It is deliberately not SPKI DER:
//! the algorithm is already bound in the entry and in every signed
//! payload, so an SPKI wrapper would only duplicate that binding
//! in a second place that must then be cross-checked against the
//! first, add an ASN.1 parser to the trust path, and break every
//! existing v1 keyring entry. A future algorithm whose public key
//! has no fixed raw form defines its own hex encoding (for
//! example a DER structure) under its own algorithm name, inside
//! the same v1 text; the decoder is chosen by the algorithm tag
//! and refuses anything that is not exactly that algorithm's
//! encoding.
//!
//! The key file is the PKCS#8 DER encoding of the private key
//! (ed25519-dalek `pkcs8` feature), never a hand-rolled seed
//! format. The file is opened once, non-blocking and without
//! following a symbolic link on Unix and Windows, and
//! judged on the opened handle — regular file, size, and on Unix
//! no group, other, or execute permission bits (`0600` as
//! written by [`generate_ed25519_key_file`], or read-only `0400`
//! for a mounted secret) — before any seed byte is read, so a
//! FIFO or a swapped-in link can neither hang the load nor
//! redirect it. On other platforms there is no mode to judge and
//! the caller restricts the directory instead. The seed is never
//! serialized, never appears in `Debug` output, and never appears
//! in an error: errors name paths, key ids, lengths, and modes,
//! never key material.
//!
//! Validity and revocation are both judged against the record's
//! claimed `signed_at`, matching the trait layer: a key expiring
//! or being revoked after signing does not invalidate a record,
//! and a record claiming a signing time at or after the key's
//! revocation time is refused. The binding does not prove when
//! signing happened — a holder who keeps a revoked key can still
//! sign a payload claiming an earlier `signed_at` — so revocation
//! here stops honest signers and records dated after the
//! revocation (set the revocation time to the compromise time to
//! refuse everything from then on); freshness and acceptance
//! policy stay with the consumer, as in `signer`. The same
//! public key material under two key ids is refused outright:
//! a twin id would let records keep verifying under the twin
//! after the original is revoked, defeating revocation.

use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};

use ed25519_dalek::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

use crate::{
    KeyValidity, PublishSet, SchedulerError, SignatureRecord, Signer, SigningError, Verifier,
    validate_name,
};

/// Algorithm name recorded in signature records and keyring
/// entries for Ed25519 keys.
pub const ED25519_ALGORITHM: &str = "ed25519";

/// Algorithm name for an existing OpenPGP RSA signing key held in
/// a GnuPG home directory. The public key encoding is the binary
/// OpenPGP certificate, lowercase hex.
pub const OPENPGP_RSA_ALGORITHM: &str = "openpgp-rsa";

/// Algorithm name for an existing OpenPGP DSA signing key held in
/// a GnuPG home directory. The public key encoding is the binary
/// OpenPGP certificate, lowercase hex.
pub const OPENPGP_DSA_ALGORITHM: &str = "openpgp-dsa";

/// Every signature algorithm the keyring holds, in code. This is
/// the allowlist: an entry, record, or key file naming an
/// algorithm outside it is refused, never negotiated down to a
/// supported one. A new algorithm joins by appearing here with
/// its dispatch arms; until then its name is just an unsupported
/// string, however plausible.
pub const SUPPORTED_KEY_ALGORITHMS: &[&str] = &[
    ED25519_ALGORITHM,
    OPENPGP_RSA_ALGORITHM,
    OPENPGP_DSA_ALGORITHM,
];

/// One allowlisted algorithm and everything that varies by it:
/// public-key shape and validation, signature verification, the
/// PKCS#8 OID a key file carries, and the key-file size bound.
/// Every per-algorithm decision in this module goes through this
/// dispatch, so a new algorithm cannot be half-wired: each match
/// here must gain its arm before the name can join
/// [`SUPPORTED_KEY_ALGORITHMS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyAlgorithm {
    Ed25519,
    OpenPgpRsa,
    OpenPgpDsa,
}

impl KeyAlgorithm {
    fn from_name(name: &str) -> Option<Self> {
        match name {
            ED25519_ALGORITHM => Some(KeyAlgorithm::Ed25519),
            OPENPGP_RSA_ALGORITHM => Some(KeyAlgorithm::OpenPgpRsa),
            OPENPGP_DSA_ALGORITHM => Some(KeyAlgorithm::OpenPgpDsa),
            _ => None,
        }
    }

    fn from_pkcs8_oid(oid: &str) -> Option<Self> {
        match oid {
            // id-Ed25519, RFC 8410.
            "1.3.101.112" => Some(KeyAlgorithm::Ed25519),
            _ => None,
        }
    }

    fn is_legacy_openpgp(self) -> bool {
        matches!(self, KeyAlgorithm::OpenPgpRsa | KeyAlgorithm::OpenPgpDsa)
    }

    fn name(self) -> &'static str {
        match self {
            KeyAlgorithm::Ed25519 => ED25519_ALGORITHM,
            KeyAlgorithm::OpenPgpRsa => OPENPGP_RSA_ALGORITHM,
            KeyAlgorithm::OpenPgpDsa => OPENPGP_DSA_ALGORITHM,
        }
    }

    /// Exact public-key length in bytes for the raw-hex encoding
    /// this algorithm defines.
    fn public_key_len(self) -> usize {
        match self {
            KeyAlgorithm::Ed25519 => PUBLIC_KEY_LEN,
            // Certificates are variable-length; validation uses
            // the bounded decoder below instead of this length.
            KeyAlgorithm::OpenPgpRsa | KeyAlgorithm::OpenPgpDsa => 0,
        }
    }

    /// Upper bound on this algorithm's PKCS#8 key file. The
    /// Ed25519 encoding is 83 bytes; anything near the bound is
    /// not a key file. Larger future keys carry their own bound
    /// here rather than loosening every algorithm's.
    fn max_key_file_bytes(self) -> usize {
        match self {
            KeyAlgorithm::Ed25519 => 1024,
            // Legacy custody is a GnuPG home, not a PKCS#8 file;
            // this bound only keeps the shared dispatch total.
            KeyAlgorithm::OpenPgpRsa | KeyAlgorithm::OpenPgpDsa => MAX_KEY_FILE_BYTES,
        }
    }

    /// Judge public key material: exactly this algorithm's
    /// encoding, and a key that is safe to verify against. For
    /// Ed25519 a weak (small-order) point is refused outright: it
    /// can carry a signature that verifies for almost every
    /// message. Returns the material's signing-key fingerprints
    /// (legacy OpenPGP only; empty otherwise), computed from the
    /// one certificate inspection validation already performs,
    /// so duplicate-material checks never re-inspect a
    /// certificate per comparison.
    fn validate_public_key(
        self,
        key_id: &str,
        public_key: &str,
    ) -> Result<Vec<String>, KeyringError> {
        let invalid = || KeyringError::InvalidPublicKey {
            key_id: key_id.to_owned(),
        };
        match self {
            KeyAlgorithm::Ed25519 => {
                let bytes =
                    decode_hex_exact(public_key, self.public_key_len()).ok_or_else(invalid)?;
                let bytes: [u8; PUBLIC_KEY_LEN] = bytes.try_into().map_err(|_| invalid())?;
                let key = VerifyingKey::from_bytes(&bytes).map_err(|_| invalid())?;
                if key.is_weak() {
                    return Err(invalid());
                }
                Ok(Vec::new())
            }
            KeyAlgorithm::OpenPgpRsa | KeyAlgorithm::OpenPgpDsa => {
                let bytes =
                    decode_hex_bounded(public_key, MAX_OPENPGP_CERT_BYTES).ok_or_else(invalid)?;
                match inspect_openpgp_certificate(&bytes) {
                    Some((algorithm, keys)) if algorithm == self => {
                        Ok(signing_fingerprints_of(&keys))
                    }
                    _ => Err(invalid()),
                }
            }
        }
    }

    /// Strict verification under this algorithm. Malformed key
    /// material or signature encodings are false, never a panic
    /// or a pass.
    fn verify(self, public_key: &str, payload: &[u8], signature: &[u8]) -> bool {
        match self {
            KeyAlgorithm::Ed25519 => {
                let Some(bytes) = decode_hex_exact(public_key, self.public_key_len()) else {
                    return false;
                };
                let Ok(bytes) = <[u8; PUBLIC_KEY_LEN]>::try_from(bytes) else {
                    return false;
                };
                let Ok(key) = VerifyingKey::from_bytes(&bytes) else {
                    return false;
                };
                if key.is_weak() {
                    return false;
                }
                Signature::from_slice(signature)
                    .is_ok_and(|signature| key.verify_strict(payload, &signature).is_ok())
            }
            KeyAlgorithm::OpenPgpRsa | KeyAlgorithm::OpenPgpDsa => {
                let Some(bytes) = decode_hex_bounded(public_key, MAX_OPENPGP_CERT_BYTES) else {
                    return false;
                };
                openpgp_verify_at(self, &bytes, payload, signature, None)
            }
        }
    }
}

/// The allowlisted algorithm `name` names, or the refusal every
/// entry point shares for a name outside the allowlist.
fn supported_algorithm(name: &str) -> Result<KeyAlgorithm, KeyringError> {
    KeyAlgorithm::from_name(name).ok_or_else(|| KeyringError::UnsupportedAlgorithm {
        algorithm: name.to_owned(),
    })
}

/// First line of the canonical keyring text. A format change gets
/// a new header, never a silent reinterpretation.
const KEYRING_HEADER: &str = "buildcrab-keyring-v1";

/// Seed length in bytes, fed to `SigningKey::from_bytes` at
/// generation; the file itself holds PKCS#8 DER.
const SEED_LEN: usize = 32;

/// Upper bound on a key file read before its algorithm is known,
/// so the custody read stays bounded whatever OID the file
/// claims. Each algorithm's own tighter bound is judged after
/// the OID dispatch; this ceiling only has to cover the largest
/// allowlisted key encoding.
const MAX_KEY_FILE_BYTES: usize = 16 * 1024;

/// Public key length in bytes.
const PUBLIC_KEY_LEN: usize = 32;

/// Upper bound on a binary OpenPGP certificate carried as a
/// legacy public key. Distribution certificates are a few KiB;
/// anything near this bound is not a signing certificate.
const MAX_OPENPGP_CERT_BYTES: usize = 128 * 1024;

/// Upper bound on a detached OpenPGP signature.
const MAX_OPENPGP_SIGNATURE_BYTES: usize = 64 * 1024;

fn validate_validity(validity: KeyValidity) -> Result<(), KeyringError> {
    if validity.not_before > validity.not_after {
        return Err(SigningError::InvalidValidityWindow {
            not_before: validity.not_before,
            not_after: validity.not_after,
        }
        .into());
    }
    Ok(())
}

fn validate_key_id(key_id: &str) -> Result<(), KeyringError> {
    validate_name("key_id", key_id).map_err(KeyringError::from)
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Decode exactly `len` bytes of lowercase hex.
fn decode_hex_exact(value: &str, len: usize) -> Option<Vec<u8>> {
    if value.len() != len * 2 {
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

/// Decode non-empty lowercase hex of at most `max_bytes` bytes.
fn decode_hex_bounded(value: &str, max_bytes: usize) -> Option<Vec<u8>> {
    if value.is_empty() || value.len() > max_bytes * 2 || !value.len().is_multiple_of(2) {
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

/// Wipe a secret buffer with the `zeroize` crate, the same
/// mechanism ed25519-dalek applies to the signing key on drop.
fn wipe(bytes: &mut [u8]) {
    bytes.zeroize();
}

fn io_error(operation: &'static str, path: &Path, error: std::io::Error) -> KeyringError {
    KeyringError::Io {
        operation,
        path: path.to_path_buf(),
        kind: error.kind(),
        message: error.to_string(),
    }
}

/// `O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC` from the platform C
/// library, so opening a FIFO or a symbolic link can neither
/// hang nor redirect the load on any Unix target. A Unix target
/// without these flags fails to compile rather than silently
/// opening with weaker guarantees.
#[cfg(unix)]
const OPEN_FLAGS: i32 = libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC;

/// Open `path` read-only without following a final symbolic
/// link or blocking on a FIFO: `O_NONBLOCK | O_NOFOLLOW` on
/// Unix, the reparse point itself on Windows (its handle
/// metadata then reports a link, which the caller refuses
/// before reading). Other platforms judge the opened handle.
fn open_key_file(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    options.custom_flags(OPEN_FLAGS);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT opens the link itself,
        // never its target, and FILE_FLAG_BACKUP_SEMANTICS lets
        // a directory open so it is judged on the handle.
        options.custom_flags(0x0020_0000 | 0x0200_0000);
    }
    options.open(path)
}

/// Device and inode of an opened file on Unix, for verifying a
/// path still names the same file before deleting it. Other
/// platforms expose no stable identity through `std`.
#[cfg(unix)]
fn file_identity(metadata: &std::fs::Metadata) -> (u64, u64) {
    (metadata.dev(), metadata.ino())
}

/// The public side of one signing key: identity, algorithm,
/// public material, validity window, and revocation state. This
/// is what a [`PublicKeyring`] publishes; it carries no secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicKeyEntry {
    /// Opaque key identifier, as recorded in signature records.
    pub key_id: String,
    /// Signature algorithm; one of [`SUPPORTED_KEY_ALGORITHMS`]
    /// for a valid entry.
    pub algorithm: String,
    /// Lowercase hex public key in the encoding `algorithm`
    /// defines (Ed25519: the raw 32-byte key; legacy OpenPGP: the binary certificate).
    pub public_key: String,
    /// Validity window judged against a record's signing time.
    pub validity: KeyValidity,
    /// Revocation time, Unix seconds, when the key is revoked.
    /// Records claiming a signing time at or after this instant
    /// are refused; earlier records still verify.
    pub revoked_at: Option<i64>,
}

impl PublicKeyEntry {
    /// A fresh, unrevoked Ed25519 entry for `public_key`
    /// (lowercase hex).
    pub fn new(
        key_id: impl Into<String>,
        public_key: impl Into<String>,
        validity: KeyValidity,
    ) -> Result<Self, KeyringError> {
        Self::with_algorithm(key_id, ED25519_ALGORITHM, public_key, validity)
    }

    /// A fresh, unrevoked entry for `public_key` under
    /// `algorithm`. An algorithm outside
    /// [`SUPPORTED_KEY_ALGORITHMS`] is refused here, at
    /// construction, not left to fail at verification time.
    pub fn with_algorithm(
        key_id: impl Into<String>,
        algorithm: impl Into<String>,
        public_key: impl Into<String>,
        validity: KeyValidity,
    ) -> Result<Self, KeyringError> {
        let entry = PublicKeyEntry {
            key_id: key_id.into(),
            algorithm: algorithm.into(),
            public_key: public_key.into(),
            validity,
            revoked_at: None,
        };
        entry.validate()?;
        Ok(entry)
    }

    /// Check every field's shape: the algorithm is allowlisted
    /// and the public key is exactly that algorithm's encoding
    /// of a key that is safe to verify against.
    pub fn validate(&self) -> Result<(), KeyringError> {
        self.validate_with_fingerprints().map(|_| ())
    }

    /// [`validate`](PublicKeyEntry::validate), also returning
    /// the signing-key fingerprints the one certificate
    /// inspection computed, for keyring construction to reuse
    /// in duplicate-material checks.
    fn validate_with_fingerprints(&self) -> Result<Vec<String>, KeyringError> {
        validate_key_id(&self.key_id)?;
        let algorithm = supported_algorithm(&self.algorithm)?;
        validate_validity(self.validity)?;
        algorithm.validate_public_key(&self.key_id, &self.public_key)
    }

    /// True when the key is revoked at or before `signed_at`, so
    /// a record claiming that signing time must be refused.
    pub fn is_revoked_at(&self, signed_at: i64) -> bool {
        self.revoked_at
            .is_some_and(|revoked_at| signed_at >= revoked_at)
    }

    /// This entry marked revoked at `revoked_at`. Revoking an
    /// already-revoked key at a different time is refused: moving
    /// a revocation later would resurrect refused records, and
    /// moving it earlier is a new keyring decision the caller
    /// makes explicitly, not a silent edit. The same time again
    /// is a no-op.
    pub fn revoked(mut self, revoked_at: i64) -> Result<Self, KeyringError> {
        if let Some(existing) = self.revoked_at {
            if existing != revoked_at {
                return Err(KeyringError::AlreadyRevoked {
                    key_id: self.key_id.clone(),
                    revoked_at: existing,
                });
            }
            return Ok(self);
        }
        self.revoked_at = Some(revoked_at);
        self.validate()?;
        Ok(self)
    }
}

impl Verifier for PublicKeyEntry {
    fn key_id(&self) -> &str {
        &self.key_id
    }

    fn algorithm(&self) -> &str {
        &self.algorithm
    }

    fn validity(&self) -> KeyValidity {
        self.validity
    }

    /// Strict verification under the entry's algorithm: an
    /// algorithm outside the allowlist, weak keys, and
    /// non-canonical signature encodings all refuse. Revocation
    /// is not judged here — the trait has no signing time to
    /// judge it against — so production verification goes through
    /// [`PublicKeyring::verify_publish_set`], which checks
    /// revocation before delegating to this.
    fn verify(&self, payload: &[u8], signature: &[u8]) -> bool {
        let Some(algorithm) = KeyAlgorithm::from_name(&self.algorithm) else {
            return false;
        };
        algorithm.verify(&self.public_key, payload, signature)
    }

    fn verify_at(&self, payload: &[u8], signature: &[u8], signed_at: i64) -> bool {
        let Some(algorithm) = KeyAlgorithm::from_name(&self.algorithm) else {
            return false;
        };
        if algorithm.is_legacy_openpgp() {
            let Some(bytes) = decode_hex_bounded(&self.public_key, MAX_OPENPGP_CERT_BYTES) else {
                return false;
            };
            return openpgp_verify_at(algorithm, &bytes, payload, signature, Some(signed_at));
        }
        algorithm.verify(&self.public_key, payload, signature)
    }
}

/// One Ed25519 private key held in a seed file. The secret never
/// leaves this type: it is not cloneable, not serializable, and
/// its `Debug` form is redacted.
pub struct Ed25519FileSigner {
    key_id: String,
    validity: KeyValidity,
    signing_key: SigningKey,
}

impl Ed25519FileSigner {
    /// Load the signer for `key_id` from the key file at `path`.
    /// The file must be a regular file holding the PKCS#8 DER
    /// private key; on Unix it must also carry no group, other, or
    /// execute permission bits, judged on the opened file before
    /// any seed byte is read. The open is non-blocking and does
    /// not follow a symbolic link on Unix and Windows, so a
    /// FIFO, device, or link at `path` is refused
    /// rather than hung on or followed; Unix ACLs beyond the
    /// mode bits are the caller's custody concern.
    pub fn load(
        path: impl AsRef<Path>,
        key_id: impl Into<String>,
        validity: KeyValidity,
    ) -> Result<Self, KeyringError> {
        let path = path.as_ref();
        let key_id = key_id.into();
        validate_key_id(&key_id)?;
        validate_validity(validity)?;
        let mut contents = read_key_file(path)?;
        let loaded = file_signer_from_pkcs8_der(path, key_id, validity, &contents);
        wipe(&mut contents);
        match loaded? {
            KeyFileSigner::Ed25519(signer) => Ok(signer),
        }
    }

    fn from_seed(key_id: String, validity: KeyValidity, seed: &[u8; SEED_LEN]) -> Self {
        Ed25519FileSigner {
            key_id,
            validity,
            signing_key: SigningKey::from_bytes(seed),
        }
    }

    /// Opaque key identifier recorded in signature records.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Validity window judged against the signing time.
    pub fn validity(&self) -> KeyValidity {
        self.validity
    }

    /// The public key bytes matching the held seed.
    pub fn public_key_bytes(&self) -> [u8; PUBLIC_KEY_LEN] {
        self.signing_key.verifying_key().to_bytes()
    }

    /// The public key as lowercase hex, as keyring entries carry
    /// it.
    pub fn public_key_hex(&self) -> String {
        to_hex(&self.public_key_bytes())
    }

    /// The unrevoked public entry for this signer, ready to add
    /// to a [`PublicKeyring`].
    pub fn public_key_entry(&self) -> PublicKeyEntry {
        PublicKeyEntry {
            key_id: self.key_id.clone(),
            algorithm: ED25519_ALGORITHM.to_owned(),
            public_key: self.public_key_hex(),
            validity: self.validity,
            revoked_at: None,
        }
    }
}

impl fmt::Debug for Ed25519FileSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ed25519FileSigner")
            .field("key_id", &self.key_id)
            .field("algorithm", &ED25519_ALGORITHM)
            .field("validity", &self.validity)
            .field("public_key", &self.public_key_hex())
            .field("secret", &"<redacted>")
            .finish()
    }
}

impl Signer for Ed25519FileSigner {
    fn key_id(&self) -> &str {
        &self.key_id
    }

    fn algorithm(&self) -> &str {
        ED25519_ALGORITHM
    }

    fn validity(&self) -> KeyValidity {
        self.validity
    }

    fn public_key_hex(&self) -> Option<String> {
        Some(to_hex(&self.public_key_bytes()))
    }

    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, String> {
        use ed25519_dalek::Signer as _;
        Ok(self.signing_key.sign(payload).to_bytes().to_vec())
    }
}

/// One key or subkey line from GnuPG's colon listing, with the
/// fingerprint line that follows it.
struct ListedOpenPgpKey {
    record: String,
    trust: String,
    bits: u32,
    algorithm_id: u32,
    created: i64,
    expires: i64,
    capabilities: String,
    fingerprint: Option<String>,
}

fn parse_openpgp_listing(text: &str) -> Vec<ListedOpenPgpKey> {
    let mut keys = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split(':').collect();
        match fields.first().copied() {
            Some(record @ ("pub" | "sub" | "sec" | "ssb")) if fields.len() > 11 => {
                keys.push(ListedOpenPgpKey {
                    record: record.to_owned(),
                    trust: fields[1].to_owned(),
                    bits: fields[2].parse().unwrap_or(0),
                    algorithm_id: fields[3].parse().unwrap_or(0),
                    created: fields[5].parse().unwrap_or(0),
                    expires: fields[6].parse().unwrap_or(0),
                    capabilities: fields[11].to_owned(),
                    fingerprint: None,
                });
            }
            Some("fpr") if fields.len() > 9 => {
                if let Some(key) = keys.last_mut()
                    && key.fingerprint.is_none()
                {
                    key.fingerprint = Some(fields[9].to_ascii_uppercase());
                }
            }
            _ => {}
        }
    }
    keys
}

fn openpgp_algorithm_id(algorithm: KeyAlgorithm) -> Option<u32> {
    match algorithm {
        KeyAlgorithm::OpenPgpRsa => Some(1),
        KeyAlgorithm::OpenPgpDsa => Some(17),
        KeyAlgorithm::Ed25519 => None,
    }
}

fn key_algorithm_from_openpgp_id(id: u32) -> Option<KeyAlgorithm> {
    match id {
        // RSA encrypt-or-sign and RSA sign-only.
        1 | 3 => Some(KeyAlgorithm::OpenPgpRsa),
        17 => Some(KeyAlgorithm::OpenPgpDsa),
        _ => None,
    }
}

fn listed_key_can_sign(key: &ListedOpenPgpKey) -> bool {
    // Primary lines carry own capabilities in lowercase and the
    // aggregate over subkeys in uppercase; only lowercase 's'
    // is this key's own signing capability. Revoked keys never
    // count. Expired keys still identify the certificate's
    // algorithm and fingerprints: expiry is judged at signing
    // time, so a record signed before expiry keeps verifying.
    key.trust != "r" && key.capabilities.bytes().any(|cap| cap == b's')
}

/// A private temporary GnuPG home, removed on drop. Verification
/// imports the entry's certificate here so no ambient keyring,
/// trust database, or configuration can affect the judgement.
struct TempGpgHome {
    path: PathBuf,
}

impl TempGpgHome {
    fn new() -> Option<Self> {
        let mut random = [0u8; 8];
        getrandom::fill(&mut random).ok()?;
        // GnuPG agent socket paths are short; the platform temp
        // directory on macOS is long enough to break them.
        #[cfg(unix)]
        let base = Path::new("/tmp");
        #[cfg(not(unix))]
        let base = std::env::temp_dir();
        let path = base.join(format!(
            "buildcrab-gpg-{}-{}",
            std::process::id(),
            to_hex(&random)
        ));
        // Mode `0700` requested at creation on Unix, so the
        // home never stands traversable under the umask; the
        // pin after creation still runs, because the creation
        // mode is umask-filtered.
        #[cfg(unix)]
        let created = {
            use std::os::unix::fs::DirBuilderExt as _;
            std::fs::DirBuilder::new().mode(0o700).create(&path)
        };
        #[cfg(not(unix))]
        let created = std::fs::create_dir(&path);
        created.ok()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            if std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).is_err() {
                let _ = std::fs::remove_dir(&path);
                return None;
            }
        }
        Some(TempGpgHome { path })
    }
}

impl Drop for TempGpgHome {
    fn drop(&mut self) {
        // Stop the home's agent instead of leaving it to linger.
        // The same explicit system location as every other GnuPG
        // invocation: never a PATH lookup, and a missing system
        // gpgconf simply leaves the agent to its own timeout.
        let Ok(program) = system_gnupg_program("gpgconf") else {
            let _ = std::fs::remove_dir_all(&self.path);
            return;
        };
        let _ = Command::new(program)
            .current_dir(&self.path)
            .arg("--homedir")
            .arg(".")
            .args(["--kill", "agent"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

/// System locations GnuPG is taken from, per platform, in
/// preference order. PATH is never searched: a PATH-planted
/// binary must never judge signatures or hold custody, so the
/// executable is one of these explicit system locations or the
/// operation refuses. Windows names the GnuPG4win install and
/// the GnuPG Git for Windows ships, the two system shapes.
fn gnupg_candidates(name: &str) -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        [
            r"C:\Program Files (x86)\GnuPG\bin",
            r"C:\Program Files\GnuPG\bin",
            r"C:\Program Files\Git\usr\bin",
            r"C:\Program Files (x86)\Git\usr\bin",
        ]
        .iter()
        .map(|dir| Path::new(dir).join(format!("{name}.exe")))
        .collect()
    }
    #[cfg(unix)]
    {
        [
            "/usr/bin",
            "/usr/local/bin",
            "/opt/homebrew/bin",
            "/opt/local/bin",
        ]
        .iter()
        .map(|dir| Path::new(dir).join(name))
        .collect()
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = name;
        Vec::new()
    }
}

/// Whether `candidate` is a file this process can execute.
/// On Unix that is the kernel's own access judgement, so a
/// file carrying an execute bit only for another user does
/// not count; on Windows the candidate names the `.exe`
/// itself and existence as a file is the shape.
#[cfg(unix)]
fn candidate_is_executable(candidate: &Path) -> bool {
    candidate.is_file() && rustix::fs::access(candidate, rustix::fs::Access::EXEC_OK).is_ok()
}

/// Whether `candidate` is a file this process can execute.
/// On Unix that is the kernel's own access judgement, so a
/// file carrying an execute bit only for another user does
/// not count; on Windows the candidate names the `.exe`
/// itself and existence as a file is the shape.
#[cfg(not(unix))]
fn candidate_is_executable(candidate: &Path) -> bool {
    candidate.is_file()
}

/// The first candidate that exists as an executable file, or
/// a clear refusal naming every location searched and every
/// present-but-not-executable candidate skipped: a broken
/// file at an earlier system location must not shadow a
/// working GnuPG at a later one, and when none works the
/// refusal names the broken files instead of leaving the
/// operator to guess which location failed.
fn locate_gnupg_program(name: &str, candidates: &[PathBuf]) -> Result<PathBuf, String> {
    let mut not_executable: Vec<&PathBuf> = Vec::new();
    for candidate in candidates {
        if candidate_is_executable(candidate) {
            return Ok(candidate.clone());
        }
        if std::fs::symlink_metadata(candidate).is_ok() {
            // Present in some shape (a regular file without
            // execute permission, a directory, a broken link):
            // skipped for a later candidate, and named in
            // the refusal when no candidate works.
            not_executable.push(candidate);
        }
    }
    if candidates.is_empty() {
        return Err(format!(
            "cannot locate system {name}: no system GnuPG location is known for this platform"
        ));
    }
    let searched = candidates
        .iter()
        .map(|candidate| candidate.display().to_string())
        .collect::<Vec<_>>()
        .join(", ");
    if not_executable.is_empty() {
        return Err(format!(
            "cannot locate system {name}: none of {searched} exists; \
             install GnuPG in a system location (PATH is not searched)"
        ));
    }
    Err(format!(
        "cannot locate system {name}: none of {searched} is executable; \
         present but not executable: {}; \
         install GnuPG in a system location (PATH is not searched)",
        not_executable
            .iter()
            .map(|candidate| candidate.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    ))
}

/// The system GnuPG program `name` (`gpg`, `gpgconf`) at its
/// explicit platform location, or a clear refusal.
fn system_gnupg_program(name: &str) -> Result<PathBuf, String> {
    locate_gnupg_program(name, &gnupg_candidates(name))
}

/// Run system GnuPG with fixed arguments. No shell is involved,
/// configuration files are ignored, and the caller supplies the
/// home directory explicitly, so custody and verification never
/// fall back to the operator's ambient keyring. The process runs
/// inside that home and names it "." rather than by path: the
/// GnuPG shipped for Windows is an MSYS build that reads a native
/// drive-letter path as a relative POSIX path, so spelling the
/// home (or files in it, which callers name bare) as an absolute
/// native path would point custody at a nonexistent directory.
fn run_gpg(
    home: &Path,
    arguments: &[&str],
    input: Option<&[u8]>,
) -> Result<std::process::Output, String> {
    let program = system_gnupg_program("gpg")?;
    // The located path rides in every refusal, so a spawn
    // failure names the exact system file that failed
    // instead of an anonymous "gpg".
    let label = format!("gpg ({})", program.display());
    let mut command = Command::new(program);
    command
        .current_dir(home)
        .arg("--homedir")
        .arg(".")
        .args(["--batch", "--yes", "--no-options", "--quiet"])
        .args(arguments)
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    run_child_bounded(
        &mut command,
        input,
        std::time::Duration::from_secs(30),
        &label,
    )
}

/// Sets the abandon flag when the bounded child run returns,
/// on every path, so its pipe threads stop instead of
/// lingering detached against a pipe a descendant still
/// holds open.
struct AbandonOnDrop(Arc<AtomicBool>);

impl Drop for AbandonOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// Pipes drain nonblocking on Unix so a reader or writer
/// thread can observe the abandon flag and close its pipe
/// end within one poll interval of the run returning, even
/// while a descendant holds the other end open and silent.
/// The flag is per open file description, so the child's
/// own ends stay blocking. A failure to set it refuses the
/// run rather than leaving the linger unbounded. Other
/// platforms have no equivalent std shape: their threads
/// still check the flag between chunks, and the run's own
/// return stays deadline-bound either way.
#[cfg(unix)]
fn set_pipe_nonblocking(pipe: &impl std::os::unix::io::AsFd) -> std::io::Result<()> {
    let flags = rustix::fs::fcntl_getfl(pipe)
        .map_err(|error| std::io::Error::from_raw_os_error(error.raw_os_error()))?;
    rustix::fs::fcntl_setfl(pipe, flags | rustix::fs::OFlags::NONBLOCK)
        .map_err(|error| std::io::Error::from_raw_os_error(error.raw_os_error()))
}

#[cfg(not(unix))]
fn set_pipe_nonblocking<T>(_pipe: &T) -> std::io::Result<()> {
    Ok(())
}

/// Run one child with bounded capture and a hard deadline that
/// covers input delivery as well as execution. Both outputs are
/// drained from the moment the child spawns and the input is
/// written on its own thread, so a child that stops reading a
/// payload larger than the pipe buffer — or spews output while
/// still being fed — can neither deadlock the caller nor hang
/// it past the deadline: on timeout or write failure the child
/// is killed and reaped before the refusal returns. Reader
/// threads keep draining past the capture cap, discarding the
/// excess, so a spewing child can neither fill memory nor
/// deadlock on a full pipe; output past the cap is refused
/// whole rather than truncated into acceptance. When the run
/// returns — success, refusal, or deadline — the abandon flag
/// stops the pipe threads and closes their pipe ends within
/// one poll interval on Unix, so a descendant inheriting a
/// pipe cannot leave a detached thread (or the payload copy
/// it holds) lingering until the pipe happens to close.
fn run_child_bounded(
    command: &mut Command,
    input: Option<&[u8]>,
    timeout: std::time::Duration,
    label: &str,
) -> Result<std::process::Output, String> {
    let mut child = command
        .spawn()
        .map_err(|error| format!("cannot run system {label}: {error}"))?;
    let deadline = std::time::Instant::now() + timeout;

    // Nonblocking pipe ends before any thread spawns, so
    // every pipe thread can observe the abandon flag.
    let nonblocking = (|| -> std::io::Result<()> {
        if let Some(pipe) = &child.stdin {
            set_pipe_nonblocking(pipe)?;
        }
        if let Some(pipe) = &child.stdout {
            set_pipe_nonblocking(pipe)?;
        }
        if let Some(pipe) = &child.stderr {
            set_pipe_nonblocking(pipe)?;
        }
        Ok(())
    })();
    if let Err(error) = nonblocking {
        let _ = child.kill();
        let _ = child.wait();
        return Err(format!("cannot set nonblocking pipes for {label}: {error}"));
    }
    let abandon = Arc::new(AtomicBool::new(false));
    let _abandon_on_return = AbandonOnDrop(abandon.clone());

    // Drain both outputs immediately, before any input moves.
    // Capture is capped, but draining is not: past the cap the
    // excess is discarded and flagged, so the child never
    // blocks on a full pipe the caller stopped reading.
    fn read_bounded<R: Read + Send + 'static>(
        reader: Option<R>,
        abandon: Arc<AtomicBool>,
    ) -> std::sync::mpsc::Receiver<(Vec<u8>, bool)> {
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let cap = MAX_OPENPGP_CERT_BYTES + MAX_OPENPGP_SIGNATURE_BYTES;
            let mut buffer = Vec::new();
            let mut overflow = false;
            if let Some(mut reader) = reader {
                let mut chunk = [0u8; 8192];
                while !abandon.load(Ordering::SeqCst) {
                    match reader.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(read) => {
                            let keep = (cap - buffer.len()).min(read);
                            buffer.extend_from_slice(&chunk[..keep]);
                            overflow |= keep < read;
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            std::thread::sleep(std::time::Duration::from_millis(5));
                        }
                        Err(_) => break,
                    }
                }
            }
            // The pipe end drops with `reader` above, before
            // the result is reported.
            let _ = sender.send((buffer, overflow));
        });
        receiver
    }
    let stdout = read_bounded(child.stdout.take(), abandon.clone());
    let stderr = read_bounded(child.stderr.take(), abandon.clone());

    // Deliver the input concurrently; its completion (or
    // failure) is polled beside the child's exit under the
    // same deadline. The write loop is manual so a
    // nonblocking pipe's partial writes and would-block
    // pauses are handled chunk by chunk, with the abandon
    // flag checked between them.
    let writer = input.map(|input| {
        let (sender, receiver) = std::sync::mpsc::channel::<std::io::Result<()>>();
        let stdin = child.stdin.take();
        let owned = input.to_vec();
        let abandon = abandon.clone();
        std::thread::spawn(move || {
            let result = match stdin {
                Some(mut stdin) => {
                    let mut offset = 0;
                    let mut result = Ok(());
                    while offset < owned.len() {
                        if abandon.load(Ordering::SeqCst) {
                            result = Err(std::io::Error::new(
                                std::io::ErrorKind::Interrupted,
                                "input delivery abandoned",
                            ));
                            break;
                        }
                        match stdin.write(&owned[offset..]) {
                            Ok(0) => {
                                result = Err(std::io::Error::new(
                                    std::io::ErrorKind::WriteZero,
                                    "stdin accepted no bytes",
                                ));
                                break;
                            }
                            Ok(written) => offset += written,
                            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                                std::thread::sleep(std::time::Duration::from_millis(5));
                            }
                            Err(error) => {
                                result = Err(error);
                                break;
                            }
                        }
                    }
                    // Close stdin before reporting completion,
                    // so the child sees end of input as soon
                    // as delivery is known to have finished.
                    drop(stdin);
                    result
                }
                None => Err(std::io::Error::other("stdin unavailable")),
            };
            let _ = sender.send(result);
        });
        receiver
    });
    let mut write_result: Option<std::io::Result<()>> = None;

    let status = loop {
        if write_result.is_none()
            && let Some(receiver) = &writer
            && let Ok(result) = receiver.try_recv()
        {
            write_result = Some(result);
        }
        if let Some(Err(error)) = &write_result {
            // Input delivery failed: the child may still be
            // running on a partial payload, so it is killed and
            // reaped rather than left to finish unjudged.
            let message = format!("cannot write to {label}: {error}");
            let _ = child.kill();
            let _ = child.wait();
            return Err(message);
        }
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            Ok(None) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("{label} timed out"));
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("cannot wait for {label}: {error}"));
            }
        }
    };

    // The child has exited; the writer and readers must still
    // finish inside the deadline (a grandchild inheriting a
    // pipe must not hang custody past it).
    let remaining = deadline.saturating_duration_since(std::time::Instant::now());
    if write_result.is_none()
        && let Some(receiver) = &writer
    {
        match receiver.recv_timeout(remaining) {
            Ok(result) => write_result = Some(result),
            Err(_) => return Err(format!("{label} timed out")),
        }
    }
    if let Some(Err(error)) = &write_result {
        return Err(format!("cannot write to {label}: {error}"));
    }
    let collect = |receiver: std::sync::mpsc::Receiver<(Vec<u8>, bool)>| {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        receiver.recv_timeout(remaining).ok()
    };
    let (Some((stdout, stdout_overflow)), Some((stderr, stderr_overflow))) =
        (collect(stdout), collect(stderr))
    else {
        return Err(format!("{label} timed out"));
    };
    if stdout_overflow || stderr_overflow {
        return Err(format!(
            "{label} produced more than {} bytes of output",
            MAX_OPENPGP_CERT_BYTES + MAX_OPENPGP_SIGNATURE_BYTES
        ));
    }
    Ok(std::process::Output {
        status,
        stdout,
        stderr,
    })
}

fn gpg_listing(home: &Path, arguments: &[&str]) -> Result<Vec<ListedOpenPgpKey>, String> {
    let output = run_gpg(home, arguments, None)?;
    if !output.status.success() {
        return Err(format!(
            "gpg listing failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(parse_openpgp_listing(&String::from_utf8_lossy(
        &output.stdout,
    )))
}

/// Inspect a binary OpenPGP certificate with system GnuPG and
/// return the legacy algorithm of its signing key, when exactly
/// one primary key is present and it holds a usable RSA or DSA
/// signing key. Anything else fails closed.
fn inspect_openpgp_certificate(
    certificate: &[u8],
) -> Option<(KeyAlgorithm, Vec<ListedOpenPgpKey>)> {
    if certificate.is_empty() || certificate.len() > MAX_OPENPGP_CERT_BYTES {
        return None;
    }
    let home = TempGpgHome::new()?;
    let cert_path = home.path.join("certificate.gpg");
    std::fs::write(&cert_path, certificate).ok()?;
    let keys = gpg_listing(
        &home.path,
        &["--with-colons", "--show-keys", "certificate.gpg"],
    )
    .ok()?;
    if keys.iter().filter(|key| key.record == "pub").count() != 1 {
        return None;
    }
    // Size floors: RSA below 2048 is refused even as legacy
    // accommodation; DSA1024 is the named old-distro shape and
    // stays, below that nothing counts.
    let signing: Vec<&ListedOpenPgpKey> = keys
        .iter()
        .filter(|key| listed_key_can_sign(key))
        .filter(|key| key_algorithm_from_openpgp_id(key.algorithm_id).is_some())
        .collect();
    if signing.iter().any(
        |key| match key_algorithm_from_openpgp_id(key.algorithm_id) {
            Some(KeyAlgorithm::OpenPgpRsa) => key.bits < 2048,
            Some(KeyAlgorithm::OpenPgpDsa) => key.bits < 1024,
            _ => true,
        },
    ) {
        return None;
    }
    let mut algorithms = signing
        .iter()
        .filter_map(|key| key_algorithm_from_openpgp_id(key.algorithm_id));
    let algorithm = algorithms.next()?;
    // A certificate mixing RSA and DSA signing keys would make
    // the entry's algorithm a guess; refuse it. The operator
    // exports the one signing key the distro trusts.
    if algorithms.any(|other| other != algorithm) {
        return None;
    }
    Some((algorithm, keys))
}

fn openpgp_certificate_algorithm(certificate: &[u8]) -> Option<KeyAlgorithm> {
    inspect_openpgp_certificate(certificate).map(|(algorithm, _)| algorithm)
}

/// Verify a detached binary OpenPGP signature over `payload`
/// against exactly the certificate the entry carries, in an
/// isolated GnuPG home. The signature must be a binary-document
/// signature, SHA-256, under the entry's RSA or DSA algorithm,
/// issued by a key in that certificate.
fn openpgp_verify_at(
    algorithm: KeyAlgorithm,
    certificate: &[u8],
    payload: &[u8],
    signature: &[u8],
    signed_at: Option<i64>,
) -> bool {
    if signature.is_empty() || signature.len() > MAX_OPENPGP_SIGNATURE_BYTES {
        return false;
    }
    let Some((cert_algorithm, keys)) = inspect_openpgp_certificate(certificate) else {
        return false;
    };
    if cert_algorithm != algorithm {
        return false;
    }
    // Only a non-revoked signing key unexpired at the judged
    // time may carry the signature. Judged time is the claimed
    // signing time when known, else now; GnuPG exits 0 with
    // VALIDSIG beside EXPKEYSIG/REVKEYSIG, so status is judged
    // explicitly below as well.
    let judged_at = signed_at.unwrap_or_else(|| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_secs() as i64)
            .unwrap_or(i64::MAX)
    });
    let fingerprints: Vec<&str> = keys
        .iter()
        .filter(|key| listed_key_can_sign(key))
        .filter(|key| key.expires == 0 || judged_at < key.expires)
        .filter_map(|key| key.fingerprint.as_deref())
        .collect();
    if fingerprints.is_empty() {
        return false;
    }
    let Some(home) = TempGpgHome::new() else {
        return false;
    };
    let cert_path = home.path.join("certificate.gpg");
    let signature_path = home.path.join("signature.gpg");
    let payload_path = home.path.join("payload");
    if std::fs::write(&cert_path, certificate).is_err()
        || std::fs::write(&signature_path, signature).is_err()
        || std::fs::write(&payload_path, payload).is_err()
    {
        return false;
    }
    // Bare names: run_gpg works inside the home (see its note on
    // native Windows paths under the MSYS GnuPG build).
    let (cert, sig, data) = ("certificate.gpg", "signature.gpg", "payload");
    match run_gpg(&home.path, &["--import", cert], None) {
        Ok(output) if output.status.success() => {}
        _ => return false,
    }
    // Judge expiry at signing time, matching the trait layer:
    // a record signed before the certificate expired keeps
    // verifying after it.
    let faked_time;
    let mut verify_args = vec!["--trust-model", "always", "--status-fd", "1"];
    // Only fake the clock inside the certificate's own
    // lifetime; a claimed time before creation is judged by
    // the validity window, not by GnuPG's clock.
    let cert_created = keys.iter().map(|key| key.created).min().unwrap_or(0);
    if let Some(signed_at) = signed_at.filter(|signed_at| *signed_at >= cert_created) {
        faked_time = signed_at.to_string();
        verify_args.extend(["--faked-system-time", faked_time.as_str()]);
    }
    verify_args.extend(["--verify", sig, data]);
    let Ok(output) = run_gpg(&home.path, &verify_args, None) else {
        return false;
    };
    if !output.status.success() {
        return false;
    }
    let status = String::from_utf8_lossy(&output.stdout);
    if status.lines().any(|line| {
        line.starts_with("[GNUPG:] EXPKEYSIG")
            || line.starts_with("[GNUPG:] REVKEYSIG")
            || line.starts_with("[GNUPG:] EXPSIG")
            || line.starts_with("[GNUPG:] BADSIG")
            || line.starts_with("[GNUPG:] ERRSIG")
    }) {
        return false;
    }
    status
        .lines()
        .any(|line| validsig_matches(line, &fingerprints, algorithm))
}

/// Whether one GnuPG status line is a VALIDSIG for a binary
/// document signature, SHA-256, under `algorithm`, issued by
/// one of `fingerprints`. GnuPG's doc/DETAILS lists the
/// trailing primary-key fingerprint as optional, so the
/// complete line through sig-class (11 fields including the
/// status prefix) and the form carrying the primary
/// fingerprint (12) both count; anything shorter or longer is
/// not the documented line and refuses.
fn validsig_matches(line: &str, fingerprints: &[&str], algorithm: KeyAlgorithm) -> bool {
    // VALIDSIG <fpr> <date> <timestamp> <expire> <version>
    // <reserved> <pubkey-algo> <hash-algo> <sig-class>
    // [<primary-fpr>]
    let fields: Vec<&str> = line.split_whitespace().collect();
    let expected_id = openpgp_algorithm_id(algorithm);
    (fields.len() == 11 || fields.len() == 12)
        && fields[0] == "[GNUPG:]"
        && fields[1] == "VALIDSIG"
        && fingerprints.contains(&fields[2])
        && fields[8].parse::<u32>().ok().is_some_and(|id| {
            key_algorithm_from_openpgp_id(id) == Some(algorithm)
                && (expected_id == Some(id) || algorithm == KeyAlgorithm::OpenPgpRsa)
        })
        && fields[9] == "8"
        && fields[10] == "00"
}

/// An existing legacy OpenPGP RSA or DSA signing key held in a
/// GnuPG home directory: the OBS/signd custody shape. This is
/// how a PTF or update for an old distribution gets signed in
/// the format that distribution's keyring already trusts,
/// without minting a new weak key or hand-rolling OpenPGP.
///
/// Custody stays with GnuPG: the private key never enters this
/// process. Signing invokes system `gpg` with the home directory
/// and exact signing-key fingerprint named here, SHA-256, and a
/// detached binary signature; the result is verified against
/// the exported certificate before it is returned, so a GnuPG
/// configuration surprise fails closed instead of publishing.
/// The key must be usable without interactive passphrase entry
/// (unprotected in its custody home, or unlocked in the agent);
/// signing never prompts.
pub struct OpenPgpGpgSigner {
    key_id: String,
    validity: KeyValidity,
    algorithm: KeyAlgorithm,
    home: PathBuf,
    fingerprint: String,
    certificate: Vec<u8>,
}

impl OpenPgpGpgSigner {
    /// Load the signer for the exact signing key `fingerprint`
    /// (primary or subkey, 40 hex characters) from the GnuPG
    /// home at `home`. The key must exist there as secret
    /// material, be RSA or DSA, and be signing-capable and
    /// neither revoked nor expired; its exported certificate
    /// becomes the public material keyring entries carry.
    pub fn load(
        home: impl AsRef<Path>,
        fingerprint: &str,
        key_id: impl Into<String>,
        validity: KeyValidity,
    ) -> Result<Self, KeyringError> {
        let home = home.as_ref().to_path_buf();
        let key_id = key_id.into();
        validate_key_id(&key_id)?;
        validate_validity(validity)?;
        let fingerprint = fingerprint.to_ascii_uppercase();
        if fingerprint.len() != 40 || !fingerprint.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(KeyringError::OpenPgp {
                message: "signing key fingerprint must be 40 hex characters".to_owned(),
            });
        }
        // Custody home judged like seed-file custody: a real
        // directory, never a link, and on Unix no group or other
        // permission bits.
        let metadata = std::fs::symlink_metadata(&home).map_err(|error| KeyringError::OpenPgp {
            message: format!("gpg home {}: {error}", home.display()),
        })?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(KeyringError::OpenPgp {
                message: format!("gpg home {} is not a directory", home.display()),
            });
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt as _;
            let mode = metadata.mode() & 0o7777;
            if mode & 0o077 != 0 {
                return Err(KeyringError::OpenPgp {
                    message: format!(
                        "gpg home {} has loose permissions {mode:04o}; group and other bits must be clear",
                        home.display()
                    ),
                });
            }
        }
        let keys = gpg_listing(
            &home,
            &["--with-colons", "--list-secret-keys", &fingerprint],
        )
        .map_err(|message| KeyringError::OpenPgp { message })?;
        let target = keys
            .iter()
            .find(|key| key.fingerprint.as_deref() == Some(fingerprint.as_str()))
            .ok_or_else(|| KeyringError::OpenPgp {
                message: format!("gpg home holds no secret key {fingerprint}"),
            })?;
        let algorithm = key_algorithm_from_openpgp_id(target.algorithm_id).ok_or_else(|| {
            KeyringError::OpenPgp {
                message: format!("secret key {fingerprint} is not an RSA or DSA signing key"),
            }
        })?;
        if !listed_key_can_sign(target) || target.trust == "e" {
            return Err(KeyringError::OpenPgp {
                message: format!(
                    "secret key {fingerprint} is not signing-capable, or is revoked or expired"
                ),
            });
        }
        let output = run_gpg(&home, &["--export", &fingerprint], None)
            .map_err(|message| KeyringError::OpenPgp { message })?;
        if !output.status.success()
            || output.stdout.is_empty()
            || output.stdout.len() > MAX_OPENPGP_CERT_BYTES
            || openpgp_certificate_algorithm(&output.stdout) != Some(algorithm)
        {
            return Err(KeyringError::OpenPgp {
                message: format!("cannot export certificate for {fingerprint}"),
            });
        }
        Ok(OpenPgpGpgSigner {
            key_id,
            validity,
            algorithm,
            home,
            fingerprint,
            certificate: output.stdout,
        })
    }

    /// Opaque key identifier recorded in signature records.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Validity window judged against the signing time.
    pub fn validity(&self) -> KeyValidity {
        self.validity
    }

    /// Algorithm name recorded in signature records and entries.
    pub fn algorithm(&self) -> &'static str {
        self.algorithm.name()
    }

    /// Exact signing-key fingerprint in the GnuPG home.
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// The exported binary OpenPGP certificate as lowercase hex,
    /// as keyring entries carry it.
    pub fn public_key_hex(&self) -> String {
        to_hex(&self.certificate)
    }

    /// The unrevoked public entry for this signer.
    pub fn public_key_entry(&self) -> PublicKeyEntry {
        PublicKeyEntry {
            key_id: self.key_id.clone(),
            algorithm: self.algorithm.name().to_owned(),
            public_key: self.public_key_hex(),
            validity: self.validity,
            revoked_at: None,
        }
    }
}

impl fmt::Debug for OpenPgpGpgSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenPgpGpgSigner")
            .field("key_id", &self.key_id)
            .field("algorithm", &self.algorithm.name())
            .field("fingerprint", &self.fingerprint)
            .field("validity", &self.validity)
            .field("secret", &"<gpg custody>")
            .finish()
    }
}

impl Signer for OpenPgpGpgSigner {
    fn key_id(&self) -> &str {
        &self.key_id
    }

    fn algorithm(&self) -> &str {
        self.algorithm.name()
    }

    fn validity(&self) -> KeyValidity {
        self.validity
    }

    fn public_key_hex(&self) -> Option<String> {
        Some(OpenPgpGpgSigner::public_key_hex(self))
    }

    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, String> {
        let local_user = format!("{}!", self.fingerprint);
        let output = run_gpg(
            &self.home,
            &[
                "--pinentry-mode",
                "error",
                "--digest-algo",
                "SHA256",
                "--local-user",
                &local_user,
                "--detach-sign",
                "--output",
                "-",
            ],
            Some(payload),
        )?;
        if !output.status.success() {
            return Err(format!(
                "gpg signing failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            ));
        }
        let signature = output.stdout;
        if signature.is_empty() || signature.len() > MAX_OPENPGP_SIGNATURE_BYTES {
            return Err("gpg produced an out-of-bound signature".to_owned());
        }
        if !openpgp_verify_at(self.algorithm, &self.certificate, payload, &signature, None) {
            return Err("gpg signature did not verify against the exported certificate".to_owned());
        }
        Ok(signature)
    }
}

/// Read a key file under custody judgement: opened once,
/// non-blocking and without following a symbolic link, judged on
/// the opened handle — regular file, bounded size, and on Unix
/// no group, other, or execute permission bits — before any key
/// byte is read. The returned buffer holds secret material; the
/// caller wipes it. Shared by every algorithm's loader so custody
/// cannot drift per algorithm.
fn read_key_file(path: &Path) -> Result<Vec<u8>, KeyringError> {
    let mut file = match open_key_file(path) {
        Ok(file) => file,
        Err(error) => {
            // A refused link is a custody shape refusal, not
            // an I/O failure: the no-follow open fails on a
            // symbolic link, and the link itself is what is
            // refused. The metadata probe only classifies
            // the error; nothing is read through it.
            if std::fs::symlink_metadata(path)
                .is_ok_and(|metadata| metadata.file_type().is_symlink())
            {
                return Err(KeyringError::NotRegularFile {
                    path: path.to_path_buf(),
                });
            }
            return Err(io_error("open seed file", path, error));
        }
    };
    let metadata = file
        .metadata()
        .map_err(|error| io_error("stat seed file", path, error))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(KeyringError::NotRegularFile {
            path: path.to_path_buf(),
        });
    }
    if metadata.len() > MAX_KEY_FILE_BYTES as u64 {
        return Err(KeyringError::InvalidKeyFile {
            path: path.to_path_buf(),
            length: MAX_KEY_FILE_BYTES + 1,
        });
    }
    #[cfg(unix)]
    {
        let mode = metadata.mode() & 0o7777;
        if mode & !0o600 != 0 {
            return Err(KeyringError::LoosePermissions {
                path: path.to_path_buf(),
                mode,
            });
        }
    }

    // Bounded read: one byte past the bound so an over-long
    // file is refused on its actual shape, never truncated
    // into acceptance.
    let mut contents = Vec::new();
    let read = std::io::Read::by_ref(&mut file)
        .take((MAX_KEY_FILE_BYTES + 1) as u64)
        .read_to_end(&mut contents);
    if let Err(error) = read {
        wipe(&mut contents);
        return Err(io_error("read seed file", path, error));
    }
    if contents.len() > MAX_KEY_FILE_BYTES {
        let length = contents.len();
        wipe(&mut contents);
        return Err(KeyringError::InvalidKeyFile {
            path: path.to_path_buf(),
            length,
        });
    }
    Ok(contents)
}

/// Build the file signer a PKCS#8 DER key file holds, dispatching
/// on the algorithm OID inside it. An OID outside the allowlist
/// is refused by name; each allowlisted algorithm then judges
/// its own parameters and size bound before its key is built, so
/// a file cannot smuggle one algorithm's key under another's
/// name or parameters.
fn file_signer_from_pkcs8_der(
    path: &Path,
    key_id: String,
    validity: KeyValidity,
    der: &[u8],
) -> Result<KeyFileSigner, KeyringError> {
    let invalid = || KeyringError::InvalidKeyFile {
        path: path.to_path_buf(),
        length: der.len(),
    };
    use pkcs8::der::Decode as _;
    let info = pkcs8::PrivateKeyInfoRef::from_der(der).map_err(|_| invalid())?;
    let oid = info.algorithm.oid.to_string();
    let algorithm =
        KeyAlgorithm::from_pkcs8_oid(&oid).ok_or(KeyringError::UnsupportedKeyFileAlgorithm {
            path: path.to_path_buf(),
            oid,
        })?;
    if der.len() > algorithm.max_key_file_bytes() {
        return Err(invalid());
    }
    match algorithm {
        KeyAlgorithm::Ed25519 => {
            // RFC 8410: the Ed25519 algorithm parameters must be
            // absent; a file carrying parameters is not the key
            // encoding this module writes or trusts.
            if info.algorithm.parameters.is_some() {
                return Err(invalid());
            }
            let signing_key = SigningKey::from_pkcs8_der(der).map_err(|_| invalid())?;
            Ok(KeyFileSigner::Ed25519(Ed25519FileSigner {
                key_id,
                validity,
                signing_key,
            }))
        }
        // Legacy OpenPGP custody is a GnuPG home, never a PKCS#8
        // file; from_pkcs8_oid names no OID for it, so this arm
        // is unreachable and refuses rather than guessing.
        KeyAlgorithm::OpenPgpRsa | KeyAlgorithm::OpenPgpDsa => Err(invalid()),
    }
}

/// One private key held in a key file, of whichever allowlisted
/// algorithm the file's PKCS#8 OID names. This is the signer
/// custody code loads when it does not know the algorithm ahead
/// of time — during a rotation overlap the successor may be a
/// different algorithm than the predecessor — and
/// [`Ed25519FileSigner`] remains for callers that pin Ed25519.
/// The secret never leaves the inner signer: not cloneable, not
/// serializable, `Debug` redacted.
#[derive(Debug)]
pub enum KeyFileSigner {
    /// An Ed25519 key file.
    Ed25519(Ed25519FileSigner),
}

impl KeyFileSigner {
    /// Load the signer for `key_id` from the key file at `path`,
    /// dispatching on the PKCS#8 algorithm OID inside it. Custody
    /// judgement is [`Ed25519FileSigner::load`]'s: regular file,
    /// permission-restricted on Unix, judged on the opened handle
    /// before any key byte is read.
    pub fn load(
        path: impl AsRef<Path>,
        key_id: impl Into<String>,
        validity: KeyValidity,
    ) -> Result<Self, KeyringError> {
        let path = path.as_ref();
        let key_id = key_id.into();
        validate_key_id(&key_id)?;
        validate_validity(validity)?;
        let mut contents = read_key_file(path)?;
        let loaded = file_signer_from_pkcs8_der(path, key_id, validity, &contents);
        wipe(&mut contents);
        loaded
    }

    /// Opaque key identifier recorded in signature records.
    pub fn key_id(&self) -> &str {
        match self {
            KeyFileSigner::Ed25519(signer) => signer.key_id(),
        }
    }

    /// Algorithm name recorded in signature records and keyring
    /// entries; always one of [`SUPPORTED_KEY_ALGORITHMS`].
    pub fn algorithm(&self) -> &'static str {
        match self {
            KeyFileSigner::Ed25519(_) => KeyAlgorithm::Ed25519.name(),
        }
    }

    /// Validity window judged against the signing time.
    pub fn validity(&self) -> KeyValidity {
        match self {
            KeyFileSigner::Ed25519(signer) => signer.validity(),
        }
    }

    /// The public key as lowercase hex, in the encoding the
    /// algorithm defines, as keyring entries carry it.
    pub fn public_key_hex(&self) -> String {
        match self {
            KeyFileSigner::Ed25519(signer) => signer.public_key_hex(),
        }
    }

    /// The unrevoked public entry for this signer, ready to add
    /// to a [`PublicKeyring`].
    pub fn public_key_entry(&self) -> PublicKeyEntry {
        match self {
            KeyFileSigner::Ed25519(signer) => signer.public_key_entry(),
        }
    }
}

impl Signer for KeyFileSigner {
    fn key_id(&self) -> &str {
        KeyFileSigner::key_id(self)
    }

    fn algorithm(&self) -> &str {
        KeyFileSigner::algorithm(self)
    }

    fn validity(&self) -> KeyValidity {
        KeyFileSigner::validity(self)
    }

    fn public_key_hex(&self) -> Option<String> {
        Some(KeyFileSigner::public_key_hex(self))
    }

    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, String> {
        match self {
            KeyFileSigner::Ed25519(signer) => signer.sign(payload),
        }
    }
}

/// A freshly generated key: the signer holding the seed and the
/// public entry to publish in a [`PublicKeyring`].
#[derive(Debug)]
pub struct GeneratedEd25519Key {
    /// Signer for the generated seed, as loaded from the file.
    pub signer: Ed25519FileSigner,
    /// Unrevoked public entry matching the signer.
    pub entry: PublicKeyEntry,
}

/// Generate a new Ed25519 key from operating-system randomness
/// and write its seed to `path`, returning the signer and its
/// public entry.
///
/// The file is created new — an existing file is refused, never
/// truncated, so generation cannot destroy a key already in
/// custody — with mode `0600` on Unix, set on the opened file
/// before the seed is written, and synced (with its directory,
/// on Unix) before success is reported. A failed write removes
/// the partial file. The
/// containing directory is the caller's custody decision and is
/// not created.
pub fn generate_ed25519_key_file(
    path: impl AsRef<Path>,
    key_id: impl Into<String>,
    validity: KeyValidity,
) -> Result<GeneratedEd25519Key, KeyringError> {
    let path = path.as_ref();
    let key_id = key_id.into();
    validate_key_id(&key_id)?;
    validate_validity(validity)?;

    let mut seed = [0u8; SEED_LEN];
    if let Err(error) = getrandom::fill(&mut seed) {
        wipe(&mut seed);
        return Err(KeyringError::EntropyFailed {
            message: error.to_string(),
        });
    }
    let signer = Ed25519FileSigner::from_seed(key_id, validity, &seed);
    let entry = signer.public_key_entry();

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut file = match options.open(path) {
        Ok(file) => file,
        Err(error) => {
            wipe(&mut seed);
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                return Err(KeyringError::SeedFileExists {
                    path: path.to_path_buf(),
                });
            }
            return Err(io_error("create seed file", path, error));
        }
    };

    let written =
        (|| -> Result<(), KeyringError> {
            #[cfg(unix)]
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|error| io_error("restrict seed file permissions", path, error))?;
            let der = signer.signing_key.to_pkcs8_der().map_err(|error| {
                KeyringError::EncodingFailed {
                    message: error.to_string(),
                }
            })?;
            file.write_all(der.as_bytes())
                .map_err(|error| io_error("write seed file", path, error))?;
            file.sync_all()
                .map_err(|error| io_error("sync seed file", path, error))?;
            #[cfg(unix)]
            {
                let parent = path
                    .parent()
                    .filter(|parent| !parent.as_os_str().is_empty())
                    .unwrap_or_else(|| Path::new("."));
                // The custody directory may itself be a link the
                // operator placed, so it is followed; O_DIRECTORY
                // and O_NONBLOCK keep a swapped-in FIFO or device
                // from hanging the sync.
                let flags = (OPEN_FLAGS & !libc::O_NOFOLLOW) | libc::O_DIRECTORY;
                OpenOptions::new()
                    .read(true)
                    .custom_flags(flags)
                    .open(parent)
                    .and_then(|directory| directory.sync_all())
                    .map_err(|error| io_error("sync seed file directory", path, error))?;
            }
            Ok(())
        })();
    wipe(&mut seed);
    if let Err(error) = written {
        // Best effort: a partial seed file must not be left
        // looking like custody, but only the file this call
        // created is removed — on Unix the path must still name
        // the opened file's device and inode, so a swapped-in
        // replacement is never deleted. The write error is the
        // report either way.
        #[cfg(unix)]
        let ours = file
            .metadata()
            .ok()
            .map(|metadata| file_identity(&metadata));
        drop(file);
        #[cfg(unix)]
        {
            if let Some(identity) = ours
                && std::fs::symlink_metadata(path)
                    .is_ok_and(|metadata| file_identity(&metadata) == identity)
            {
                let _ = std::fs::remove_file(path);
            }
        }
        #[cfg(not(unix))]
        let _ = std::fs::remove_file(path);
        return Err(error);
    }
    Ok(GeneratedEd25519Key { signer, entry })
}

/// A freshly generated key file of an allowlisted algorithm: the
/// signer holding the key and the public entry to publish.
#[derive(Debug)]
pub struct GeneratedKeyFile {
    /// Signer for the generated key, as loaded from the file.
    pub signer: KeyFileSigner,
    /// Unrevoked public entry matching the signer.
    pub entry: PublicKeyEntry,
}

/// Generate a new key of `algorithm` and write it to `path`,
/// dispatching per algorithm. An algorithm outside
/// [`SUPPORTED_KEY_ALGORITHMS`] is refused before anything is
/// written. Custody of the written file is the per-algorithm
/// generator's: created new, never overwriting, mode `0600` on
/// Unix, synced before success.
pub fn generate_key_file(
    algorithm: &str,
    path: impl AsRef<Path>,
    key_id: impl Into<String>,
    validity: KeyValidity,
) -> Result<GeneratedKeyFile, KeyringError> {
    match supported_algorithm(algorithm)? {
        KeyAlgorithm::Ed25519 => {
            let generated = generate_ed25519_key_file(path, key_id, validity)?;
            Ok(GeneratedKeyFile {
                signer: KeyFileSigner::Ed25519(generated.signer),
                entry: generated.entry,
            })
        }
        // Legacy OpenPGP keys are existing distro custody loaded
        // through OpenPgpGpgSigner; minting a fresh RSA/DSA key
        // here would create exactly the weak key the legacy path
        // exists to accommodate, never to proliferate.
        algorithm @ (KeyAlgorithm::OpenPgpRsa | KeyAlgorithm::OpenPgpDsa) => {
            Err(KeyringError::GenerationUnsupported {
                algorithm: algorithm.name().to_owned(),
            })
        }
    }
}

/// The held entry carrying `entry`'s key material under a
/// different key id, when one exists. Material identity is the
/// `(algorithm, public_key)` pair: the same hex under a different
/// algorithm is a different key, while the same pair under two
/// ids is the twin that would defeat revoking either. Material
/// is validated lowercase hex, so string equality is material
/// equality.
///
/// OpenPGP certificates are non-canonical: the same signing
/// key exports different bytes after a UID is added, so legacy
/// material identity is the signing-key fingerprint set, never
/// certificate-byte equality. A twin id carrying any of the
/// same signing keys would defeat revocation. The fingerprint
/// sets are the ones validation computed once per certificate
/// (`held_fingerprints` parallel to `held`), reused here
/// rather than re-inspecting a certificate per comparison.
fn duplicate_material<'a>(
    held: &'a [PublicKeyEntry],
    held_fingerprints: &[Vec<String>],
    entry: &PublicKeyEntry,
    entry_fingerprints: &[String],
) -> Option<&'a PublicKeyEntry> {
    held.iter()
        .zip(held_fingerprints)
        .find(|(held, held_fingerprints)| {
            held.key_id != entry.key_id
                && ((held.algorithm == entry.algorithm && held.public_key == entry.public_key)
                    || (!entry_fingerprints.is_empty()
                        && held_fingerprints
                            .iter()
                            .any(|fingerprint| entry_fingerprints.contains(fingerprint))))
        })
        .map(|(held, _)| held)
}

/// Signing-key fingerprints a listed certificate carries: the
/// non-revoked signing-capable keys, primary and subkey alike.
/// Expiry does not remove a fingerprint: an expired signing
/// key under a twin id is still the same material.
fn signing_fingerprints_of(keys: &[ListedOpenPgpKey]) -> Vec<String> {
    keys.iter()
        .filter(|key| listed_key_can_sign(key))
        .filter_map(|key| key.fingerprint.clone())
        .collect()
}

/// Whether a signer's offered material is the current
/// entry's material. Modern encodings are canonical, so byte
/// equality is identity. Legacy OpenPGP certificates are
/// not: the same signing key exports different bytes after a
/// UID is added, so legacy identity is the signing-key
/// fingerprint set, the same identity duplicate-material
/// judgement uses. Exact bytes still bind without a
/// certificate inspection; differing bytes bind only when
/// the inspected certificate carries exactly the entry's
/// signing fingerprints under the entry's algorithm.
fn current_material_matches(
    entry: &PublicKeyEntry,
    entry_fingerprints: &[String],
    signer_material: Option<&str>,
) -> bool {
    let Some(signer_material) = signer_material else {
        return false;
    };
    if signer_material == entry.public_key {
        return true;
    }
    let Some(algorithm) =
        KeyAlgorithm::from_name(&entry.algorithm).filter(|algorithm| algorithm.is_legacy_openpgp())
    else {
        return false;
    };
    if entry_fingerprints.is_empty() {
        return false;
    }
    let Some(bytes) = decode_hex_bounded(signer_material, MAX_OPENPGP_CERT_BYTES) else {
        return false;
    };
    let Some((cert_algorithm, keys)) = inspect_openpgp_certificate(&bytes) else {
        return false;
    };
    if cert_algorithm != algorithm {
        return false;
    }
    let signer_fingerprints: std::collections::BTreeSet<String> =
        signing_fingerprints_of(&keys).into_iter().collect();
    let entry_fingerprints: std::collections::BTreeSet<&str> =
        entry_fingerprints.iter().map(String::as_str).collect();
    signer_fingerprints.len() == entry_fingerprints.len()
        && signer_fingerprints
            .iter()
            .all(|fingerprint| entry_fingerprints.contains(fingerprint.as_str()))
}

/// Every public key a consumer trusts, plus which of them is the
/// current signing key. Entries are held sorted by key id; the
/// current key, when set, is always one of the entries and never
/// a revoked one — revoking the current key clears the current
/// designation, so a keyring with no current key signs nothing
/// until rotation names a successor. No two entries carry the
/// same public key material: a twin id for one key would keep
/// verifying records after the original id is revoked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKeyring {
    current_key_id: Option<String>,
    entries: Vec<PublicKeyEntry>,
    /// Signing-key fingerprints per entry, parallel to
    /// `entries`, computed once when the entry was validated
    /// into the keyring. Duplicate-material checks reuse them
    /// instead of re-inspecting every held certificate (a
    /// fresh GnuPG home and process per inspection) on each
    /// construction or addition.
    signing_fingerprints: Vec<Vec<String>>,
}

impl PublicKeyring {
    /// A keyring over `entries` (any order; held sorted by key
    /// id) with `current_key_id` as the signing key, or `None`
    /// for a verification-only keyring. Duplicate key ids,
    /// duplicate public key material under two ids, a current
    /// key that is not an entry, and a revoked current key are
    /// refused.
    pub fn new(
        entries: Vec<PublicKeyEntry>,
        current_key_id: Option<String>,
    ) -> Result<Self, KeyringError> {
        // Validate once per entry, keeping the signing
        // fingerprints that validation's one certificate
        // inspection computed; sorting carries them with their
        // entries.
        let mut validated: Vec<(PublicKeyEntry, Vec<String>)> = Vec::with_capacity(entries.len());
        for entry in entries {
            let fingerprints = entry.validate_with_fingerprints()?;
            validated.push((entry, fingerprints));
        }
        validated.sort_by(|a, b| a.0.key_id.cmp(&b.0.key_id));
        let (entries, signing_fingerprints): (Vec<_>, Vec<_>) = validated.into_iter().unzip();
        for pair in entries.windows(2) {
            if pair[0].key_id == pair[1].key_id {
                return Err(KeyringError::DuplicateKey {
                    key_id: pair[0].key_id.clone(),
                });
            }
        }
        for (index, entry) in entries.iter().enumerate() {
            if let Some(existing) = duplicate_material(
                &entries[..index],
                &signing_fingerprints[..index],
                entry,
                &signing_fingerprints[index],
            ) {
                return Err(KeyringError::DuplicateKeyMaterial {
                    key_id: entry.key_id.clone(),
                    existing_key_id: existing.key_id.clone(),
                });
            }
        }
        let keyring = PublicKeyring {
            current_key_id: None,
            entries,
            signing_fingerprints,
        };
        match current_key_id {
            None => Ok(keyring),
            Some(key_id) => {
                let mut keyring = keyring;
                keyring.set_current(&key_id)?;
                Ok(keyring)
            }
        }
    }

    /// All entries, sorted by key id.
    pub fn entries(&self) -> &[PublicKeyEntry] {
        &self.entries
    }

    /// The current signing key id, when one is designated.
    pub fn current_key_id(&self) -> Option<&str> {
        self.current_key_id.as_deref()
    }

    /// The entry for `key_id`, when the keyring holds it.
    pub fn get(&self, key_id: &str) -> Option<&PublicKeyEntry> {
        self.entries
            .binary_search_by(|entry| entry.key_id.as_str().cmp(key_id))
            .ok()
            .map(|index| &self.entries[index])
    }

    /// The current signing key's entry, when one is designated.
    pub fn current_entry(&self) -> Option<&PublicKeyEntry> {
        self.current_key_id
            .as_deref()
            .and_then(|key_id| self.get(key_id))
    }

    /// Add an entry, keeping the keyring sorted. A key id
    /// already held is refused: replacing key material under an
    /// existing id would silently change what past records
    /// verify against, so rotation always mints a new id. The
    /// same material under a new id is refused too: it would
    /// keep verifying after the held id is revoked.
    pub fn add_entry(&mut self, entry: PublicKeyEntry) -> Result<(), KeyringError> {
        let fingerprints = entry.validate_with_fingerprints()?;
        if let Some(existing) = duplicate_material(
            &self.entries,
            &self.signing_fingerprints,
            &entry,
            &fingerprints,
        ) {
            return Err(KeyringError::DuplicateKeyMaterial {
                key_id: entry.key_id,
                existing_key_id: existing.key_id.clone(),
            });
        }
        match self
            .entries
            .binary_search_by(|held| held.key_id.cmp(&entry.key_id))
        {
            Ok(_) => Err(KeyringError::DuplicateKey {
                key_id: entry.key_id,
            }),
            Err(index) => {
                self.entries.insert(index, entry);
                self.signing_fingerprints.insert(index, fingerprints);
                Ok(())
            }
        }
    }

    /// Designate an existing, unrevoked entry as the current
    /// signing key. This is the rotation step: add the successor
    /// entry, name it current, and records signed by the
    /// predecessor keep verifying by key id.
    pub fn set_current(&mut self, key_id: &str) -> Result<(), KeyringError> {
        validate_key_id(key_id)?;
        let entry = self.get(key_id).ok_or_else(|| KeyringError::UnknownKey {
            key_id: key_id.to_owned(),
        })?;
        if let Some(revoked_at) = entry.revoked_at {
            return Err(KeyringError::CurrentKeyRevoked {
                key_id: key_id.to_owned(),
                revoked_at,
            });
        }
        self.current_key_id = Some(key_id.to_owned());
        Ok(())
    }

    /// Drop the current designation; the keyring then signs
    /// nothing until [`PublicKeyring::set_current`] names a key.
    pub fn clear_current(&mut self) {
        self.current_key_id = None;
    }

    /// Revoke the entry for `key_id` at `revoked_at`. Records
    /// claiming a signing time at or after that instant are
    /// refused from then on; earlier records still verify.
    /// Revoking the current key also clears the current
    /// designation, so an emergency revocation takes effect in
    /// one step. Re-revoking at a different time is refused, as
    /// on [`PublicKeyEntry::revoked`].
    pub fn revoke(&mut self, key_id: &str, revoked_at: i64) -> Result<(), KeyringError> {
        let index = self
            .entries
            .binary_search_by(|entry| entry.key_id.as_str().cmp(key_id))
            .map_err(|_| KeyringError::UnknownKey {
                key_id: key_id.to_owned(),
            })?;
        if let Some(existing) = self.entries[index].revoked_at {
            if existing != revoked_at {
                return Err(KeyringError::AlreadyRevoked {
                    key_id: key_id.to_owned(),
                    revoked_at: existing,
                });
            }
            return Ok(());
        }
        self.entries[index].revoked_at = Some(revoked_at);
        if self.current_key_id.as_deref() == Some(key_id) {
            self.current_key_id = None;
        }
        Ok(())
    }

    /// Sign a publish set with the current key at `signed_at`.
    /// The offered signer — any [`Signer`], file custody or an
    /// external service — must be the current key in identity,
    /// algorithm, material, and validity window (legacy
    /// OpenPGP material binds by signing-key fingerprint set,
    /// since certificate bytes are non-canonical): a rotated-out
    /// signer, a signer of a different algorithm, one that does
    /// not expose its public material for the binding check, or a
    /// different key wearing the current id is refused before
    /// anything is signed. The signing time must fall inside the
    /// key's validity window and before any revocation.
    pub fn sign_publish_set_with_current(
        &self,
        signer: &dyn Signer,
        set: &PublishSet,
        signed_at: i64,
    ) -> Result<SignatureRecord, KeyringError> {
        let current_key_id = self
            .current_key_id
            .as_deref()
            .ok_or(KeyringError::NoCurrentKey)?;
        if signer.key_id() != current_key_id {
            return Err(KeyringError::CurrentKeyMismatch {
                current_key_id: current_key_id.to_owned(),
                signer_key_id: signer.key_id().to_owned(),
            });
        }
        // The current designation only ever names a held entry;
        // a missing one is still a refusal, never a panic.
        let entry_index = self
            .entries
            .binary_search_by(|entry| entry.key_id.as_str().cmp(current_key_id))
            .map_err(|_| KeyringError::UnknownKey {
                key_id: current_key_id.to_owned(),
            })?;
        let entry = &self.entries[entry_index];
        if signer.algorithm() != entry.algorithm {
            return Err(KeyringError::CurrentKeyAlgorithmMismatch {
                key_id: current_key_id.to_owned(),
                entry_algorithm: entry.algorithm.clone(),
                signer_algorithm: signer.algorithm().to_owned(),
            });
        }
        if !current_material_matches(
            entry,
            &self.signing_fingerprints[entry_index],
            signer.public_key_hex().as_deref(),
        ) {
            return Err(KeyringError::CurrentKeyMaterialMismatch {
                key_id: current_key_id.to_owned(),
            });
        }
        if signer.validity() != entry.validity {
            return Err(KeyringError::CurrentKeyValidityMismatch {
                key_id: current_key_id.to_owned(),
            });
        }
        if let Some(revoked_at) = entry.revoked_at
            && signed_at >= revoked_at
        {
            return Err(KeyringError::RevokedKey {
                key_id: current_key_id.to_owned(),
                revoked_at,
                signed_at,
            });
        }
        crate::sign_publish_set(signer, set, signed_at).map_err(KeyringError::from)
    }

    /// Verify a signature record against a publish set by the
    /// record's key id. An unknown key id and a record claiming
    /// a signing time at or after its key's revocation are
    /// refused here; algorithm, validity-at-signing, index
    /// digest, and the signature itself are judged by the trait
    /// layer against the looked-up entry. A key that expired or
    /// was revoked after the claimed signing time still verifies
    /// its earlier records.
    pub fn verify_publish_set(
        &self,
        set: &PublishSet,
        record: &SignatureRecord,
    ) -> Result<(), KeyringError> {
        record.validate().map_err(KeyringError::from)?;
        let entry = self
            .get(&record.key_id)
            .ok_or_else(|| KeyringError::UnknownKey {
                key_id: record.key_id.clone(),
            })?;
        if let Some(revoked_at) = entry.revoked_at
            && record.signed_at >= revoked_at
        {
            return Err(KeyringError::RevokedKey {
                key_id: record.key_id.clone(),
                revoked_at,
                signed_at: record.signed_at,
            });
        }
        crate::verify_publish_set(entry, set, record).map_err(KeyringError::from)
    }

    /// Deterministic text form: header line, a `current=` line
    /// (empty when no key is designated), then one six-line
    /// `field=value` block per entry in key-id order, every line
    /// newline-terminated. The same keyring always serializes to
    /// the same bytes.
    pub fn to_canonical_text(&self) -> String {
        let mut text = format!(
            "{KEYRING_HEADER}\ncurrent={}\n",
            self.current_key_id.as_deref().unwrap_or_default()
        );
        for entry in &self.entries {
            text.push_str(&format!(
                "key_id={}\nalgorithm={}\npublic_key={}\nnot_before={}\nnot_after={}\nrevoked_at={}\n",
                entry.key_id,
                entry.algorithm,
                entry.public_key,
                entry.validity.not_before,
                entry.validity.not_after,
                entry
                    .revoked_at
                    .map(|revoked_at| revoked_at.to_string())
                    .unwrap_or_default(),
            ));
        }
        text
    }

    /// Parse the canonical text form. Anything that is not
    /// exactly what [`PublicKeyring::to_canonical_text`] emits —
    /// unsorted entries, reordered or extra lines, or
    /// non-canonical numbers — is refused rather than
    /// normalized as [`KeyringError::MalformedKeyring`]. A
    /// semantically invalid keyring (duplicate entries, invalid
    /// key material, a current key that is unknown or revoked)
    /// keeps its typed [`PublicKeyring::new`] error, so the
    /// operator corrects the field that is actually wrong.
    pub fn from_canonical_text(text: &str) -> Result<Self, KeyringError> {
        let malformed = |reason| KeyringError::MalformedKeyring(reason);
        // Every line, the last included, must be
        // newline-terminated; collect them stripped so the entry
        // loop can peek for another block.
        let mut collected = Vec::new();
        for line in text.split_inclusive('\n') {
            collected.push(
                line.strip_suffix('\n')
                    .ok_or_else(|| malformed("line is not newline-terminated"))?,
            );
        }
        let mut lines = collected.into_iter();
        fn required<'a>(
            lines: &mut std::vec::IntoIter<&'a str>,
            reason: &'static str,
        ) -> Result<&'a str, KeyringError> {
            lines.next().ok_or(KeyringError::MalformedKeyring(reason))
        }
        if required(&mut lines, "missing header line")? != KEYRING_HEADER {
            return Err(malformed("unknown header line"));
        }
        let field = |line: &str, name: &str| -> Result<String, KeyringError> {
            line.strip_prefix(name)
                .and_then(|rest| rest.strip_prefix('='))
                .map(str::to_owned)
                .ok_or_else(|| malformed("field line out of order or missing"))
        };
        let current = field(required(&mut lines, "missing current line")?, "current")?;
        let current_key_id = if current.is_empty() {
            None
        } else {
            Some(current)
        };

        let mut entries = Vec::new();
        while let Some(first) = lines.next() {
            let key_id = field(first, "key_id")?;
            let algorithm = field(required(&mut lines, "missing algorithm line")?, "algorithm")?;
            let public_key = field(
                required(&mut lines, "missing public_key line")?,
                "public_key",
            )?;
            let not_before = field(
                required(&mut lines, "missing not_before line")?,
                "not_before",
            )?
            .parse::<i64>()
            .map_err(|_| malformed("not_before is not an integer"))?;
            let not_after = field(required(&mut lines, "missing not_after line")?, "not_after")?
                .parse::<i64>()
                .map_err(|_| malformed("not_after is not an integer"))?;
            let revoked_at = field(
                required(&mut lines, "missing revoked_at line")?,
                "revoked_at",
            )?;
            let revoked_at = if revoked_at.is_empty() {
                None
            } else {
                Some(
                    revoked_at
                        .parse::<i64>()
                        .map_err(|_| malformed("revoked_at is not an integer"))?,
                )
            };
            entries.push(PublicKeyEntry {
                key_id,
                algorithm,
                public_key,
                validity: KeyValidity {
                    not_before,
                    not_after,
                },
                revoked_at,
            });
        }

        let keyring = PublicKeyring::new(entries, current_key_id)?;
        // Exactness: the input must be byte-identical to the
        // canonical serialization of the parsed keyring. This is
        // what refuses unsorted entries and non-canonical numbers
        // that parsed successfully above.
        if keyring.to_canonical_text() != text {
            return Err(malformed("not in canonical form"));
        }
        Ok(keyring)
    }
}

/// Why key custody, keyring construction, signing with the
/// current key, or keyring verification refused. No variant
/// carries seed material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyringError {
    /// A key id or other name field is malformed.
    Invalid(SchedulerError),
    /// The trait signing layer refused.
    Signing(SigningError),
    /// A seed file operation failed.
    Io {
        /// Operation that failed, such as `open seed file`.
        operation: &'static str,
        /// Seed file path involved.
        path: PathBuf,
        /// Kind of the underlying I/O error.
        kind: std::io::ErrorKind,
        /// The underlying I/O error's report.
        message: String,
    },
    /// The seed path is not a regular file.
    NotRegularFile {
        /// Seed file path involved.
        path: PathBuf,
    },
    /// The seed file carries group, other, or execute permission
    /// bits. Unix only; the variant exists on every platform so
    /// callers match one error type.
    LoosePermissions {
        /// Seed file path involved.
        path: PathBuf,
        /// Permission bits found, including setuid/setgid/sticky.
        mode: u32,
    },
    /// The key file does not hold a PKCS#8 DER private key for an
    /// allowlisted algorithm within that algorithm's size bound.
    InvalidKeyFile {
        /// Seed file path involved.
        path: PathBuf,
        /// Length found, capped at one past the size bound.
        length: usize,
    },
    /// Generation was asked to write over an existing file.
    SeedFileExists {
        /// Seed file path involved.
        path: PathBuf,
    },
    /// Operating-system randomness was unavailable for key
    /// generation.
    EntropyFailed {
        /// The randomness source's report.
        message: String,
    },
    /// Encoding a generated key as PKCS#8 DER failed. Distinct
    /// from [`KeyringError::EntropyFailed`]: the key exists, its
    /// serialization does not.
    EncodingFailed {
        /// The encoder's report.
        message: String,
    },
    /// An entry or generation request names an algorithm outside
    /// [`SUPPORTED_KEY_ALGORITHMS`].
    UnsupportedAlgorithm {
        /// Algorithm named.
        algorithm: String,
    },
    /// A key file's PKCS#8 algorithm OID names an algorithm
    /// outside [`SUPPORTED_KEY_ALGORITHMS`].
    UnsupportedKeyFileAlgorithm {
        /// Key file path involved.
        path: PathBuf,
        /// Algorithm OID found, dotted form.
        oid: String,
    },
    /// A keyring entry's public key is not a valid key in the
    /// encoding its algorithm defines.
    InvalidPublicKey {
        /// Key id of the entry.
        key_id: String,
    },
    /// Two entries carry the same key id.
    DuplicateKey {
        /// Key id named twice.
        key_id: String,
    },
    /// Two entries carry the same public key material under
    /// different key ids, which would defeat revoking either.
    DuplicateKeyMaterial {
        /// Key id being added.
        key_id: String,
        /// Key id already holding the same material.
        existing_key_id: String,
    },
    /// No entry carries the named key id.
    UnknownKey {
        /// Key id that was looked up.
        key_id: String,
    },
    /// Signing was asked of a keyring with no current key.
    NoCurrentKey,
    /// The offered signer is not the current key.
    CurrentKeyMismatch {
        /// Key id the keyring designates current.
        current_key_id: String,
        /// Key id of the signer offered.
        signer_key_id: String,
    },
    /// The offered signer carries the current key id but a
    /// different algorithm than the keyring entry.
    CurrentKeyAlgorithmMismatch {
        /// Current key id.
        key_id: String,
        /// Algorithm the keyring entry names.
        entry_algorithm: String,
        /// Algorithm the signer offered.
        signer_algorithm: String,
    },
    /// The offered signer carries the current key id and
    /// algorithm but different key material than the keyring
    /// entry, or exposes no material to bind against it.
    CurrentKeyMaterialMismatch {
        /// Current key id.
        key_id: String,
    },
    /// The offered signer carries the current key id and material
    /// but a different validity window than the keyring entry.
    CurrentKeyValidityMismatch {
        /// Current key id.
        key_id: String,
    },
    /// A revoked key was designated current.
    CurrentKeyRevoked {
        /// Key id designated.
        key_id: String,
        /// Its revocation time, Unix seconds.
        revoked_at: i64,
    },
    /// The record claims a signing time at or after its key's
    /// revocation.
    RevokedKey {
        /// Key id of the record or signer.
        key_id: String,
        /// Revocation time, Unix seconds.
        revoked_at: i64,
        /// Claimed signing time judged, Unix seconds.
        signed_at: i64,
    },
    /// The key is already revoked at a different time.
    AlreadyRevoked {
        /// Key id revoked again.
        key_id: String,
        /// Standing revocation time, Unix seconds.
        revoked_at: i64,
    },
    /// Canonical keyring text is not in canonical form.
    MalformedKeyring(&'static str),
    /// System GnuPG custody for a legacy OpenPGP key refused:
    /// no such secret key, not RSA/DSA signing material, or the
    /// certificate could not be exported and judged. Carries
    /// GnuPG's own report, never key material.
    OpenPgp {
        /// What GnuPG or the custody judgement reported.
        message: String,
    },
    /// Generation was asked for an allowlisted algorithm whose
    /// keys are existing external custody, never minted here.
    GenerationUnsupported {
        /// Algorithm named.
        algorithm: String,
    },
}

impl fmt::Display for KeyringError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyringError::Invalid(error) => write!(f, "{error}"),
            KeyringError::Signing(error) => write!(f, "{error}"),
            KeyringError::Io {
                operation,
                path,
                message,
                ..
            } => write!(f, "{operation} {}: {message}", path.display()),
            KeyringError::NotRegularFile { path } => {
                write!(f, "seed file {} is not a regular file", path.display())
            }
            KeyringError::LoosePermissions { path, mode } => write!(
                f,
                "seed file {} has loose permissions {mode:04o}; \
                 group, other, and execute bits must be clear",
                path.display()
            ),
            KeyringError::InvalidKeyFile { path, length } => write!(
                f,
                "key file {} holds {length} bytes, not a PKCS#8 private key \
                 for a supported algorithm",
                path.display()
            ),
            KeyringError::SeedFileExists { path } => {
                write!(f, "seed file {} already exists", path.display())
            }
            KeyringError::EntropyFailed { message } => {
                write!(f, "key generation randomness failed: {message}")
            }
            KeyringError::EncodingFailed { message } => {
                write!(f, "encoding the generated key failed: {message}")
            }
            KeyringError::UnsupportedAlgorithm { algorithm } => {
                write!(f, "unsupported key algorithm {algorithm}")
            }
            KeyringError::UnsupportedKeyFileAlgorithm { path, oid } => write!(
                f,
                "key file {} carries unsupported algorithm OID {oid}",
                path.display()
            ),
            KeyringError::InvalidPublicKey { key_id } => {
                write!(
                    f,
                    "public key for {key_id} is not a valid key for its algorithm"
                )
            }
            KeyringError::DuplicateKey { key_id } => {
                write!(f, "key {key_id} is named twice in the keyring")
            }
            KeyringError::DuplicateKeyMaterial {
                key_id,
                existing_key_id,
            } => write!(
                f,
                "key {key_id} carries the same public key material as {existing_key_id}"
            ),
            KeyringError::UnknownKey { key_id } => {
                write!(f, "keyring holds no key {key_id}")
            }
            KeyringError::NoCurrentKey => {
                write!(f, "keyring designates no current signing key")
            }
            KeyringError::CurrentKeyMismatch {
                current_key_id,
                signer_key_id,
            } => write!(
                f,
                "current key is {current_key_id}, signer offered is {signer_key_id}"
            ),
            KeyringError::CurrentKeyAlgorithmMismatch {
                key_id,
                entry_algorithm,
                signer_algorithm,
            } => write!(
                f,
                "signer for current key {key_id} is {signer_algorithm}, \
                 the keyring entry is {entry_algorithm}"
            ),
            KeyringError::CurrentKeyMaterialMismatch { key_id } => write!(
                f,
                "signer for current key {key_id} holds different key material than the keyring"
            ),
            KeyringError::CurrentKeyValidityMismatch { key_id } => write!(
                f,
                "signer for current key {key_id} holds a different validity window than the keyring"
            ),
            KeyringError::CurrentKeyRevoked { key_id, revoked_at } => write!(
                f,
                "key {key_id} was revoked at {revoked_at} and cannot be current"
            ),
            KeyringError::RevokedKey {
                key_id,
                revoked_at,
                signed_at,
            } => write!(
                f,
                "key {key_id} was revoked at {revoked_at}, at or before signing time {signed_at}"
            ),
            KeyringError::AlreadyRevoked { key_id, revoked_at } => {
                write!(f, "key {key_id} is already revoked at {revoked_at}")
            }
            KeyringError::MalformedKeyring(reason) => {
                write!(f, "malformed keyring: {reason}")
            }
            KeyringError::OpenPgp { message } => {
                write!(f, "legacy OpenPGP custody refused: {message}")
            }
            KeyringError::GenerationUnsupported { algorithm } => {
                write!(
                    f,
                    "{algorithm} keys are existing GnuPG custody and are not generated here"
                )
            }
        }
    }
}

impl std::error::Error for KeyringError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            KeyringError::Invalid(error) => Some(error),
            KeyringError::Signing(error) => Some(error),
            _ => None,
        }
    }
}

impl From<SchedulerError> for KeyringError {
    fn from(error: SchedulerError) -> Self {
        KeyringError::Invalid(error)
    }
}

impl From<SigningError> for KeyringError {
    fn from(error: SigningError) -> Self {
        KeyringError::Signing(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(key_id: &str, algorithm: &str, public_key: &str) -> PublicKeyEntry {
        PublicKeyEntry {
            key_id: key_id.to_owned(),
            algorithm: algorithm.to_owned(),
            public_key: public_key.to_owned(),
            validity: KeyValidity {
                not_before: 1_000,
                not_after: 2_000,
            },
            revoked_at: None,
        }
    }

    #[cfg(unix)]
    #[test]
    fn temp_gpg_home_is_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let home = TempGpgHome::new().expect("temp gpg home");
        assert_eq!(
            std::fs::metadata(&home.path).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    #[test]
    fn duplicate_material_is_keyed_by_algorithm_and_public_key() {
        let held = vec![entry("key-old", ED25519_ALGORITHM, &"ab".repeat(32))];
        let held_fingerprints = vec![Vec::new()];
        // Same algorithm and material under a twin id duplicates.
        let twin = entry("key-twin", ED25519_ALGORITHM, &"ab".repeat(32));
        assert_eq!(
            duplicate_material(&held, &held_fingerprints, &twin, &[])
                .map(|held| held.key_id.as_str()),
            Some("key-old")
        );
        // The same hex under a different algorithm is a different
        // key, not a twin: material identity includes the
        // algorithm that defines the encoding.
        let other_algorithm = entry("key-twin", "ml-dsa-65+ed25519", &"ab".repeat(32));
        assert_eq!(
            duplicate_material(&held, &held_fingerprints, &other_algorithm, &[]),
            None
        );
        // The same id re-offering its own material is the
        // duplicate-id refusal's business, not this one's.
        let itself = entry("key-old", ED25519_ALGORITHM, &"ab".repeat(32));
        assert_eq!(
            duplicate_material(&held, &held_fingerprints, &itself, &[]),
            None
        );
    }

    #[test]
    fn duplicate_material_matches_legacy_signing_fingerprints() {
        // Non-canonical certificate bytes differ, but a shared
        // signing fingerprint is the same material under a twin
        // id. The fingerprint sets are the ones validation
        // computed once; the check itself inspects nothing.
        let fingerprint = "A".repeat(40);
        let held = vec![entry("key-old", OPENPGP_RSA_ALGORITHM, &"ab".repeat(64))];
        let held_fingerprints = vec![vec![fingerprint.clone()]];
        let twin = entry("key-twin", OPENPGP_RSA_ALGORITHM, &"cd".repeat(64));
        assert_eq!(
            duplicate_material(
                &held,
                &held_fingerprints,
                &twin,
                std::slice::from_ref(&fingerprint),
            )
            .map(|held| held.key_id.as_str()),
            Some("key-old")
        );
        // A distinct signing key is not a twin, and a legacy
        // entry with no computed fingerprints does not match on
        // fingerprints alone.
        let distinct = entry("key-twin", OPENPGP_RSA_ALGORITHM, &"cd".repeat(64));
        assert_eq!(
            duplicate_material(&held, &held_fingerprints, &distinct, &["B".repeat(40)]),
            None
        );
        assert_eq!(
            duplicate_material(&held, &held_fingerprints, &distinct, &[]),
            None
        );
    }

    #[test]
    fn validsig_accepts_optional_trailing_primary_fingerprint() {
        let signing = "A".repeat(40);
        let primary = "B".repeat(40);
        let fingerprints = [signing.as_str()];
        // Complete through sig-class: 11 fields with the status
        // prefix, the form doc/DETAILS documents when the
        // optional primary fingerprint is absent.
        let without_primary =
            format!("[GNUPG:] VALIDSIG {signing} 2026-01-01 1767225600 0 4 0 1 8 00");
        assert!(validsig_matches(
            &without_primary,
            &fingerprints,
            KeyAlgorithm::OpenPgpRsa
        ));
        // The same line carrying the trailing primary
        // fingerprint: 12 fields.
        let with_primary = format!("{without_primary} {primary}");
        assert!(validsig_matches(
            &with_primary,
            &fingerprints,
            KeyAlgorithm::OpenPgpRsa
        ));
        // The retained field checks still refuse: unknown
        // signing fingerprint, wrong hash, wrong sig-class,
        // wrong algorithm, a truncated line, and a line longer
        // than the documented form.
        for line in [
            format!("[GNUPG:] VALIDSIG {primary} 2026-01-01 1767225600 0 4 0 1 8 00"),
            format!("[GNUPG:] VALIDSIG {signing} 2026-01-01 1767225600 0 4 0 1 2 00"),
            format!("[GNUPG:] VALIDSIG {signing} 2026-01-01 1767225600 0 4 0 1 8 01"),
            format!("[GNUPG:] VALIDSIG {signing} 2026-01-01 1767225600 0 4 0 17 8 00"),
            format!("[GNUPG:] VALIDSIG {signing} 2026-01-01 1767225600 0 4 0 1 8"),
            format!("{with_primary} extra"),
        ] {
            assert!(
                !validsig_matches(&line, &fingerprints, KeyAlgorithm::OpenPgpRsa),
                "{line}"
            );
        }
    }

    #[test]
    fn gnupg_location_is_explicit_and_never_a_path_fallback() {
        // No candidate exists: a clear refusal naming the
        // searched locations, never a bare "gpg" for PATH.
        let missing = vec![
            PathBuf::from("/nonexistent-buildcrab-test/gpg"),
            PathBuf::from("/also-nonexistent-buildcrab-test/gpg"),
        ];
        let error = locate_gnupg_program("gpg", &missing).unwrap_err();
        assert!(error.contains("cannot locate system gpg"), "{error}");
        assert!(error.contains("/nonexistent-buildcrab-test/gpg"), "{error}");
        assert!(error.contains("PATH is not searched"), "{error}");
        // The first existing candidate wins.
        let dir = std::env::temp_dir().join(format!(
            "buildcrab-keyring-unit-{}-locate",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let present = dir.join("gpg");
        std::fs::write(&present, b"not a real gpg").unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&present, std::fs::Permissions::from_mode(0o755)).unwrap();
        let candidates = vec![missing[0].clone(), present.clone()];
        assert_eq!(locate_gnupg_program("gpg", &candidates).unwrap(), present);
        // A present but not executable file at an earlier
        // location does not shadow a working later one, and
        // alone it is named in the refusal instead of being
        // spawned into an anonymous permission failure.
        #[cfg(unix)]
        {
            let shadow = dir.join("shadow-gpg");
            std::fs::write(&shadow, b"not executable").unwrap();
            std::fs::set_permissions(&shadow, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert_eq!(
                locate_gnupg_program("gpg", &[shadow.clone(), present.clone()]).unwrap(),
                present
            );
            let error = locate_gnupg_program("gpg", std::slice::from_ref(&shadow)).unwrap_err();
            assert!(error.contains("not executable"), "{error}");
            assert!(error.contains(&shadow.display().to_string()), "{error}");
        }
        // Every platform candidate is an absolute system
        // location, never a bare program name.
        for name in ["gpg", "gpgconf"] {
            for candidate in gnupg_candidates(name) {
                assert!(candidate.is_absolute(), "{}", candidate.display());
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn child_that_never_reads_input_times_out_and_is_reaped() {
        // A payload far larger than the pipe buffer, a child
        // that never reads stdin: input delivery is inside the
        // deadline, so this refuses promptly instead of
        // blocking in write_all, and the child is killed and
        // reaped rather than left running its full sleep.
        let payload = vec![b'x'; 1024 * 1024];
        let mut command = Command::new("/bin/sleep");
        command
            .arg("30")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let started = std::time::Instant::now();
        let error = run_child_bounded(
            &mut command,
            Some(&payload),
            std::time::Duration::from_millis(300),
            "gpg",
        )
        .unwrap_err();
        assert!(error.contains("timed out"), "{error}");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "deadline was not enforced: {:?}",
            started.elapsed()
        );
    }

    #[cfg(unix)]
    #[test]
    fn child_write_failure_kills_and_reaps() {
        // The child exits without reading; delivering a payload
        // larger than the pipe buffer fails, and the failure is
        // reported instead of hanging or succeeding.
        let payload = vec![b'x'; 1024 * 1024];
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", "exit 3"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let started = std::time::Instant::now();
        let error = run_child_bounded(
            &mut command,
            Some(&payload),
            std::time::Duration::from_secs(10),
            "gpg",
        )
        .unwrap_err();
        assert!(error.contains("cannot write to gpg"), "{error}");
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }

    #[cfg(unix)]
    #[test]
    fn child_outputs_drain_while_input_is_delivered() {
        // cat echoes the payload: without concurrent draining,
        // writing before reading deadlocks once both pipe
        // buffers fill. The payload is larger than a pipe
        // buffer and inside the capture cap, so it round-trips
        // whole.
        let payload = vec![b'x'; 128 * 1024];
        let mut command = Command::new("/bin/cat");
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let output = run_child_bounded(
            &mut command,
            Some(&payload),
            std::time::Duration::from_secs(10),
            "gpg",
        )
        .unwrap();
        assert!(output.status.success());
        assert_eq!(output.stdout, payload);

        // Output past the capture cap is drained and refused
        // whole, never truncated into acceptance and never
        // deadlocking the writer against a stopped reader.
        let payload = vec![b'x'; 1024 * 1024];
        let mut command = Command::new("/bin/cat");
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let started = std::time::Instant::now();
        let error = run_child_bounded(
            &mut command,
            Some(&payload),
            std::time::Duration::from_secs(10),
            "gpg",
        )
        .unwrap_err();
        assert!(error.contains("more than"), "{error}");
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }

    #[cfg(unix)]
    #[test]
    fn descendant_holding_stdout_does_not_leave_a_lingering_reader() {
        // The child exits at once; a descendant holds stdout
        // open and silent past the deadline, then writes. The
        // run refuses at its deadline and the reader thread
        // must stop and close its pipe end promptly after the
        // return, so the descendant's late write meets a
        // closed pipe instead of a detached reader still
        // draining it.
        let dir = std::env::temp_dir().join(format!(
            "buildcrab-keyring-unit-{}-lingering-reader",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let marker = dir.join("marker");
        let mut command = Command::new("/bin/sh");
        command
            .args([
                "-c",
                "(sleep 2; if /usr/bin/printf late; then echo ok > \"$1\"; \
                 else echo epipe > \"$1\"; fi) & exit 0",
                "sh",
            ])
            .arg(&marker)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let started = std::time::Instant::now();
        let error = run_child_bounded(
            &mut command,
            None,
            std::time::Duration::from_millis(300),
            "gpg",
        )
        .unwrap_err();
        assert!(error.contains("timed out"), "{error}");
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(6);
        let verdict = loop {
            if let Ok(contents) = std::fs::read_to_string(&marker) {
                break contents.trim().to_owned();
            }
            assert!(
                std::time::Instant::now() < deadline,
                "descendant never reported its late write"
            );
            std::thread::sleep(std::time::Duration::from_millis(25));
        };
        assert_eq!(
            verdict, "epipe",
            "the reader pipe end was still open for the descendant's late write"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pkcs8_parameters_refuse_for_ed25519() {
        // PrivateKeyInfo naming id-Ed25519 but carrying NULL
        // parameters, which RFC 8410 forbids: refused as an
        // invalid key file, not parsed leniently.
        let mut der = vec![
            0x30, 0x30, 0x02, 0x01, 0x00, 0x30, 0x07, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x05, 0x00,
            0x04, 0x22, 0x04, 0x20,
        ];
        der.extend_from_slice(&[7u8; 32]);
        let validity = KeyValidity {
            not_before: 1_000,
            not_after: 2_000,
        };
        assert_eq!(
            file_signer_from_pkcs8_der(Path::new("key.seed"), "key-1".to_owned(), validity, &der)
                .unwrap_err(),
            KeyringError::InvalidKeyFile {
                path: PathBuf::from("key.seed"),
                length: der.len(),
            }
        );
    }
}
