//! Concrete Ed25519 key custody for publisher signing.
//!
//! This is the production counterpart of the trait layer in
//! `signer`: an [`Ed25519FileSigner`] holds one private key loaded
//! from a permission-restricted seed file, and a [`PublicKeyring`]
//! holds the public side of every key a consumer trusts, current
//! and rotated-out alike. Signing goes through the keyring's
//! current key; verification looks the record's key id up in the
//! keyring, so records signed by an older key keep verifying after
//! rotation.
//!
//! The key file is the PKCS#8 DER encoding of the private key
//! (ed25519-dalek `pkcs8` feature), never a hand-rolled seed
//! format. The file is opened once, non-blocking and without
//! following a symbolic link where the platform offers that, and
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
/// entries for every key this module holds.
pub const ED25519_ALGORITHM: &str = "ed25519";

/// First line of the canonical keyring text. A format change gets
/// a new header, never a silent reinterpretation.
const KEYRING_HEADER: &str = "buildcrab-keyring-v1";

/// Seed length in bytes, fed to `SigningKey::from_bytes` at
/// generation; the file itself holds PKCS#8 DER.
const SEED_LEN: usize = 32;

/// Upper bound on a PKCS#8 key file read; the encoding is 83
/// bytes, anything near this bound is not a key file.
const MAX_KEY_FILE_BYTES: usize = 1024;

/// Public key length in bytes.
const PUBLIC_KEY_LEN: usize = 32;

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

/// Decode exactly `PUBLIC_KEY_LEN` bytes of lowercase hex.
fn decode_public_key_hex(value: &str) -> Option<[u8; PUBLIC_KEY_LEN]> {
    if value.len() != PUBLIC_KEY_LEN * 2 {
        return None;
    }
    let nibble = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    let mut out = [0u8; PUBLIC_KEY_LEN];
    for (index, pair) in value.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        out[index] = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Some(out)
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

/// `O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC` values for the Unix
/// platforms this deployment targets, so opening a FIFO or a
/// symbolic link can neither hang nor redirect the load. Other
/// Unix platforms get no flags and judge the opened handle; the
/// crate takes no `libc` dependency for the constants.
#[cfg(unix)]
const OPEN_FLAGS: i32 = {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        0o4000 | 0o400_000 | 0o2_000_000
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos"
    ))]
    {
        0x0004 | 0x0100 | 0x0100_0000
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos"
    )))]
    {
        0
    }
};

/// Open `path` read-only without following a final symbolic
/// link or blocking on a FIFO, where the platform offers that:
/// `O_NONBLOCK | O_NOFOLLOW` on Unix, the reparse point itself
/// on Windows (its handle metadata then reports a link, which
/// the caller refuses before reading).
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

/// The public side of one Ed25519 signing key: identity, public
/// material, validity window, and revocation state. This is what
/// a [`PublicKeyring`] publishes; it carries no secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PublicKeyEntry {
    /// Opaque key identifier, as recorded in signature records.
    pub key_id: String,
    /// Signature algorithm; always [`ED25519_ALGORITHM`] for a
    /// valid entry.
    pub algorithm: String,
    /// Lowercase hex Ed25519 public key, 64 characters.
    pub public_key: String,
    /// Validity window judged against a record's signing time.
    pub validity: KeyValidity,
    /// Revocation time, Unix seconds, when the key is revoked.
    /// Records claiming a signing time at or after this instant
    /// are refused; earlier records still verify.
    pub revoked_at: Option<i64>,
}

impl PublicKeyEntry {
    /// A fresh, unrevoked entry for `public_key` (lowercase hex).
    pub fn new(
        key_id: impl Into<String>,
        public_key: impl Into<String>,
        validity: KeyValidity,
    ) -> Result<Self, KeyringError> {
        let entry = PublicKeyEntry {
            key_id: key_id.into(),
            algorithm: ED25519_ALGORITHM.to_owned(),
            public_key: public_key.into(),
            validity,
            revoked_at: None,
        };
        entry.validate()?;
        Ok(entry)
    }

    /// Check every field's shape, including that the public key
    /// decodes to a non-weak Ed25519 point. A weak (small-order)
    /// public key can carry a signature that verifies for almost
    /// every message, so it is refused as key material outright.
    pub fn validate(&self) -> Result<(), KeyringError> {
        validate_key_id(&self.key_id)?;
        if self.algorithm != ED25519_ALGORITHM {
            return Err(KeyringError::UnsupportedAlgorithm {
                algorithm: self.algorithm.clone(),
            });
        }
        validate_validity(self.validity)?;
        self.verifying_key()?;
        Ok(())
    }

    fn verifying_key(&self) -> Result<VerifyingKey, KeyringError> {
        let invalid = || KeyringError::InvalidPublicKey {
            key_id: self.key_id.clone(),
        };
        let bytes = decode_public_key_hex(&self.public_key).ok_or_else(invalid)?;
        let key = VerifyingKey::from_bytes(&bytes).map_err(|_| invalid())?;
        if key.is_weak() {
            return Err(invalid());
        }
        Ok(key)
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

    /// Strict verification: weak keys and non-canonical signature
    /// encodings refuse. Revocation is not judged here — the
    /// trait has no signing time to judge it against — so
    /// production verification goes through
    /// [`PublicKeyring::verify_publish_set`], which checks
    /// revocation before delegating to this.
    fn verify(&self, payload: &[u8], signature: &[u8]) -> bool {
        if self.algorithm != ED25519_ALGORITHM {
            return false;
        }
        let Ok(key) = self.verifying_key() else {
            return false;
        };
        Signature::from_slice(signature)
            .is_ok_and(|signature| key.verify_strict(payload, &signature).is_ok())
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
    /// not follow a symbolic link where the platform offers
    /// that, so a FIFO, device, or link at `path` is refused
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
        let signing_key = if contents.len() > MAX_KEY_FILE_BYTES {
            None
        } else {
            SigningKey::from_pkcs8_der(&contents).ok()
        };
        let length = contents.len();
        wipe(&mut contents);
        let Some(signing_key) = signing_key else {
            return Err(KeyringError::InvalidKeyFile {
                path: path.to_path_buf(),
                length,
            });
        };
        Ok(Ed25519FileSigner {
            key_id,
            validity,
            signing_key,
        })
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

    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, String> {
        use ed25519_dalek::Signer as _;
        Ok(self.signing_key.sign(payload).to_bytes().to_vec())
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

    let written = (|| -> Result<(), KeyringError> {
        #[cfg(unix)]
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .map_err(|error| io_error("restrict seed file permissions", path, error))?;
        let der =
            signer
                .signing_key
                .to_pkcs8_der()
                .map_err(|error| KeyringError::EntropyFailed {
                    message: error.to_string(),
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
            // from hanging the sync. The flag values ride on
            // OPEN_FLAGS minus O_NOFOLLOW, plus O_DIRECTORY.
            #[cfg(any(target_os = "linux", target_os = "android"))]
            let flags = (OPEN_FLAGS & !0o400_000) | 0o200_000;
            #[cfg(any(
                target_os = "macos",
                target_os = "ios",
                target_os = "tvos",
                target_os = "watchos",
                target_os = "visionos"
            ))]
            let flags = (OPEN_FLAGS & !0x0100) | 0x0010_0000;
            #[cfg(not(any(
                target_os = "linux",
                target_os = "android",
                target_os = "macos",
                target_os = "ios",
                target_os = "tvos",
                target_os = "watchos",
                target_os = "visionos"
            )))]
            let flags = OPEN_FLAGS;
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
        let mut entries = entries;
        for entry in &entries {
            entry.validate()?;
        }
        entries.sort_by(|a, b| a.key_id.cmp(&b.key_id));
        for pair in entries.windows(2) {
            if pair[0].key_id == pair[1].key_id {
                return Err(KeyringError::DuplicateKey {
                    key_id: pair[0].key_id.clone(),
                });
            }
        }
        // Material is validated lowercase hex, so string
        // equality is material equality.
        for (index, entry) in entries.iter().enumerate() {
            if let Some(existing) = entries[..index]
                .iter()
                .find(|held| held.public_key == entry.public_key)
            {
                return Err(KeyringError::DuplicateKeyMaterial {
                    key_id: entry.key_id.clone(),
                    existing_key_id: existing.key_id.clone(),
                });
            }
        }
        let keyring = PublicKeyring {
            current_key_id: None,
            entries,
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
        entry.validate()?;
        if let Some(existing) = self
            .entries
            .iter()
            .find(|held| held.public_key == entry.public_key && held.key_id != entry.key_id)
        {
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
    /// The offered signer must be the current key in identity,
    /// material, and validity window — a rotated-out signer, or
    /// a different key wearing the current id, is refused before
    /// anything is signed — and the signing time must fall inside
    /// the key's validity window and before any revocation.
    pub fn sign_publish_set_with_current(
        &self,
        signer: &Ed25519FileSigner,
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
        let entry = self
            .current_entry()
            .ok_or_else(|| KeyringError::UnknownKey {
                key_id: current_key_id.to_owned(),
            })?;
        if signer.public_key_hex() != entry.public_key {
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
    /// unsorted or duplicate entries, reordered or extra lines,
    /// non-canonical numbers, uppercase hex, a current key that
    /// is unknown or revoked — is refused rather than normalized.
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

        let keyring = PublicKeyring::new(entries, current_key_id)
            .map_err(|_| malformed("keyring entries are not valid"))?;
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
    /// The key file does not hold a PKCS#8 DER Ed25519 private
    /// key within the size bound.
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
    /// A keyring entry names an algorithm this keyring does not
    /// hold.
    UnsupportedAlgorithm {
        /// Algorithm named by the entry.
        algorithm: String,
    },
    /// A keyring entry's public key is not a valid, non-weak
    /// Ed25519 point in lowercase hex.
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
    /// The offered signer carries the current key id but
    /// different key material than the keyring entry.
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
                "key file {} holds {length} bytes, not a PKCS#8 Ed25519 private key",
                path.display()
            ),
            KeyringError::SeedFileExists { path } => {
                write!(f, "seed file {} already exists", path.display())
            }
            KeyringError::EntropyFailed { message } => {
                write!(f, "key generation randomness failed: {message}")
            }
            KeyringError::UnsupportedAlgorithm { algorithm } => {
                write!(f, "keyring holds no {algorithm} keys")
            }
            KeyringError::InvalidPublicKey { key_id } => {
                write!(f, "public key for {key_id} is not a valid Ed25519 key")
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
