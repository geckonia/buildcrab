use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use buildcrab_scheduler::{
    Artifact, ED25519_ALGORITHM, Ed25519FileSigner, KeyFileSigner, KeyValidity, KeyringError,
    OPENPGP_DSA_ALGORITHM, OPENPGP_RSA_ALGORITHM, OpenPgpGpgSigner, PublicKeyEntry, PublicKeyring,
    PublishSet, SUPPORTED_KEY_ALGORITHMS, Signer, SigningAlgorithmFamily, SigningError, Verifier,
    algorithm_allowed_for_publish_target, generate_ed25519_key_file, generate_key_file,
    sign_publish_set, verify_publish_set,
};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

const OLD_WINDOW: KeyValidity = KeyValidity {
    not_before: 1_000,
    not_after: 2_000,
};
const NEW_WINDOW: KeyValidity = KeyValidity {
    not_before: 1_500,
    not_after: 3_000,
};

/// A unique scratch directory removed on drop, so parallel tests
/// never share seed files.
struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new() -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "buildcrab-keyring-test-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).unwrap();
        #[cfg(unix)]
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        TempDir { path }
    }

    fn join(&self, name: &str) -> PathBuf {
        self.path.join(name)
    }

    /// Generate a key file and load its signer back.
    fn signer(
        &self,
        file_name: &str,
        _seed_byte: u8,
        key_id: &str,
        validity: KeyValidity,
    ) -> Ed25519FileSigner {
        let path = self.join(file_name);
        generate_ed25519_key_file(&path, key_id, validity).unwrap();
        Ed25519FileSigner::load(&path, key_id, validity).unwrap()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn write_seed_file(path: &Path, contents: &[u8], mode: u32) {
    std::fs::write(path, contents).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    #[cfg(not(unix))]
    let _ = mode;
}

fn artifact(file_name: &str, sha256: &str) -> Artifact {
    Artifact {
        file_name: file_name.to_owned(),
        kind: "rpm".to_owned(),
        size_bytes: 42,
        sha256: sha256.to_owned(),
    }
}

fn publish_set() -> PublishSet {
    PublishSet {
        project: "home:example".to_owned(),
        repository: "standard".to_owned(),
        arch: "x86_64".to_owned(),
        artifacts: vec![
            artifact("hello-1.0-1.x86_64.rpm", &"a".repeat(64)),
            artifact("hello-devel-1.0-1.x86_64.rpm", &"b".repeat(64)),
        ],
    }
}

#[test]
fn generated_key_file_round_trips_through_signer_and_keyring() {
    let dir = TempDir::new();
    let path = dir.join("current.seed");
    let generated = generate_ed25519_key_file(&path, "key-2027", NEW_WINDOW).unwrap();

    assert_eq!(generated.signer.key_id(), "key-2027");
    assert_eq!(generated.signer.validity(), NEW_WINDOW);
    assert_eq!(generated.entry.key_id, "key-2027");
    assert_eq!(generated.entry.algorithm, ED25519_ALGORITHM);
    assert_eq!(
        generated.entry.public_key,
        generated.signer.public_key_hex()
    );
    assert_eq!(generated.entry.validity, NEW_WINDOW);
    assert_eq!(generated.entry.revoked_at, None);

    let der = std::fs::read(&path).unwrap();
    // PKCS#8 DER, never the raw 32-byte seed.
    assert_eq!(der.len(), 83);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let mode = std::fs::metadata(&path).unwrap().mode() & 0o7777;
        assert_eq!(mode, 0o600);
    }

    // Reloading the file yields the same key, and the keyring
    // signs with it as current and verifies by key id.
    let reloaded = Ed25519FileSigner::load(&path, "key-2027", NEW_WINDOW).unwrap();
    assert_eq!(reloaded.public_key_hex(), generated.signer.public_key_hex());

    let keyring =
        PublicKeyring::new(vec![generated.entry.clone()], Some("key-2027".to_owned())).unwrap();
    let set = publish_set();
    let record = keyring
        .sign_publish_set_with_current(&reloaded, &set, 1_600)
        .unwrap();
    assert_eq!(record.key_id, "key-2027");
    assert_eq!(record.algorithm, ED25519_ALGORITHM);
    keyring.verify_publish_set(&set, &record).unwrap();
    // The trait layer agrees, through both free functions.
    verify_publish_set(&generated.entry, &set, &record).unwrap();
    let direct = sign_publish_set(&generated.signer, &set, 1_600).unwrap();
    assert_eq!(direct, record);

    // The canonical keyring text carries the public entry and
    // none of the seed.
    let text = keyring.to_canonical_text();
    let der_hex: String = der.iter().map(|byte| format!("{byte:02x}")).collect();
    assert!(!text.contains(&der_hex));
    assert!(!format!("{:?}", generated.signer).contains(&der_hex));
    assert!(format!("{:?}", generated.signer).contains("<redacted>"));
    assert_eq!(PublicKeyring::from_canonical_text(&text).unwrap(), keyring);

    // Generation refuses to overwrite custody, and the standing
    // seed is untouched by the refusal.
    assert_eq!(
        generate_ed25519_key_file(&path, "key-2028", NEW_WINDOW).unwrap_err(),
        KeyringError::SeedFileExists { path: path.clone() }
    );
    assert_eq!(std::fs::read(&path).unwrap(), der);
}

#[test]
fn generated_keys_are_distinct() {
    let dir = TempDir::new();
    let first = generate_ed25519_key_file(dir.join("a.seed"), "key-a", NEW_WINDOW).unwrap();
    let second = generate_ed25519_key_file(dir.join("b.seed"), "key-b", NEW_WINDOW).unwrap();
    assert_ne!(first.entry.public_key, second.entry.public_key);

    let keyring = PublicKeyring::new(
        vec![first.entry.clone(), second.entry.clone()],
        Some("key-a".to_owned()),
    )
    .unwrap();
    let set = publish_set();
    let record = keyring
        .sign_publish_set_with_current(&first.signer, &set, 1_600)
        .unwrap();
    keyring.verify_publish_set(&set, &record).unwrap();
    // The other generated key does not verify the record.
    assert_eq!(
        verify_publish_set(&second.entry, &set, &record),
        Err(SigningError::KeyMismatch {
            record_key_id: "key-a".to_owned(),
            verifier_key_id: "key-b".to_owned(),
        })
    );
}

#[cfg(unix)]
#[test]
fn load_refuses_loose_permissions_and_accepts_restricted_ones() {
    let dir = TempDir::new();
    for mode in [0o644, 0o640, 0o604, 0o777, 0o700, 0o620] {
        let path = dir.join(&format!("loose-{mode:o}.seed"));
        generate_ed25519_key_file(&path, "key-1", OLD_WINDOW).unwrap();
        write_seed_file(&path, &std::fs::read(&path).unwrap(), mode);
        assert_eq!(
            Ed25519FileSigner::load(&path, "key-1", OLD_WINDOW).unwrap_err(),
            KeyringError::LoosePermissions {
                path: path.clone(),
                mode,
            },
            "mode {mode:o} was accepted"
        );
    }
    for mode in [0o600, 0o400] {
        let path = dir.join(&format!("tight-{mode:o}.seed"));
        generate_ed25519_key_file(&path, "key-1", OLD_WINDOW).unwrap();
        write_seed_file(&path, &std::fs::read(&path).unwrap(), mode);
        let signer = Ed25519FileSigner::load(&path, "key-1", OLD_WINDOW).unwrap();
        assert_eq!(signer.key_id(), "key-1");
    }
}

#[test]
fn load_refuses_wrong_length_missing_directory_and_bad_identity() {
    let dir = TempDir::new();
    for contents in [&[][..], &[7; 31][..], &[7; 33][..]] {
        let path = dir.join(&format!("len-{}.seed", contents.len()));
        write_seed_file(&path, contents, 0o600);
        assert_eq!(
            Ed25519FileSigner::load(&path, "key-1", OLD_WINDOW).unwrap_err(),
            KeyringError::InvalidKeyFile {
                path: path.clone(),
                length: contents.len(),
            }
        );
    }

    let missing = dir.join("missing.seed");
    assert!(matches!(
        Ed25519FileSigner::load(&missing, "key-1", OLD_WINDOW),
        Err(KeyringError::Io {
            operation: "open seed file",
            ..
        })
    ));

    assert_eq!(
        Ed25519FileSigner::load(&dir.path, "key-1", OLD_WINDOW).unwrap_err(),
        KeyringError::NotRegularFile {
            path: dir.path.clone()
        }
    );

    let path = dir.join("identity.seed");
    generate_ed25519_key_file(&path, "key-1", OLD_WINDOW).unwrap();
    for key_id in ["", "has space"] {
        assert!(matches!(
            Ed25519FileSigner::load(&path, key_id, OLD_WINDOW),
            Err(KeyringError::Invalid(_))
        ));
    }
    assert_eq!(
        Ed25519FileSigner::load(
            &path,
            "key-1",
            KeyValidity {
                not_before: 2_000,
                not_after: 1_000,
            },
        )
        .unwrap_err(),
        KeyringError::Signing(SigningError::InvalidValidityWindow {
            not_before: 2_000,
            not_after: 1_000,
        })
    );
    // Generation validates identity before touching the file.
    let generated_path = dir.join("never-created.seed");
    assert!(matches!(
        generate_ed25519_key_file(&generated_path, "has space", OLD_WINDOW),
        Err(KeyringError::Invalid(_))
    ));
    assert!(!generated_path.exists());

    // Generation does not create custody directories.
    let orphan = dir.join("no-such-dir").join("key.seed");
    assert!(matches!(
        generate_ed25519_key_file(&orphan, "key-1", OLD_WINDOW),
        Err(KeyringError::Io {
            operation: "create seed file",
            ..
        })
    ));
    assert!(!orphan.exists());
}

#[test]
fn rotation_signs_with_current_and_verifies_old_and_new() {
    let dir = TempDir::new();
    let old_signer = dir.signer("old.seed", 7, "key-old", OLD_WINDOW);
    let new_signer = dir.signer("new.seed", 8, "key-new", NEW_WINDOW);
    let set = publish_set();

    let mut keyring = PublicKeyring::new(
        vec![old_signer.public_key_entry()],
        Some("key-old".to_owned()),
    )
    .unwrap();
    let old_record = keyring
        .sign_publish_set_with_current(&old_signer, &set, 1_200)
        .unwrap();
    assert_eq!(old_record.key_id, "key-old");

    // Rotate: add the successor, name it current. The old record
    // keeps verifying by key id, including after the old key's
    // window has ended — verification judges signed_at only.
    keyring.add_entry(new_signer.public_key_entry()).unwrap();
    keyring.set_current("key-new").unwrap();
    assert_eq!(keyring.current_key_id(), Some("key-new"));
    assert_eq!(
        keyring
            .entries()
            .iter()
            .map(|entry| entry.key_id.as_str())
            .collect::<Vec<_>>(),
        vec!["key-new", "key-old"]
    );
    keyring.verify_publish_set(&set, &old_record).unwrap();

    let new_record = keyring
        .sign_publish_set_with_current(&new_signer, &set, 1_600)
        .unwrap();
    assert_eq!(new_record.key_id, "key-new");
    keyring.verify_publish_set(&set, &new_record).unwrap();

    // The rotated-out signer no longer signs through the keyring.
    assert_eq!(
        keyring
            .sign_publish_set_with_current(&old_signer, &set, 1_600)
            .unwrap_err(),
        KeyringError::CurrentKeyMismatch {
            current_key_id: "key-new".to_owned(),
            signer_key_id: "key-old".to_owned(),
        }
    );

    // A different key wearing the current id, and the current
    // key under a different window, both refuse.
    let impostor = dir.signer("impostor.seed", 9, "key-new", NEW_WINDOW);
    assert_eq!(
        keyring
            .sign_publish_set_with_current(&impostor, &set, 1_600)
            .unwrap_err(),
        KeyringError::CurrentKeyMaterialMismatch {
            key_id: "key-new".to_owned()
        }
    );
    let wrong_window =
        Ed25519FileSigner::load(dir.join("new.seed"), "key-new", OLD_WINDOW).unwrap();
    assert_eq!(
        keyring
            .sign_publish_set_with_current(&wrong_window, &set, 1_600)
            .unwrap_err(),
        KeyringError::CurrentKeyValidityMismatch {
            key_id: "key-new".to_owned()
        }
    );

    // No current key signs nothing.
    keyring.clear_current();
    assert_eq!(
        keyring
            .sign_publish_set_with_current(&new_signer, &set, 1_600)
            .unwrap_err(),
        KeyringError::NoCurrentKey
    );
    // Verification is unaffected by the missing current key.
    keyring.verify_publish_set(&set, &old_record).unwrap();
    keyring.verify_publish_set(&set, &new_record).unwrap();
}

#[test]
fn revoked_key_is_judged_against_signed_at() {
    let dir = TempDir::new();
    let signer = dir.signer("key.seed", 7, "key-1", OLD_WINDOW);
    let set = publish_set();
    let mut keyring =
        PublicKeyring::new(vec![signer.public_key_entry()], Some("key-1".to_owned())).unwrap();

    let before = keyring
        .sign_publish_set_with_current(&signer, &set, 1_200)
        .unwrap();
    let at_revocation = keyring
        .sign_publish_set_with_current(&signer, &set, 1_500)
        .unwrap();
    let after = keyring
        .sign_publish_set_with_current(&signer, &set, 1_600)
        .unwrap();

    // Emergency revocation of the current key clears the current
    // designation in the same step.
    keyring.revoke("key-1", 1_500).unwrap();
    assert_eq!(keyring.current_key_id(), None);
    assert_eq!(keyring.get("key-1").unwrap().revoked_at, Some(1_500));

    // Signed before the revocation: still valid. At or after:
    // refused, however good the signature is.
    keyring.verify_publish_set(&set, &before).unwrap();
    for record in [&at_revocation, &after] {
        assert_eq!(
            keyring.verify_publish_set(&set, record),
            Err(KeyringError::RevokedKey {
                key_id: "key-1".to_owned(),
                revoked_at: 1_500,
                signed_at: record.signed_at,
            })
        );
    }

    // The revoked key signs nothing through the keyring and
    // cannot be made current again.
    assert_eq!(
        keyring
            .sign_publish_set_with_current(&signer, &set, 1_400)
            .unwrap_err(),
        KeyringError::NoCurrentKey
    );
    assert_eq!(
        keyring.set_current("key-1"),
        Err(KeyringError::CurrentKeyRevoked {
            key_id: "key-1".to_owned(),
            revoked_at: 1_500,
        })
    );

    // The revocation time does not move; the same time is a
    // no-op, an unknown key refuses.
    keyring.revoke("key-1", 1_500).unwrap();
    assert_eq!(
        keyring.revoke("key-1", 1_400),
        Err(KeyringError::AlreadyRevoked {
            key_id: "key-1".to_owned(),
            revoked_at: 1_500,
        })
    );
    assert_eq!(
        keyring.revoke("key-unknown", 1_500),
        Err(KeyringError::UnknownKey {
            key_id: "key-unknown".to_owned()
        })
    );
    assert_eq!(
        signer
            .public_key_entry()
            .revoked(1_500)
            .unwrap()
            .revoked(1_600),
        Err(KeyringError::AlreadyRevoked {
            key_id: "key-1".to_owned(),
            revoked_at: 1_500,
        })
    );
}

#[test]
fn expired_after_signing_still_verifies_and_outside_window_refuses() {
    let dir = TempDir::new();
    let signer = dir.signer("key.seed", 7, "key-1", OLD_WINDOW);
    let set = publish_set();
    let keyring =
        PublicKeyring::new(vec![signer.public_key_entry()], Some("key-1".to_owned())).unwrap();

    // Bounds are inclusive, and a record signed at the last valid
    // instant verifies with no current-time input at all.
    for signed_at in [1_000, 2_000] {
        let record = keyring
            .sign_publish_set_with_current(&signer, &set, signed_at)
            .unwrap();
        keyring.verify_publish_set(&set, &record).unwrap();
    }
    for signed_at in [999, 2_001] {
        assert_eq!(
            keyring
                .sign_publish_set_with_current(&signer, &set, signed_at)
                .unwrap_err(),
            KeyringError::Signing(SigningError::KeyNotValidAtSigning {
                signed_at,
                not_before: 1_000,
                not_after: 2_000,
            })
        );
    }

    // A record claiming a signing time outside the window
    // refuses at verification even before its signature is
    // judged.
    let mut outside = keyring
        .sign_publish_set_with_current(&signer, &set, 1_500)
        .unwrap();
    outside.signed_at = 2_001;
    assert_eq!(
        keyring.verify_publish_set(&set, &outside),
        Err(KeyringError::Signing(SigningError::KeyNotValidAtSigning {
            signed_at: 2_001,
            not_before: 1_000,
            not_after: 2_000,
        }))
    );
}

#[test]
fn tamper_wrong_key_unknown_key_and_algorithm_refuse() {
    let dir = TempDir::new();
    let signer = dir.signer("key.seed", 7, "key-1", OLD_WINDOW);
    let other = dir.signer("other.seed", 8, "key-2", OLD_WINDOW);
    let set = publish_set();
    let keyring = PublicKeyring::new(
        vec![signer.public_key_entry(), other.public_key_entry()],
        Some("key-1".to_owned()),
    )
    .unwrap();
    let record = keyring
        .sign_publish_set_with_current(&signer, &set, 1_500)
        .unwrap();
    keyring.verify_publish_set(&set, &record).unwrap();

    // A changed publish set no longer matches the record.
    let mut changed = set.clone();
    changed.artifacts[0].sha256 = "c".repeat(64);
    assert!(matches!(
        keyring.verify_publish_set(&changed, &record),
        Err(KeyringError::Signing(
            SigningError::IndexDigestMismatch { .. }
        ))
    ));

    // A flipped signature byte refuses.
    let mut flipped = record.clone();
    let first = flipped.signature.remove(0);
    flipped
        .signature
        .insert(0, if first == '0' { '1' } else { '0' });
    assert_eq!(
        keyring.verify_publish_set(&set, &flipped),
        Err(KeyringError::Signing(SigningError::SignatureInvalid))
    );

    // Transplanting the record to another held key id breaks the
    // signature, because the key id is part of the signed
    // payload.
    let mut transplanted = record.clone();
    transplanted.key_id = "key-2".to_owned();
    assert_eq!(
        keyring.verify_publish_set(&set, &transplanted),
        Err(KeyringError::Signing(SigningError::SignatureInvalid))
    );

    // An unknown key id refuses before any signature judgement.
    let mut unknown = record.clone();
    unknown.key_id = "key-unknown".to_owned();
    assert_eq!(
        keyring.verify_publish_set(&set, &unknown),
        Err(KeyringError::UnknownKey {
            key_id: "key-unknown".to_owned()
        })
    );

    // The same key id with different material in the ring: the
    // signature itself refuses.
    let impostor = dir.signer("impostor.seed", 9, "key-1", OLD_WINDOW);
    let impostor_ring = PublicKeyring::new(vec![impostor.public_key_entry()], None).unwrap();
    assert_eq!(
        impostor_ring.verify_publish_set(&set, &record),
        Err(KeyringError::Signing(SigningError::SignatureInvalid))
    );

    // A record naming another algorithm refuses.
    let mut wrong_algorithm = record;
    wrong_algorithm.algorithm = "rsa".to_owned();
    assert_eq!(
        keyring.verify_publish_set(&set, &wrong_algorithm),
        Err(KeyringError::Signing(
            SigningError::LegacyAlgorithmRefused {
                algorithm: "rsa".to_owned(),
                project: "home:example".to_owned(),
                repository: "standard".to_owned(),
            }
        ))
    );
}

#[test]
fn canonical_text_is_deterministic_and_strict() {
    let dir = TempDir::new();
    let old_signer = dir.signer("old.seed", 7, "key-old", OLD_WINDOW);
    let new_signer = dir.signer("new.seed", 8, "key-new", NEW_WINDOW);
    let old_entry = old_signer.public_key_entry().revoked(1_800).unwrap();
    let new_entry = new_signer.public_key_entry();

    // Insertion order carries no meaning: the text is sorted by
    // key id either way.
    let keyring = PublicKeyring::new(
        vec![old_entry.clone(), new_entry.clone()],
        Some("key-new".to_owned()),
    )
    .unwrap();
    let reversed = PublicKeyring::new(
        vec![new_entry.clone(), old_entry.clone()],
        Some("key-new".to_owned()),
    )
    .unwrap();
    let text = keyring.to_canonical_text();
    assert_eq!(text, reversed.to_canonical_text());
    assert_eq!(
        text,
        format!(
            "buildcrab-keyring-v1\n\
             current=key-new\n\
             key_id=key-new\n\
             algorithm=ed25519\n\
             public_key={}\n\
             not_before=1500\n\
             not_after=3000\n\
             revoked_at=\n\
             key_id=key-old\n\
             algorithm=ed25519\n\
             public_key={}\n\
             not_before=1000\n\
             not_after=2000\n\
             revoked_at=1800\n",
            new_entry.public_key, old_entry.public_key
        )
    );
    assert_eq!(PublicKeyring::from_canonical_text(&text).unwrap(), keyring);
    assert_eq!(
        PublicKeyring::from_canonical_text(&text)
            .unwrap()
            .to_canonical_text(),
        text
    );

    // An empty, verification-only keyring is representable.
    let empty = PublicKeyring::new(vec![], None).unwrap();
    assert_eq!(
        empty.to_canonical_text(),
        "buildcrab-keyring-v1\ncurrent=\n"
    );
    assert_eq!(
        PublicKeyring::from_canonical_text(&empty.to_canonical_text()).unwrap(),
        empty
    );

    let old_block = format!(
        "key_id=key-old\nalgorithm=ed25519\npublic_key={}\nnot_before=1000\nnot_after=2000\nrevoked_at=1800\n",
        old_entry.public_key
    );
    let new_block = format!(
        "key_id=key-new\nalgorithm=ed25519\npublic_key={}\nnot_before=1500\nnot_after=3000\nrevoked_at=\n",
        new_entry.public_key
    );
    for broken in [
        text.replace("buildcrab-keyring-v1", "other-header"),
        text.replace("not_before=1500", "not_before=01500"),
        text.replace("not_before=1500", "not_before=+1500"),
        text.replace("revoked_at=1800", "revoked_at=soon"),
        text.replace("algorithm=ed25519\n", ""),
        format!("{text}extra=line\n"),
        text.trim_end().to_owned(),
        text.replace('\n', "\r\n"),
        // Entries out of key-id order.
        format!("buildcrab-keyring-v1\ncurrent=key-new\n{old_block}{new_block}"),
        // A blank line between entries.
        format!("buildcrab-keyring-v1\ncurrent=key-new\n{new_block}\n{old_block}"),
        String::new(),
    ] {
        assert!(
            matches!(
                PublicKeyring::from_canonical_text(&broken),
                Err(KeyringError::MalformedKeyring(_))
            ),
            "accepted malformed keyring text: {broken:?}"
        );
    }

    // Semantically invalid keyrings keep their typed reason, so
    // the operator corrects the field that is actually wrong:
    // a current key that is unknown or revoked is not reported
    // as invalid entries.
    assert_eq!(
        PublicKeyring::from_canonical_text(&text.replace("current=key-new", "current=key-unknown")),
        Err(KeyringError::UnknownKey {
            key_id: "key-unknown".to_owned()
        })
    );
    assert_eq!(
        PublicKeyring::from_canonical_text(&text.replace("current=key-new", "current=key-old")),
        Err(KeyringError::CurrentKeyRevoked {
            key_id: "key-old".to_owned(),
            revoked_at: 1_800,
        })
    );
    assert_eq!(
        PublicKeyring::from_canonical_text(&format!(
            "buildcrab-keyring-v1\ncurrent=\n{new_block}{new_block}"
        )),
        Err(KeyringError::DuplicateKey {
            key_id: "key-new".to_owned()
        })
    );
    assert_eq!(
        PublicKeyring::from_canonical_text(
            &text.replace(&new_entry.public_key, &new_entry.public_key.to_uppercase())
        ),
        Err(KeyringError::InvalidPublicKey {
            key_id: "key-new".to_owned()
        })
    );
}

#[test]
fn entry_and_keyring_construction_refuse_invalid_keys() {
    let dir = TempDir::new();
    let signer = dir.signer("key.seed", 7, "key-1", OLD_WINDOW);
    let entry = signer.public_key_entry();

    // Weak, malformed, and uppercase public keys refuse.
    for public_key in [
        "00".repeat(32),
        "ab".repeat(31),
        entry.public_key.to_uppercase(),
        "zz".repeat(32),
    ] {
        assert_eq!(
            PublicKeyEntry::new("key-x", public_key, OLD_WINDOW),
            Err(KeyringError::InvalidPublicKey {
                key_id: "key-x".to_owned()
            })
        );
    }

    let mut wrong_algorithm = entry.clone();
    wrong_algorithm.algorithm = "rsa".to_owned();
    assert_eq!(
        wrong_algorithm.validate(),
        Err(KeyringError::UnsupportedAlgorithm {
            algorithm: "rsa".to_owned()
        })
    );

    assert_eq!(
        PublicKeyEntry::new(
            "key-x",
            entry.public_key.clone(),
            KeyValidity {
                not_before: 2_000,
                not_after: 1_000,
            },
        ),
        Err(KeyringError::Signing(SigningError::InvalidValidityWindow {
            not_before: 2_000,
            not_after: 1_000,
        }))
    );

    // Duplicate ids, an unknown current, and a revoked current
    // refuse at construction and on later mutation.
    assert_eq!(
        PublicKeyring::new(vec![entry.clone(), entry.clone()], None),
        Err(KeyringError::DuplicateKey {
            key_id: "key-1".to_owned()
        })
    );
    assert_eq!(
        PublicKeyring::new(vec![entry.clone()], Some("key-unknown".to_owned())),
        Err(KeyringError::UnknownKey {
            key_id: "key-unknown".to_owned()
        })
    );
    let revoked_entry = entry.clone().revoked(1_500).unwrap();
    assert_eq!(
        PublicKeyring::new(vec![revoked_entry], Some("key-1".to_owned())),
        Err(KeyringError::CurrentKeyRevoked {
            key_id: "key-1".to_owned(),
            revoked_at: 1_500,
        })
    );

    let mut keyring = PublicKeyring::new(vec![entry.clone()], None).unwrap();
    assert_eq!(
        keyring.add_entry(entry),
        Err(KeyringError::DuplicateKey {
            key_id: "key-1".to_owned()
        })
    );
    assert_eq!(
        keyring.set_current("key-unknown"),
        Err(KeyringError::UnknownKey {
            key_id: "key-unknown".to_owned()
        })
    );
    assert_eq!(keyring.get("key-unknown"), None);
    assert_eq!(keyring.current_entry(), None);
}

#[test]
fn seed_material_appears_in_no_debug_entry_text_or_error() {
    let dir = TempDir::new();
    let path = dir.join("secret.seed");
    generate_ed25519_key_file(&path, "key-1", OLD_WINDOW).unwrap();
    let der_hex: String = std::fs::read(&path)
        .unwrap()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let signer = Ed25519FileSigner::load(&path, "key-1", OLD_WINDOW).unwrap();
    let keyring =
        PublicKeyring::new(vec![signer.public_key_entry()], Some("key-1".to_owned())).unwrap();

    for rendered in [
        format!("{signer:?}"),
        format!("{:?}", signer.public_key_entry()),
        keyring.to_canonical_text(),
    ] {
        assert!(!rendered.contains(&der_hex), "seed leaked: {rendered}");
    }

    // Errors name the path, mode, and length — never the bytes.
    #[cfg(unix)]
    {
        let loose = dir.join("loose-secret.seed");
        write_seed_file(&loose, &std::fs::read(&path).unwrap(), 0o644);
        let error = Ed25519FileSigner::load(&loose, "key-1", OLD_WINDOW).unwrap_err();
        assert!(!format!("{error} {error:?}").contains(&der_hex));
    }
    let short = dir.join("short-secret.seed");
    write_seed_file(&short, &[0xab; 31], 0o600);
    let error = Ed25519FileSigner::load(&short, "key-1", OLD_WINDOW).unwrap_err();
    assert!(!format!("{error} {error:?}").contains(&"ab".repeat(31)));
}

#[test]
fn file_and_text_round_trip_together_end_to_end() {
    // The deployment shape: generate on the signing host, publish
    // the keyring text, reload both sides from disk/text alone,
    // sign a publish set, and verify it on the consumer side.
    let dir = TempDir::new();
    let seed_path = dir.join("publisher.seed");
    let generated = generate_ed25519_key_file(&seed_path, "publisher-1", NEW_WINDOW).unwrap();
    let published = PublicKeyring::new(vec![generated.entry], Some("publisher-1".to_owned()))
        .unwrap()
        .to_canonical_text();

    let consumer_ring = PublicKeyring::from_canonical_text(&published).unwrap();
    let signer = Ed25519FileSigner::load(&seed_path, "publisher-1", NEW_WINDOW).unwrap();
    let set = publish_set();
    let record = consumer_ring
        .sign_publish_set_with_current(&signer, &set, 1_600)
        .unwrap();

    // The record itself round-trips through its canonical text
    // before the consumer verifies it.
    let record_text = record.to_canonical_text().unwrap();
    let parsed = buildcrab_scheduler::SignatureRecord::from_canonical_text(&record_text).unwrap();
    consumer_ring.verify_publish_set(&set, &parsed).unwrap();

    let mut tampered_set = set;
    tampered_set
        .artifacts
        .push(artifact("extra-1.0-1.x86_64.rpm", &"d".repeat(64)));
    assert!(matches!(
        consumer_ring.verify_publish_set(&tampered_set, &parsed),
        Err(KeyringError::Signing(
            SigningError::IndexDigestMismatch { .. }
        ))
    ));
}

#[test]
fn duplicate_public_key_material_under_two_ids_is_refused() {
    let dir = TempDir::new();
    let signer = dir.signer("key.seed", 7, "key-old", OLD_WINDOW);
    let entry = signer.public_key_entry();
    // The same material under a second id would defeat revoking
    // the first id: records could simply name the twin.
    let mut twin = entry.clone();
    twin.key_id = "key-twin".to_owned();
    assert_eq!(
        PublicKeyring::new(vec![entry.clone(), twin.clone()], None),
        Err(KeyringError::DuplicateKeyMaterial {
            key_id: "key-twin".to_owned(),
            existing_key_id: "key-old".to_owned(),
        })
    );
    // A revoked original plus an unrevoked twin is the same
    // bypass and refuses too.
    let revoked = entry.clone().revoked(1_500).unwrap();
    assert!(matches!(
        PublicKeyring::new(vec![revoked, twin.clone()], None),
        Err(KeyringError::DuplicateKeyMaterial { .. })
    ));

    let mut keyring = PublicKeyring::new(vec![entry.clone()], None).unwrap();
    assert_eq!(
        keyring.add_entry(twin),
        Err(KeyringError::DuplicateKeyMaterial {
            key_id: "key-twin".to_owned(),
            existing_key_id: "key-old".to_owned(),
        })
    );
    assert_eq!(keyring.entries(), std::slice::from_ref(&entry));

    // Canonical text carrying the twin inherits the refusal,
    // with its typed reason preserved.
    let block = |key_id: &str| {
        format!(
            "key_id={key_id}\nalgorithm=ed25519\npublic_key={}\nnot_before=1000\nnot_after=2000\nrevoked_at=\n",
            entry.public_key
        )
    };
    let text = format!(
        "buildcrab-keyring-v1\ncurrent=\n{}{}",
        block("key-old"),
        block("key-twin")
    );
    assert_eq!(
        PublicKeyring::from_canonical_text(&text),
        Err(KeyringError::DuplicateKeyMaterial {
            key_id: "key-twin".to_owned(),
            existing_key_id: "key-old".to_owned(),
        })
    );
}

#[cfg(unix)]
#[test]
fn load_refuses_a_symlinked_key_file() {
    let dir = TempDir::new();
    let path = dir.join("key.seed");
    generate_ed25519_key_file(&path, "key-1", OLD_WINDOW).unwrap();
    let link = dir.join("linked.seed");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    assert_eq!(
        Ed25519FileSigner::load(&link, "key-1", OLD_WINDOW).unwrap_err(),
        KeyringError::NotRegularFile { path: link.clone() }
    );
    // The target itself still loads directly.
    Ed25519FileSigner::load(&path, "key-1", OLD_WINDOW).unwrap();
}

#[cfg(unix)]
#[test]
fn load_refuses_a_fifo_key_file_without_hanging() {
    let dir = TempDir::new();
    let fifo = dir.join("key.fifo");
    let status = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap();
    assert!(status.success());
    assert_eq!(
        Ed25519FileSigner::load(&fifo, "key-1", OLD_WINDOW).unwrap_err(),
        KeyringError::NotRegularFile { path: fifo.clone() }
    );
}

#[test]
fn entropy_and_encoding_failures_report_distinct_causes() {
    // A serialization failure must not send the operator to
    // the randomness source, and vice versa.
    let entropy = KeyringError::EntropyFailed {
        message: "no randomness".to_owned(),
    }
    .to_string();
    assert!(entropy.contains("randomness"), "{entropy}");
    assert!(!entropy.contains("encoding"), "{entropy}");
    let encoding = KeyringError::EncodingFailed {
        message: "bad der".to_owned(),
    }
    .to_string();
    assert!(encoding.contains("encoding"), "{encoding}");
    assert!(!encoding.contains("randomness"), "{encoding}");
}

#[test]
fn unknown_algorithms_fail_closed_everywhere() {
    // The allowlist is code-side and Ed25519 plus legacy OpenPGP RSA/DSA: a
    // plausible future name is unsupported until its dispatch
    // arms land, never negotiated down to Ed25519.
    assert_eq!(
        SUPPORTED_KEY_ALGORITHMS,
        [
            ED25519_ALGORITHM,
            OPENPGP_RSA_ALGORITHM,
            OPENPGP_DSA_ALGORITHM
        ]
    );

    let dir = TempDir::new();
    let signer = dir.signer("key.seed", 7, "key-1", OLD_WINDOW);
    let entry = signer.public_key_entry();
    assert_eq!(
        PublicKeyEntry::with_algorithm("key-1", ED25519_ALGORITHM, &entry.public_key, OLD_WINDOW)
            .unwrap(),
        entry
    );

    for algorithm in ["ml-dsa-65+ed25519", "rsa-4096", "ed448", "ED25519", ""] {
        assert_eq!(
            PublicKeyEntry::with_algorithm("key-x", algorithm, &entry.public_key, OLD_WINDOW),
            Err(KeyringError::UnsupportedAlgorithm {
                algorithm: algorithm.to_owned()
            }),
            "algorithm {algorithm:?} was accepted"
        );
        // An entry mutated to the unknown algorithm neither
        // validates nor verifies, and canonical text naming it
        // keeps the typed refusal.
        let mut mutated = entry.clone();
        mutated.algorithm = algorithm.to_owned();
        assert!(matches!(
            mutated.validate(),
            Err(KeyringError::UnsupportedAlgorithm { .. })
        ));
        // Even a signature that verifies under Ed25519 does not
        // verify under an unknown algorithm name.
        let signature = signer.sign(b"payload").unwrap();
        assert!(entry.verify(b"payload", &signature));
        assert!(!mutated.verify(b"payload", &signature));
        let text = format!(
            "buildcrab-keyring-v1\ncurrent=\nkey_id=key-1\nalgorithm={algorithm}\npublic_key={}\nnot_before=1000\nnot_after=2000\nrevoked_at=\n",
            entry.public_key
        );
        assert!(matches!(
            PublicKeyring::from_canonical_text(&text),
            Err(KeyringError::UnsupportedAlgorithm { .. })
        ));
        // Generation refuses before writing anything.
        let path = dir.join("never-written.seed");
        assert!(matches!(
            generate_key_file(algorithm, &path, "key-x", OLD_WINDOW),
            Err(KeyringError::UnsupportedAlgorithm { .. })
        ));
        assert!(!path.exists());
    }
}

#[test]
fn key_file_signer_dispatches_on_pkcs8_oid() {
    let dir = TempDir::new();
    let path = dir.join("key.seed");
    let generated = generate_key_file(ED25519_ALGORITHM, &path, "key-1", OLD_WINDOW).unwrap();
    assert_eq!(generated.signer.algorithm(), ED25519_ALGORITHM);
    assert_eq!(generated.entry.algorithm, ED25519_ALGORITHM);

    let loaded = KeyFileSigner::load(&path, "key-1", OLD_WINDOW).unwrap();
    assert_eq!(loaded.public_key_entry(), generated.entry);
    assert_eq!(loaded.public_key_hex(), generated.entry.public_key);
    // Debug stays redacted through the generalised signer.
    assert!(format!("{loaded:?}").contains("<redacted>"));

    // The generalised signer signs through the current-key path,
    // which now takes any Signer.
    let keyring =
        PublicKeyring::new(vec![generated.entry.clone()], Some("key-1".to_owned())).unwrap();
    let set = publish_set();
    let record = keyring
        .sign_publish_set_with_current(&loaded, &set, 1_500)
        .unwrap();
    keyring.verify_publish_set(&set, &record).unwrap();

    // The same file with its OID mutated to id-Ed448
    // (1.3.101.113, same DER length) is a well-formed PKCS#8 key
    // file of an algorithm the allowlist does not hold: refused
    // by OID from both loaders, never parsed as Ed25519.
    let mut der = std::fs::read(&path).unwrap();
    let oid_at = der
        .windows(5)
        .position(|window| window == [0x06, 0x03, 0x2b, 0x65, 0x70])
        .unwrap();
    der[oid_at + 4] = 0x71;
    let ed448_path = dir.join("ed448.seed");
    write_seed_file(&ed448_path, &der, 0o600);
    for error in [
        KeyFileSigner::load(&ed448_path, "key-1", OLD_WINDOW).unwrap_err(),
        Ed25519FileSigner::load(&ed448_path, "key-1", OLD_WINDOW).unwrap_err(),
    ] {
        assert_eq!(
            error,
            KeyringError::UnsupportedKeyFileAlgorithm {
                path: ed448_path.clone(),
                oid: "1.3.101.113".to_owned(),
            }
        );
    }

    // A file past the Ed25519 size bound refuses on length even
    // though the generalised read ceiling is higher, and a file
    // past that ceiling refuses capped at one byte past it.
    let oversize = dir.join("oversize.seed");
    write_seed_file(&oversize, &[7u8; 2048], 0o600);
    assert_eq!(
        KeyFileSigner::load(&oversize, "key-1", OLD_WINDOW).unwrap_err(),
        KeyringError::InvalidKeyFile {
            path: oversize.clone(),
            length: 2048,
        }
    );
    let huge = dir.join("huge.seed");
    write_seed_file(&huge, &[7u8; 20_000], 0o600);
    assert_eq!(
        KeyFileSigner::load(&huge, "key-1", OLD_WINDOW).unwrap_err(),
        KeyringError::InvalidKeyFile {
            path: huge.clone(),
            length: 16 * 1024 + 1,
        }
    );
}

/// A signer that reports whatever identity it is told to, for
/// the current-key binding checks.
struct ReportedSigner {
    key_id: String,
    algorithm: String,
    validity: KeyValidity,
    public_key: Option<String>,
}

impl Signer for ReportedSigner {
    fn key_id(&self) -> &str {
        &self.key_id
    }

    fn algorithm(&self) -> &str {
        &self.algorithm
    }

    fn validity(&self) -> KeyValidity {
        self.validity
    }

    fn public_key_hex(&self) -> Option<String> {
        self.public_key.clone()
    }

    fn sign(&self, _payload: &[u8]) -> Result<Vec<u8>, String> {
        Ok(vec![9u8; 64])
    }
}

#[test]
fn current_key_signing_binds_algorithm_and_material() {
    let dir = TempDir::new();
    let signer = dir.signer("key.seed", 7, "key-1", OLD_WINDOW);
    let entry = signer.public_key_entry();
    let keyring = PublicKeyring::new(vec![entry.clone()], Some("key-1".to_owned())).unwrap();
    let set = publish_set();
    let reported = |algorithm: &str, public_key: Option<String>| ReportedSigner {
        key_id: "key-1".to_owned(),
        algorithm: algorithm.to_owned(),
        validity: OLD_WINDOW,
        public_key,
    };

    // A different algorithm wearing the current id refuses, even
    // carrying the entry's material hex.
    assert_eq!(
        keyring
            .sign_publish_set_with_current(
                &reported("ml-dsa-65+ed25519", Some(entry.public_key.clone())),
                &set,
                1_500,
            )
            .unwrap_err(),
        KeyringError::CurrentKeyAlgorithmMismatch {
            key_id: "key-1".to_owned(),
            entry_algorithm: ED25519_ALGORITHM.to_owned(),
            signer_algorithm: "ml-dsa-65+ed25519".to_owned(),
        }
    );
    // A signer exposing no material cannot be bound to the entry
    // and refuses, as does one exposing different material.
    for public_key in [None, Some("ab".repeat(32))] {
        assert_eq!(
            keyring
                .sign_publish_set_with_current(
                    &reported(ED25519_ALGORITHM, public_key),
                    &set,
                    1_500,
                )
                .unwrap_err(),
            KeyringError::CurrentKeyMaterialMismatch {
                key_id: "key-1".to_owned()
            }
        );
    }
    // The real signer, offered as a trait object, signs and the
    // record verifies.
    let dyn_signer: &dyn Signer = &signer;
    let record = keyring
        .sign_publish_set_with_current(dyn_signer, &set, 1_500)
        .unwrap();
    keyring.verify_publish_set(&set, &record).unwrap();
}

fn legacy_publish_set(project: &str, repository: &str) -> PublishSet {
    PublishSet {
        project: project.to_owned(),
        repository: repository.to_owned(),
        arch: "x86_64".to_owned(),
        artifacts: vec![artifact("hello-1.0-1.x86_64.rpm", &"a".repeat(64))],
    }
}

#[test]
fn legacy_algorithm_policy_is_baked_in_and_fail_closed() {
    for algorithm in [OPENPGP_RSA_ALGORITHM, OPENPGP_DSA_ALGORITHM] {
        // Named old-distro and PTF targets may use legacy keys.
        for (project, repository) in [
            ("SUSE:Maintenance:1234", "SLE_12_SP5_Update"),
            ("SUSE:PTF:Release", "SLES11"),
            ("openSUSE:Leap:15.6:Update", "standard"),
            ("home:example:ptf", "standard"),
        ] {
            assert!(
                algorithm_allowed_for_publish_target(algorithm, project, repository),
                "{algorithm} refused for {project}/{repository}"
            );
        }
        // Modern and unnamed targets refuse, including a target
        // naming both modern and legacy markers.
        for (project, repository) in [
            ("openSUSE:Factory", "standard"),
            ("openSUSE:Tumbleweed", "standard"),
            ("openSUSE:Leap:16.0", "standard"),
            ("SUSE:SLE-16:Update", "standard"),
            ("home:example", "standard"),
            ("openSUSE:Factory:PTF", "SLE_12"),
            ("SUSE:PTF:Factory2024", "standard"),
            ("SUSE:PTF", "SLES16SP1"),
            ("SUSE:PTF", "Leap160"),
            ("home:ptf", "Tumbleweed2025"),
            ("SUSE:PTF:myfactory", "standard"),
            ("home:example", "SLE120"),
        ] {
            assert!(
                !algorithm_allowed_for_publish_target(algorithm, project, repository),
                "{algorithm} allowed for {project}/{repository}"
            );
        }
    }
    assert!(algorithm_allowed_for_publish_target(
        ED25519_ALGORITHM,
        "openSUSE:Factory",
        "standard"
    ));
    // Hash/size suffixes do not change the algorithm family:
    // an external signer spelling the same legacy family with
    // a digest suffix gets the same target decision.
    // Composite JCA spelling, split so the typos check does
    // not read the glued marker as a word.
    let composite = ["SHA256withRSA", "andMGF1"].concat();
    for algorithm in [
        composite.as_str(),
        "ecdsarsa",
        "openpgp-rsa-sha256",
        "rsa-sha512",
        "RSA_2048",
        "openpgp-dsa-sha1",
        "dsa1024",
        "SHA256withDSA",
        "xwithml-dsa",
        // Segmented legacy controls: a separator inside the
        // digest does not exempt RSA or DSA, and a modern
        // marker behind a non-digest prefix stays legacy in
        // segmented and glued spellings alike.
        "SHA-256withRSA",
        "SHA_256withDSA",
        "SHA.256withRSA",
        "sha-256-with-dsa",
        "sha-256-with-rsa",
        "x-256withml-dsa",
        "SHA-xwithml-dsa",
        "SHA-withml-dsa",
        "withml-dsa",
        "xwithmldsa",
        "xml-dsa",
    ] {
        assert!(
            !algorithm_allowed_for_publish_target(algorithm, "openSUSE:Factory", "standard"),
            "{algorithm} allowed for Factory"
        );
        assert!(
            algorithm_allowed_for_publish_target(algorithm, "SUSE:PTF:Release", "SLE_12"),
            "{algorithm} refused for PTF"
        );
    }
    // Names merely containing the legacy letters are not the
    // legacy families.
    for algorithm in [
        "ecdsa-p256",
        "ml-dsa-65+ed25519",
        "ed25519",
        "EdDSA",
        "SLH-DSA-SHA2-128s",
        "hash-slh-dsa",
        "SHA256withECDSA",
        "SHA512withEdDSA",
        "fn-dsa-512",
        "FNDSA",
        "SHA256withML-DSA",
        "SHA256withSLH-DSA",
        "SHA384withFN-DSA",
        // Segmented digests: the separator inside the digest
        // does not change the family, for every modern marker
        // and every separator spelling.
        "SHA-256withML-DSA",
        "SHA3_256withSLH-DSA",
        "SHA.384withFN-DSA",
        "SHA_256withML_DSA",
        "SHA-3-256withML-DSA",
        "SHA-256withEC-DSA",
        "SHA-512withEd-DSA",
        "SHAKE256withSLH-DSA",
        "SHAKE-256withML-DSA",
        "SHA256withMLDSA",
        "SHA-256withMLDSA",
        "openpgp-SHA-256withML-DSA",
        "HashML-DSA",
        "HashSLH-DSA",
        "ec-dsa",
        "ed-dsa",
        "ml.dsa",
        "slh_dsa",
        "fn.dsa",
    ] {
        assert!(
            algorithm_allowed_for_publish_target(algorithm, "openSUSE:Factory", "standard"),
            "{algorithm} refused for Factory"
        );
    }
}

/// External custody reporting a free-form algorithm name and,
/// optionally, an explicit family.
struct ExternalSigner {
    algorithm: &'static str,
    family: Option<SigningAlgorithmFamily>,
}

impl Signer for ExternalSigner {
    fn key_id(&self) -> &str {
        "external-key"
    }
    fn algorithm(&self) -> &str {
        self.algorithm
    }
    fn algorithm_family(&self) -> SigningAlgorithmFamily {
        self.family
            .unwrap_or_else(|| SigningAlgorithmFamily::from_algorithm_name(self.algorithm))
    }
    fn validity(&self) -> KeyValidity {
        NEW_WINDOW
    }
    fn sign(&self, _payload: &[u8]) -> Result<Vec<u8>, String> {
        Ok(vec![7u8; 64])
    }
}

struct ExternalVerifier {
    algorithm: &'static str,
    family: Option<SigningAlgorithmFamily>,
}

impl Verifier for ExternalVerifier {
    fn key_id(&self) -> &str {
        "external-key"
    }
    fn algorithm(&self) -> &str {
        self.algorithm
    }
    fn algorithm_family(&self) -> SigningAlgorithmFamily {
        self.family
            .unwrap_or_else(|| SigningAlgorithmFamily::from_algorithm_name(self.algorithm))
    }
    fn validity(&self) -> KeyValidity {
        NEW_WINDOW
    }
    fn verify(&self, _payload: &[u8], _signature: &[u8]) -> bool {
        true
    }
}

#[test]
fn external_signer_and_verifier_get_the_same_family_decision() {
    let factory = legacy_publish_set("openSUSE:Factory", "standard");
    let ptf = legacy_publish_set("SUSE:PTF:Release", "SLE_12_SP5_Update");
    // Alias spelling of the legacy family, no explicit family:
    // signer and verifier are both refused on Factory and
    // both accepted on the named old target.
    let signer = ExternalSigner {
        algorithm: "openpgp-rsa-sha256",
        family: None,
    };
    let verifier = ExternalVerifier {
        algorithm: "openpgp-rsa-sha256",
        family: None,
    };
    assert!(matches!(
        sign_publish_set(&signer, &factory, 1_600),
        Err(SigningError::LegacyAlgorithmRefused { .. })
    ));
    let record = sign_publish_set(&signer, &ptf, 1_600).unwrap();
    verify_publish_set(&verifier, &ptf, &record).unwrap();
    assert!(matches!(
        verify_publish_set(&verifier, &factory, &record),
        Err(SigningError::LegacyAlgorithmRefused { .. })
    ));
    // An explicit legacy family restricts a name that does not
    // spell it, on both sides.
    let signer = ExternalSigner {
        algorithm: "external-legacy",
        family: Some(SigningAlgorithmFamily::LegacyDsa),
    };
    let verifier = ExternalVerifier {
        algorithm: "external-legacy",
        family: Some(SigningAlgorithmFamily::LegacyDsa),
    };
    assert!(matches!(
        sign_publish_set(&signer, &factory, 1_600),
        Err(SigningError::LegacyAlgorithmRefused { .. })
    ));
    let record = sign_publish_set(&signer, &ptf, 1_600).unwrap();
    verify_publish_set(&verifier, &ptf, &record).unwrap();
    assert!(matches!(
        verify_publish_set(&verifier, &factory, &record),
        Err(SigningError::LegacyAlgorithmRefused { .. })
    ));
    // Declaring Modern cannot launder a legacy-spelled name,
    // on the verifier side either.
    let verifier = ExternalVerifier {
        algorithm: "openpgp-rsa-sha256",
        family: Some(SigningAlgorithmFamily::Modern),
    };
    let record = sign_publish_set(
        &ExternalSigner {
            algorithm: "openpgp-rsa-sha256",
            family: Some(SigningAlgorithmFamily::Modern),
        },
        &ptf,
        1_600,
    )
    .unwrap();
    assert!(matches!(
        verify_publish_set(&verifier, &factory, &record),
        Err(SigningError::LegacyAlgorithmRefused { .. })
    ));
    let signer = ExternalSigner {
        algorithm: "openpgp-dsa-sha1",
        family: Some(SigningAlgorithmFamily::Modern),
    };
    assert!(matches!(
        sign_publish_set(&signer, &factory, 1_600),
        Err(SigningError::LegacyAlgorithmRefused { .. })
    ));
    // The segmented-digest spelling keeps the modern
    // hyphenated family intact; an explicit Modern declaration
    // is honoured on both sides.
    let signer = ExternalSigner {
        algorithm: "SHA-256withML-DSA",
        family: Some(SigningAlgorithmFamily::Modern),
    };
    let verifier = ExternalVerifier {
        algorithm: "SHA-256withML-DSA",
        family: Some(SigningAlgorithmFamily::Modern),
    };
    let record = sign_publish_set(&signer, &factory, 1_600).unwrap();
    verify_publish_set(&verifier, &factory, &record).unwrap();
}

/// Short GnuPG home under the platform temp directory.
/// GnuPG agent sockets have a short path limit; the test temp
/// path on macOS exceeds it, so legacy homes stay short, and a
/// hardcoded unix temp root does not exist on Windows.
fn legacy_home(name: &str) -> PathBuf {
    std::env::temp_dir().join(format!("bcl-{}-{name}", std::process::id()))
}

fn prepare_legacy_home(name: &str) -> PathBuf {
    let home = legacy_home(name);
    cleanup_legacy_home(&home);
    std::fs::create_dir_all(&home).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).unwrap();
    home
}

/// Explicit system locations GnuPG is taken from, the same
/// locations production custody uses: PATH is never searched,
/// so a PATH-planted binary cannot mint the legacy keys
/// these tests then judge, and a present but not executable
/// candidate does not shadow a working later one.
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

fn system_gnupg_program(name: &str) -> Option<PathBuf> {
    gnupg_candidates(name).into_iter().find(|candidate| {
        #[cfg(unix)]
        {
            candidate.is_file()
                && std::fs::metadata(candidate)
                    .is_ok_and(|metadata| metadata.permissions().mode() & 0o111 != 0)
        }
        #[cfg(not(unix))]
        {
            candidate.is_file()
        }
    })
}

/// System gpg inside its home, named "." rather than by path:
/// the Windows GnuPG is an MSYS build that reads a native
/// drive-letter homedir as a relative POSIX path. The program
/// itself is the explicit system location above; when none
/// is executable the first candidate path stands in so the
/// spawn fails at that named location, never through PATH.
fn gpg_command(home: &Path) -> std::process::Command {
    let program = system_gnupg_program("gpg").unwrap_or_else(|| {
        gnupg_candidates("gpg")
            .into_iter()
            .next()
            .unwrap_or_else(|| PathBuf::from("/gpg"))
    });
    let mut command = std::process::Command::new(program);
    command.current_dir(home).arg("--homedir").arg(".");
    command
}

/// Stop the home's agent through the explicit system gpgconf
/// location, then remove the home: a missing gpgconf leaves
/// the agent to its own timeout, never a PATH lookup.
fn cleanup_legacy_home(home: &Path) {
    if let Some(gpgconf) = system_gnupg_program("gpgconf") {
        let _ = std::process::Command::new(gpgconf)
            .current_dir(home)
            .arg("--homedir")
            .arg(".")
            .args(["--kill", "agent"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();
    }
    let _ = std::fs::remove_dir_all(home);
}

/// Whether system gpg can be spawned at all; a missing tool is
/// an unavailable integration, not a test failure.
fn gpg_available(home: &Path) -> bool {
    gpg_command(home)
        .arg("--version")
        .output()
        .is_ok_and(|output| output.status.success())
}

/// Generate one legacy key in a fresh GnuPG home and load its
/// signer. Returns None when system gpg is unavailable, so the
/// test judges the integration where the tool exists and does
/// not fake it where it does not.
fn legacy_signer(
    dir: &TempDir,
    name: &str,
    spec: &str,
    key_id: &str,
) -> Option<(OpenPgpGpgSigner, PathBuf, String)> {
    let _ = dir;
    let home = prepare_legacy_home(name);
    let generated = gpg_command(&home)
        .args([
            "--batch",
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            "",
            "--quick-gen-key",
            &format!("Legacy Test <{name}@example.invalid>"),
            spec,
            "sign",
            "never",
        ])
        .output()
        .ok()?;
    assert!(
        generated.status.success(),
        "gpg key generation failed: {}",
        String::from_utf8_lossy(&generated.stderr)
    );
    let listing = gpg_command(&home)
        .args(["--batch", "--with-colons", "--list-secret-keys"])
        .output()
        .unwrap();
    let fingerprint = String::from_utf8_lossy(&listing.stdout)
        .lines()
        .find_map(|line| {
            let fields: Vec<&str> = line.split(':').collect();
            (fields.first() == Some(&"fpr")).then(|| fields[9].to_owned())
        })
        .unwrap();
    let signer = OpenPgpGpgSigner::load(&home, &fingerprint, key_id, NEW_WINDOW).unwrap();
    Some((signer, home, fingerprint))
}

#[test]
fn legacy_openpgp_rsa_and_dsa_sign_only_for_named_old_targets() {
    let dir = TempDir::new();
    for (name, spec, algorithm) in [
        ("rsa-home", "rsa2048", OPENPGP_RSA_ALGORITHM),
        ("dsa-home", "dsa1024", OPENPGP_DSA_ALGORITHM),
    ] {
        let Some((signer, home, fingerprint)) = legacy_signer(&dir, name, spec, "legacy-key")
        else {
            return;
        };
        assert_eq!(signer.algorithm(), algorithm);
        let entry = signer.public_key_entry();
        entry.validate().unwrap();
        // The same certificate under the other legacy algorithm
        // is refused: the entry algorithm is judged, not trusted.
        let other = if algorithm == OPENPGP_RSA_ALGORITHM {
            OPENPGP_DSA_ALGORITHM
        } else {
            OPENPGP_RSA_ALGORITHM
        };
        assert!(
            PublicKeyEntry::with_algorithm(
                "legacy-key",
                other,
                entry.public_key.clone(),
                NEW_WINDOW,
            )
            .is_err()
        );

        let keyring = PublicKeyring::new(vec![entry], Some("legacy-key".to_owned())).unwrap();
        let ptf = legacy_publish_set("SUSE:PTF:Release", "SLE_12_SP5_Update");
        let record = keyring
            .sign_publish_set_with_current(&signer, &ptf, 1_600)
            .unwrap();
        assert_eq!(record.algorithm, algorithm);
        keyring.verify_publish_set(&ptf, &record).unwrap();
        assert_eq!(
            PublicKeyring::from_canonical_text(&keyring.to_canonical_text()).unwrap(),
            keyring
        );

        // Factory can neither be legacy-signed nor verify a
        // legacy record transplanted onto it.
        let factory = legacy_publish_set("openSUSE:Factory", "standard");
        assert!(matches!(
            keyring.sign_publish_set_with_current(&signer, &factory, 1_600),
            Err(KeyringError::Signing(
                SigningError::LegacyAlgorithmRefused { .. }
            ))
        ));
        assert!(matches!(
            keyring.verify_publish_set(&factory, &record),
            Err(KeyringError::Signing(
                SigningError::LegacyAlgorithmRefused { .. }
            ))
        ));

        // A tampered signature does not verify on the PTF target.
        let mut tampered = record.clone();
        let last = tampered.signature.pop().unwrap();
        tampered.signature.push(if last == '0' { '1' } else { '0' });
        assert!(keyring.verify_publish_set(&ptf, &tampered).is_err());

        // Twin material: same signing key, certificate bytes
        // changed by adding a UID, is still the same material
        // and refused under a second id.
        let added = gpg_command(&home)
            .args([
                "--batch",
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                "",
                "--quick-add-uid",
                &fingerprint,
                "Legacy Twin <twin@example.invalid>",
            ])
            .output()
            .unwrap();
        assert!(added.status.success());
        let twin_signer =
            OpenPgpGpgSigner::load(&home, &fingerprint, "legacy-twin", NEW_WINDOW).unwrap();
        assert_ne!(twin_signer.public_key_hex(), signer.public_key_hex());
        assert!(matches!(
            PublicKeyring::new(
                vec![signer.public_key_entry(), twin_signer.public_key_entry()],
                None,
            ),
            Err(KeyringError::DuplicateKeyMaterial { .. })
        ));
        // The same signing key under the current id binds by
        // signing fingerprint even though its exported
        // certificate bytes changed with the added UID: the
        // pre-UID entry is still this signer's material.
        let rebound =
            OpenPgpGpgSigner::load(&home, &fingerprint, "legacy-key", NEW_WINDOW).unwrap();
        assert_ne!(rebound.public_key_hex(), signer.public_key_hex());
        let record = keyring
            .sign_publish_set_with_current(&rebound, &ptf, 1_600)
            .unwrap();
        keyring.verify_publish_set(&ptf, &record).unwrap();

        // Exact set equality, not subset or superset: a
        // re-exported certificate whose signing-key fingerprint
        // set gains or loses a signing subkey is different
        // material from the current entry, however much of the
        // set still overlaps.
        let mismatch = KeyringError::CurrentKeyMaterialMismatch {
            key_id: "legacy-key".to_owned(),
        };
        // Same size, different set: another key of the same
        // algorithm wearing the current id refuses too.
        let generated = gpg_command(&home)
            .args([
                "--batch",
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                "",
                "--quick-gen-key",
                "Legacy Substitute <substitute@example.invalid>",
                spec,
                "sign",
                "never",
            ])
            .output()
            .unwrap();
        assert!(
            generated.status.success(),
            "gpg substitute key generation failed: {}",
            String::from_utf8_lossy(&generated.stderr)
        );
        let listing = gpg_command(&home)
            .args(["--batch", "--with-colons", "--list-secret-keys"])
            .output()
            .unwrap();
        let substitute_fingerprint = String::from_utf8_lossy(&listing.stdout)
            .lines()
            .filter_map(|line| {
                let fields: Vec<&str> = line.split(':').collect();
                (fields.first() == Some(&"fpr")).then(|| fields[9].to_owned())
            })
            .find(|fpr| fpr != &fingerprint)
            .unwrap();
        let substitute =
            OpenPgpGpgSigner::load(&home, &substitute_fingerprint, "legacy-key", NEW_WINDOW)
                .unwrap();
        assert_eq!(substitute.algorithm(), algorithm);
        assert_eq!(
            keyring
                .sign_publish_set_with_current(&substitute, &ptf, 1_600)
                .unwrap_err(),
            mismatch
        );

        // Gain: the entry carries only the primary's
        // fingerprint; the re-export after adding a signing
        // subkey carries both and refuses against that entry.
        // SHA-256 cert digest: a DSA1024 primary's default
        // SHA-1 subkey backsig is rejected by current GnuPG.
        let added_subkey = gpg_command(&home)
            .args([
                "--batch",
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                "",
                "--cert-digest-algo",
                "SHA256",
                "--quick-add-key",
                &fingerprint,
                spec,
                "sign",
                "never",
            ])
            .output()
            .unwrap();
        assert!(
            added_subkey.status.success(),
            "gpg signing subkey addition failed: {}",
            String::from_utf8_lossy(&added_subkey.stderr)
        );
        let gained = OpenPgpGpgSigner::load(&home, &fingerprint, "legacy-key", NEW_WINDOW).unwrap();
        assert_eq!(gained.algorithm(), algorithm);
        assert_ne!(gained.public_key_hex(), rebound.public_key_hex());
        assert_eq!(
            keyring
                .sign_publish_set_with_current(&gained, &ptf, 1_600)
                .unwrap_err(),
            mismatch
        );

        // Lose: the entry now carries both fingerprints; the
        // pre-subkey re-export carrying only the primary
        // refuses against it, while the gained signer itself
        // still signs through its own entry.
        let gained_keyring = PublicKeyring::new(
            vec![gained.public_key_entry()],
            Some("legacy-key".to_owned()),
        )
        .unwrap();
        assert_eq!(
            gained_keyring
                .sign_publish_set_with_current(&rebound, &ptf, 1_600)
                .unwrap_err(),
            mismatch
        );
        let record = gained_keyring
            .sign_publish_set_with_current(&gained, &ptf, 1_600)
            .unwrap();
        gained_keyring.verify_publish_set(&ptf, &record).unwrap();

        // The multi-element set itself still binds across a
        // byte-changing re-export: adding a UID to the gained
        // certificate keeps both signing fingerprints, so the
        // reloaded signer signs through the gained entry by
        // fingerprint-set equality, not byte equality.
        let added_uid = gpg_command(&home)
            .args([
                "--batch",
                "--pinentry-mode",
                "loopback",
                "--passphrase",
                "",
                "--quick-add-uid",
                &fingerprint,
                "Legacy Gained <gained@example.invalid>",
            ])
            .output()
            .unwrap();
        assert!(
            added_uid.status.success(),
            "gpg UID addition failed: {}",
            String::from_utf8_lossy(&added_uid.stderr)
        );
        let gained_rebound =
            OpenPgpGpgSigner::load(&home, &fingerprint, "legacy-key", NEW_WINDOW).unwrap();
        assert_ne!(gained_rebound.public_key_hex(), gained.public_key_hex());
        let record = gained_keyring
            .sign_publish_set_with_current(&gained_rebound, &ptf, 1_600)
            .unwrap();
        gained_keyring.verify_publish_set(&ptf, &record).unwrap();
    }

    // Certify-only primary plus signing subkey: loading by the
    // primary refuses (it cannot sign), loading by the subkey
    // works and names the subkey's algorithm.
    {
        let home = prepare_legacy_home("certonly-home");
        let gpg = |args: &[&str]| gpg_command(&home).args(args).output().unwrap();
        if gpg_available(&home) {
            assert!(
                gpg(&[
                    "--batch",
                    "--pinentry-mode",
                    "loopback",
                    "--passphrase",
                    "",
                    "--quick-gen-key",
                    "Cert Only <cert@example.invalid>",
                    "rsa2048",
                    "cert",
                    "never",
                ])
                .status
                .success()
            );
            let listing = gpg(&["--batch", "--with-colons", "--list-secret-keys"]);
            let primary = String::from_utf8_lossy(&listing.stdout)
                .lines()
                .find_map(|line| {
                    let fields: Vec<&str> = line.split(':').collect();
                    (fields.first() == Some(&"fpr")).then(|| fields[9].to_owned())
                })
                .unwrap();
            assert!(
                gpg(&[
                    "--batch",
                    "--pinentry-mode",
                    "loopback",
                    "--passphrase",
                    "",
                    "--quick-add-key",
                    &primary,
                    "rsa2048",
                    "sign",
                    "never",
                ])
                .status
                .success()
            );
            assert!(
                OpenPgpGpgSigner::load(&home, &primary, "cert-key", NEW_WINDOW).is_err(),
                "certify-only primary loaded as signer"
            );
            let listing = gpg(&["--batch", "--with-colons", "--list-secret-keys"]);
            let fingerprints: Vec<String> = String::from_utf8_lossy(&listing.stdout)
                .lines()
                .filter_map(|line| {
                    let fields: Vec<&str> = line.split(':').collect();
                    (fields.first() == Some(&"fpr")).then(|| fields[9].to_owned())
                })
                .collect();
            let subkey = fingerprints.iter().find(|fpr| *fpr != &primary).unwrap();
            let signer = OpenPgpGpgSigner::load(&home, subkey, "cert-key", NEW_WINDOW).unwrap();
            assert_eq!(signer.algorithm(), OPENPGP_RSA_ALGORITHM);
            signer.public_key_entry().validate().unwrap();
        }
        cleanup_legacy_home(&home);
    }

    for name in ["rsa-home", "dsa-home"] {
        cleanup_legacy_home(&legacy_home(name));
    }
    // Legacy keys are existing custody, never minted here.
    assert_eq!(
        generate_key_file(
            OPENPGP_DSA_ALGORITHM,
            dir.join("never.seed"),
            "legacy-key",
            NEW_WINDOW,
        )
        .unwrap_err(),
        KeyringError::GenerationUnsupported {
            algorithm: OPENPGP_DSA_ALGORITHM.to_owned(),
        }
    );
}

#[test]
fn legacy_expired_certificate_judged_at_signing_time() {
    let dir = TempDir::new();
    let home = prepare_legacy_home("expiry-home");
    let gpg = |args: &[&str]| gpg_command(&home).args(args).output().unwrap();
    if !gpg_available(&home) {
        cleanup_legacy_home(&home);
        return;
    }
    // The expiry window covers generation, loading, and
    // signing on a loaded runner, with margin: a window the
    // setup itself can overrun would judge the runner, not
    // the signing-time rule.
    assert!(
        gpg(&[
            "--batch",
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            "",
            "--quick-gen-key",
            "Expiry Test <expiry@example.invalid>",
            "rsa2048",
            "sign",
            "seconds=8",
        ])
        .status
        .success()
    );
    let listing = gpg(&["--batch", "--with-colons", "--list-secret-keys"]);
    let fingerprint = String::from_utf8_lossy(&listing.stdout)
        .lines()
        .find_map(|line| {
            let fields: Vec<&str> = line.split(':').collect();
            (fields.first() == Some(&"fpr")).then(|| fields[9].to_owned())
        })
        .unwrap();
    let signer = OpenPgpGpgSigner::load(&home, &fingerprint, "expiry-key", NEW_WINDOW).unwrap();
    let entry = signer.public_key_entry();
    let signature = signer.sign(b"payload").unwrap();
    let signed_at = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    assert!(entry.verify_at(b"payload", &signature, signed_at));
    std::thread::sleep(std::time::Duration::from_secs(9));
    // After expiry the record still verifies at its signing
    // time, and refuses at a claimed time after expiry and in
    // plain present-time verification.
    assert!(entry.verify_at(b"payload", &signature, signed_at));
    assert!(!entry.verify_at(b"payload", &signature, signed_at + 60));
    assert!(!entry.verify(b"payload", &signature));
    let _ = dir;
    cleanup_legacy_home(&home);
}

#[test]
fn legacy_refusal_and_unsupported_algorithm_diagnostics_are_exact() {
    assert_eq!(
        SigningError::LegacyAlgorithmRefused {
            algorithm: "openpgp-rsa".to_owned(),
            project: "home:example".to_owned(),
            repository: "standard".to_owned(),
        }
        .to_string(),
        "legacy algorithm openpgp-rsa is refused for home:example/standard: \
         only named old-distro or PTF targets may use it"
    );
    // The unsupported-algorithm diagnostic is context-neutral:
    // generation refuses before any keyring exists, so it must
    // not claim a keyring holds no such keys.
    assert_eq!(
        KeyringError::UnsupportedAlgorithm {
            algorithm: "rsa".to_owned(),
        }
        .to_string(),
        "unsupported key algorithm rsa"
    );
    let dir = TempDir::new();
    let path = dir.join("never-written.seed");
    let error = generate_key_file("rsa", &path, "key-x", OLD_WINDOW).unwrap_err();
    assert_eq!(error.to_string(), "unsupported key algorithm rsa");
    assert!(!path.exists());
}

#[test]
fn signer_validation_disjuncts_refuse_individually() {
    use std::error::Error as _;

    // Each legacy target spelling alone allows a legacy
    // family; separated modern spellings refuse even
    // beside a PTF marker.
    for (project, repository) in [
        ("SUSE:SLE11SP4:Update", "standard"),
        ("SUSE:SLE12SP5:Update", "standard"),
        ("SUSE:SLES11SP4:Update", "standard"),
        ("SUSE:SLES12SP5:Update", "standard"),
        ("SUSE:SLE:11:Update", "standard"),
        ("SUSE:SLES:12:Update", "standard"),
        ("openSUSE:Leap15.6:Update", "standard"),
    ] {
        assert!(
            algorithm_allowed_for_publish_target(OPENPGP_DSA_ALGORITHM, project, repository),
            "{project}/{repository}"
        );
    }
    for (project, repository) in [("SUSE:PTF", "Leap 16.0"), ("SUSE:PTF", "SLE 16.0")] {
        assert!(
            !algorithm_allowed_for_publish_target(OPENPGP_DSA_ALGORITHM, project, repository),
            "{project}/{repository}"
        );
    }

    struct StubSigner {
        validity: KeyValidity,
    }
    impl Signer for StubSigner {
        fn key_id(&self) -> &str {
            "stub-key"
        }
        fn algorithm(&self) -> &str {
            ED25519_ALGORITHM
        }
        fn validity(&self) -> KeyValidity {
            self.validity
        }
        fn sign(&self, _payload: &[u8]) -> Result<Vec<u8>, String> {
            Ok(vec![0xab])
        }
    }
    struct StubVerifier;
    impl Verifier for StubVerifier {
        fn key_id(&self) -> &str {
            "stub-key"
        }
        fn algorithm(&self) -> &str {
            ED25519_ALGORITHM
        }
        fn validity(&self) -> KeyValidity {
            OLD_WINDOW
        }
        fn verify(&self, _payload: &[u8], _signature: &[u8]) -> bool {
            false
        }
    }

    // The default public-key surface exposes nothing, and
    // the default verify_at judges exactly as verify.
    let signer = StubSigner {
        validity: OLD_WINDOW,
    };
    assert_eq!(signer.public_key_hex(), None);
    assert!(!StubVerifier.verify_at(b"payload", &[0xab], 1_500));

    // An inverted validity window refuses as inverted,
    // not as merely outside; equal bounds are a valid
    // one-instant window.
    let inverted = StubSigner {
        validity: KeyValidity {
            not_before: 2_000,
            not_after: 1_000,
        },
    };
    assert!(matches!(
        sign_publish_set(&inverted, &publish_set(), 1_500),
        Err(SigningError::InvalidValidityWindow { .. })
    ));
    let instant = StubSigner {
        validity: KeyValidity {
            not_before: 1_500,
            not_after: 1_500,
        },
    };
    assert!(sign_publish_set(&instant, &publish_set(), 1_500).is_ok());

    // Signature record field shapes, each refusal alone:
    // digest length, digest case, empty signature,
    // signature case, odd length, non-hex.
    let record = |index_sha256: String, signature: &str| buildcrab_scheduler::SignatureRecord {
        key_id: "stub-key".to_owned(),
        algorithm: ED25519_ALGORITHM.to_owned(),
        signed_at: 1_500,
        index_sha256,
        signature: signature.to_owned(),
    };
    assert!(record("a".repeat(64), "ab").validate().is_ok());
    for (index_sha256, signature) in [
        ("a".repeat(62), "ab"),
        ("A".repeat(64), "ab"),
        ("a".repeat(64), ""),
        ("a".repeat(64), "AB"),
        ("a".repeat(64), "abc"),
        ("a".repeat(64), "zz"),
    ] {
        assert!(
            record(index_sha256, signature).validate().is_err(),
            "{signature}"
        );
    }

    // The wrapped scheduler error is the source.
    let wrapped =
        SigningError::Invalid(buildcrab_scheduler::SchedulerError::EmptyField { field: "key_id" });
    assert!(wrapped.source().is_some());
    assert!(SigningError::EmptySignature.source().is_none());
}
