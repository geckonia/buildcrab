use buildcrab_scheduler::{
    Artifact, KeyValidity, PublishSet, SchedulerError, SignatureRecord, Signer, SigningError,
    Verifier, publish_index_digest, sign_publish_set, verify_publish_set,
};
use ed25519_dalek::Signer as Ed25519Signer;
use ed25519_dalek::Verifier as Ed25519Verifier;
use ed25519_dalek::{Signature, SigningKey, VerifyingKey};

/// Key validity window, Unix seconds.
const WINDOW: KeyValidity = KeyValidity {
    not_before: 1_000,
    not_after: 2_000,
};

struct TestSigner {
    key: SigningKey,
    key_id: String,
    algorithm: String,
    validity: KeyValidity,
    failure: Option<String>,
    empty: bool,
}

impl TestSigner {
    fn new(seed: u8) -> Self {
        TestSigner {
            key: SigningKey::from_bytes(&[seed; 32]),
            key_id: "test-key-1".to_owned(),
            algorithm: "ed25519".to_owned(),
            validity: WINDOW,
            failure: None,
            empty: false,
        }
    }

    fn verifier(&self) -> TestVerifier {
        TestVerifier {
            key: self.key.verifying_key(),
            key_id: self.key_id.clone(),
            algorithm: self.algorithm.clone(),
            validity: self.validity,
        }
    }
}

impl Signer for TestSigner {
    fn key_id(&self) -> &str {
        &self.key_id
    }

    fn algorithm(&self) -> &str {
        &self.algorithm
    }

    fn validity(&self) -> KeyValidity {
        self.validity
    }

    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, String> {
        if let Some(failure) = &self.failure {
            return Err(failure.clone());
        }
        if self.empty {
            return Ok(Vec::new());
        }
        Ok(self.key.sign(payload).to_bytes().to_vec())
    }
}

struct TestVerifier {
    key: VerifyingKey,
    key_id: String,
    algorithm: String,
    validity: KeyValidity,
}

impl Verifier for TestVerifier {
    fn key_id(&self) -> &str {
        &self.key_id
    }

    fn algorithm(&self) -> &str {
        &self.algorithm
    }

    fn validity(&self) -> KeyValidity {
        self.validity
    }

    fn verify(&self, payload: &[u8], signature: &[u8]) -> bool {
        Signature::from_slice(signature)
            .is_ok_and(|signature| self.key.verify(payload, &signature).is_ok())
    }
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

fn signed_record() -> (TestSigner, PublishSet, SignatureRecord) {
    let signer = TestSigner::new(7);
    let set = publish_set();
    let record = sign_publish_set(&signer, &set, 1_500).unwrap();
    (signer, set, record)
}

#[test]
fn sign_then_verify_round_trips_and_binds_the_index_digest() {
    let (signer, set, record) = signed_record();
    assert_eq!(record.key_id, "test-key-1");
    assert_eq!(record.algorithm, "ed25519");
    assert_eq!(record.signed_at, 1_500);
    assert_eq!(record.index_sha256, publish_index_digest(&set).unwrap());
    assert_eq!(record.signature.len(), 128);
    verify_publish_set(&signer.verifier(), &set, &record).unwrap();

    // Artifact order carries no meaning: the same set reordered
    // digests identically and the record still verifies.
    let mut reordered = set.clone();
    reordered.artifacts.reverse();
    assert_eq!(
        publish_index_digest(&reordered).unwrap(),
        record.index_sha256
    );
    verify_publish_set(&signer.verifier(), &reordered, &record).unwrap();
}

#[test]
fn signing_is_deterministic_and_the_record_serializes_canonically() {
    let (signer, set, record) = signed_record();
    let again = sign_publish_set(&signer, &set, 1_500).unwrap();
    assert_eq!(again, record);

    let text = record.to_canonical_text().unwrap();
    assert_eq!(
        text,
        format!(
            "buildcrab-publish-signature-v1\n\
             key_id=test-key-1\n\
             algorithm=ed25519\n\
             signed_at=1500\n\
             index_sha256={}\n\
             signature={}\n",
            record.index_sha256, record.signature
        )
    );
    assert_eq!(SignatureRecord::from_canonical_text(&text).unwrap(), record);
    assert_eq!(
        SignatureRecord::from_canonical_text(&text)
            .unwrap()
            .to_canonical_text()
            .unwrap(),
        text
    );
}

#[test]
fn malformed_canonical_text_is_refused_not_normalized() {
    let (_, _, record) = signed_record();
    let text = record.to_canonical_text().unwrap();
    for broken in [
        text.replace("buildcrab-publish-signature-v1", "other-header"),
        text.replace("signed_at=1500", "signed_at=01500"),
        text.replace("signed_at=1500", "signed_at=+1500"),
        text.replace("signed_at=1500", "signed_at=soon"),
        text.replace("key_id=test-key-1\n", ""),
        format!("{text}extra=line\n"),
        text.trim_end().to_owned(),
        text.replace(
            "key_id=test-key-1\nalgorithm=ed25519\n",
            "algorithm=ed25519\nkey_id=test-key-1\n",
        ),
    ] {
        assert!(
            matches!(
                SignatureRecord::from_canonical_text(&broken),
                Err(SigningError::MalformedRecord(_))
            ),
            "accepted malformed record text: {broken:?}"
        );
    }

    // A field breaking its shape rule keeps its typed reason
    // instead of a generic malformed report.
    assert_eq!(
        SignatureRecord::from_canonical_text(
            &text.replace(&record.signature, &record.signature.to_uppercase())
        ),
        Err(SigningError::Invalid(SchedulerError::InvalidField {
            field: "signature",
            reason: "must be non-empty lowercase hex of even length",
        }))
    );
}

#[test]
fn signing_outside_the_validity_window_is_refused() {
    let signer = TestSigner::new(7);
    let set = publish_set();
    for signed_at in [999, 2_001] {
        assert_eq!(
            sign_publish_set(&signer, &set, signed_at),
            Err(SigningError::KeyNotValidAtSigning {
                signed_at,
                not_before: 1_000,
                not_after: 2_000,
            })
        );
    }
    // Bounds are inclusive.
    for signed_at in [1_000, 2_000] {
        let record = sign_publish_set(&signer, &set, signed_at).unwrap();
        verify_publish_set(&signer.verifier(), &set, &record).unwrap();
    }
}

#[test]
fn validity_is_judged_at_signing_time_not_verification_time() {
    // The window ended long ago; the record signed inside it still
    // verifies, because verification consults signed_at only.
    let (signer, set, record) = signed_record();
    verify_publish_set(&signer.verifier(), &set, &record).unwrap();

    // A record claiming a signing time outside the window refuses,
    // even with an otherwise well-formed signature field.
    let mut outside = record.clone();
    outside.signed_at = 2_001;
    assert_eq!(
        verify_publish_set(&signer.verifier(), &set, &outside),
        Err(SigningError::KeyNotValidAtSigning {
            signed_at: 2_001,
            not_before: 1_000,
            not_after: 2_000,
        })
    );

    // Moving signed_at inside the window after the fact breaks the
    // signature: the signing time is part of the signed payload, so
    // a record cannot be backdated into validity.
    let mut moved = record;
    moved.signed_at = 1_600;
    assert_eq!(
        verify_publish_set(&signer.verifier(), &set, &moved),
        Err(SigningError::SignatureInvalid)
    );
}

#[test]
fn a_changed_publish_set_no_longer_matches_the_record() {
    let (signer, set, record) = signed_record();

    let mut changed = set.clone();
    changed.artifacts[0].sha256 = "c".repeat(64);
    assert!(matches!(
        verify_publish_set(&signer.verifier(), &changed, &record),
        Err(SigningError::IndexDigestMismatch { .. })
    ));

    let mut grown = set.clone();
    grown
        .artifacts
        .push(artifact("extra-1.0-1.x86_64.rpm", &"d".repeat(64)));
    assert!(matches!(
        verify_publish_set(&signer.verifier(), &grown, &record),
        Err(SigningError::IndexDigestMismatch { .. })
    ));

    let mut other_target = set;
    other_target.repository = "other".to_owned();
    assert!(matches!(
        verify_publish_set(&signer.verifier(), &other_target, &record),
        Err(SigningError::IndexDigestMismatch { .. })
    ));
}

#[test]
fn a_tampered_signature_does_not_verify() {
    let (signer, set, record) = signed_record();

    let mut flipped = record.clone();
    let first = flipped.signature.remove(0);
    flipped
        .signature
        .insert(0, if first == '0' { '1' } else { '0' });
    assert_eq!(
        verify_publish_set(&signer.verifier(), &set, &flipped),
        Err(SigningError::SignatureInvalid)
    );

    let mut truncated = record.clone();
    truncated.signature.truncate(64);
    assert_eq!(
        verify_publish_set(&signer.verifier(), &set, &truncated),
        Err(SigningError::SignatureInvalid)
    );

    // Malformed signature encodings refuse at field validation.
    for signature in ["", "abc", "AB".repeat(64).as_str(), "zz"] {
        let mut malformed = record.clone();
        malformed.signature = signature.to_owned();
        assert!(
            matches!(
                verify_publish_set(&signer.verifier(), &set, &malformed),
                Err(SigningError::Invalid(SchedulerError::InvalidField {
                    field: "signature",
                    ..
                }))
            ),
            "accepted malformed signature {signature:?}"
        );
    }
}

#[test]
fn the_wrong_key_or_algorithm_refuses() {
    let (signer, set, record) = signed_record();

    let mut wrong_id = signer.verifier();
    wrong_id.key_id = "test-key-2".to_owned();
    assert_eq!(
        verify_publish_set(&wrong_id, &set, &record),
        Err(SigningError::KeyMismatch {
            record_key_id: "test-key-1".to_owned(),
            verifier_key_id: "test-key-2".to_owned(),
        })
    );

    let mut wrong_algorithm = signer.verifier();
    wrong_algorithm.algorithm = "rsa".to_owned();
    assert_eq!(
        verify_publish_set(&wrong_algorithm, &set, &record),
        Err(SigningError::AlgorithmMismatch {
            record_algorithm: "ed25519".to_owned(),
            verifier_algorithm: "rsa".to_owned(),
        })
    );

    // Same identity, different key material: the signature itself
    // refuses.
    let other_key = TestSigner::new(8).verifier();
    assert_eq!(
        verify_publish_set(&other_key, &set, &record),
        Err(SigningError::SignatureInvalid)
    );
}

#[test]
fn signer_failure_and_empty_signature_surface() {
    let set = publish_set();

    let mut failing = TestSigner::new(7);
    failing.failure = Some("custody service unreachable".to_owned());
    assert_eq!(
        sign_publish_set(&failing, &set, 1_500),
        Err(SigningError::SignerFailed(
            "custody service unreachable".to_owned()
        ))
    );

    let mut empty = TestSigner::new(7);
    empty.empty = true;
    assert_eq!(
        sign_publish_set(&empty, &set, 1_500),
        Err(SigningError::EmptySignature)
    );
}

#[test]
fn invalid_inputs_refuse_before_any_signing() {
    let signer = TestSigner::new(7);

    let mut duplicate = publish_set();
    duplicate.artifacts.push(duplicate.artifacts[0].clone());
    assert!(matches!(
        sign_publish_set(&signer, &duplicate, 1_500),
        Err(SigningError::Invalid(
            SchedulerError::DuplicateArtifact { .. }
        ))
    ));

    let mut bad_checksum = publish_set();
    bad_checksum.artifacts[0].sha256 = "not-hex".to_owned();
    assert!(matches!(
        publish_index_digest(&bad_checksum),
        Err(SigningError::Invalid(SchedulerError::InvalidField {
            field: "sha256",
            ..
        }))
    ));

    let mut inverted = TestSigner::new(7);
    inverted.validity = KeyValidity {
        not_before: 2_000,
        not_after: 1_000,
    };
    assert_eq!(
        sign_publish_set(&inverted, &publish_set(), 1_500),
        Err(SigningError::InvalidValidityWindow {
            not_before: 2_000,
            not_after: 1_000,
        })
    );
    let (_, set, record) = signed_record();
    assert_eq!(
        verify_publish_set(&inverted.verifier(), &set, &record),
        Err(SigningError::InvalidValidityWindow {
            not_before: 2_000,
            not_after: 1_000,
        })
    );

    let mut unnamed = TestSigner::new(7);
    unnamed.key_id = "has space".to_owned();
    assert!(matches!(
        sign_publish_set(&unnamed, &publish_set(), 1_500),
        Err(SigningError::Invalid(SchedulerError::InvalidField {
            field: "key_id",
            ..
        }))
    ));
}
