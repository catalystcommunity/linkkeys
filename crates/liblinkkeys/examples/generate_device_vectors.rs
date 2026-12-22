//! Generates the cross-language conformance vectors for device enrollment
//! (`docs/device-enrollment-and-attestation.md`) into
//! `sdks/regular-rp/conformance/`.
//!
//! An RP verifies device proofs, enrollment records, and enrollment status,
//! so these vectors are in the regular-RP directory, next to the
//! application-key vectors. The module under test is
//! `crates/liblinkkeys/src/device.rs`. The consumer in Rust is
//! `crates/liblinkkeys/tests/device_conformance.rs`. This file follows
//! `generate_application_key_vectors.rs` in structure.
//!
//! ## Determinism
//!
//! All key material is fixed test-only seeds. All times are fixed RFC 3339
//! constants. Every key is ML-DSA-65 (FIPS 204), derived from its 32-byte
//! seed. ML-DSA-65 signing is hedged in production; the generator MUST run
//! with the `deterministic-signatures` feature, which selects the FIPS 204
//! deterministic variant (all-zero hedge), so signatures are byte-stable. It
//! refuses to run without that feature. No check in `device.rs` reads the
//! wall clock: domain keys are judged at the signed time of the record. Two
//! runs give byte-identical files.
//!
//! ## Usage
//!
//! ```sh
//! cargo run -p liblinkkeys --features deterministic-signatures --example generate_device_vectors
//! # or, to write elsewhere:
//! cargo run -p liblinkkeys --features deterministic-signatures --example generate_device_vectors -- /tmp/out
//! ```

use liblinkkeys::claims::{ClaimSigner, DomainKeySet};
use liblinkkeys::crypto::{self, SigningAlgorithm};
use liblinkkeys::device::{self, DeviceError};
use liblinkkeys::generated::{
    self,
    types::{
        ClaimSignature, DeviceEnrollment, DeviceEnrollmentRequest, DeviceEnrollmentState,
        DeviceEnrollmentStatus, DeviceKeyProtection, DeviceProof, DomainPublicKey, KeyAlgorithm,
        KeyUsage, SignedDeviceEnrollment, SignedDeviceEnrollmentRequest,
        SignedDeviceEnrollmentStatus, SignedDeviceProof,
    },
};
use liblinkkeys::local_rp::envelope_signature_input;
use liblinkkeys::timestamp::Rfc3339 as _;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use time::{Duration, OffsetDateTime};

// ---------------------------------------------------------------------
// Fixed test-only key material. NEVER use these seeds for anything real.
// ---------------------------------------------------------------------

const SUBJECT: &str = "018f3333-0000-7000-8000-000000000042";
const DOMAIN: &str = "device-conformance.example";
const OTHER_DOMAIN: &str = "other-conformance.example";
const AUDIENCE: &str = "device-conformance.example";
const TOKEN: &str = "conformance-enrollment-token";

const DOMAIN_SIGNING_SEED: [u8; 32] = [0x51; 32];
const DOMAIN_SIGNING_KEY_ID: &str = "domain-key-1";
const IMPOSTOR_DOMAIN_SEED: [u8; 32] = [0x52; 32];
const DEVICE_SEED: [u8; 32] = [0x61; 32];
const OTHER_DEVICE_SEED: [u8; 32] = [0x62; 32];

const SKEW_SECONDS: i64 = 300;
const MAX_PROOF_LIFETIME_SECONDS: i64 = device::DEFAULT_PROOF_LIFETIME_SECONDS;

fn ts(s: &str) -> OffsetDateTime {
    liblinkkeys::timestamp::parse_rfc3339(s).unwrap()
}

fn requested_at() -> OffsetDateTime {
    ts("2026-12-01T12:00:00+00:00")
}

fn enrolled_at() -> OffsetDateTime {
    ts("2026-12-01T12:00:05+00:00")
}

fn proof_issued_at() -> OffsetDateTime {
    ts("2026-12-02T08:00:00+00:00")
}

fn proof_now() -> OffsetDateTime {
    proof_issued_at() + Duration::seconds(10)
}

fn checked_at() -> OffsetDateTime {
    ts("2026-12-03T00:00:00+00:00")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn rfc3339(dt: OffsetDateTime) -> String {
    dt.to_rfc3339()
}

fn public_of(seed: &[u8; 32]) -> Vec<u8> {
    crypto::keypair_from_seed(SigningAlgorithm::MlDsa65, seed).0
}

fn device_id_of(seed: &[u8; 32]) -> String {
    device::device_key_id(KeyAlgorithm::MlDsa65, &public_of(seed))
}

fn key_json(name: &str, seed: &[u8; 32]) -> Value {
    let public_key = public_of(seed);
    json!({
        "name": name,
        "seed_hex": hex(seed),
        "private_key_hex": hex(seed),
        "public_key_hex": hex(&public_key),
        "fingerprint": crypto::fingerprint(&public_key),
    })
}

/// Sign `bytes` under `tag` with no checks. The generator uses it for
/// negative cases that the module functions refuse to make.
fn raw_sign(tag: &str, bytes: &[u8], seed: &[u8; 32]) -> Vec<u8> {
    crypto::sign_with_algorithm(
        SigningAlgorithm::MlDsa65,
        &envelope_signature_input(tag, bytes),
        seed,
    )
    .unwrap()
}

fn domain_signer(seed: &[u8; 32]) -> ClaimSigner<'_> {
    ClaimSigner {
        domain: DOMAIN,
        key_id: DOMAIN_SIGNING_KEY_ID,
        algorithm: SigningAlgorithm::MlDsa65,
        private_key_bytes: seed,
    }
}

fn domain_key() -> DomainPublicKey {
    let public_key = public_of(&DOMAIN_SIGNING_SEED);
    DomainPublicKey {
        key_id: DOMAIN_SIGNING_KEY_ID.to_string(),
        fingerprint: crypto::fingerprint(&public_key),
        public_key,
        algorithm: KeyAlgorithm::MlDsa65,
        key_usage: KeyUsage::Sign,
        created_at: ts("2026-01-01T00:00:00+00:00"),
        expires_at: ts("2027-01-01T00:00:00+00:00"),
        revoked_at: None,
        signed_by_key_id: None,
        key_signature: None,
    }
}

fn home_keys_with(key: DomainPublicKey) -> DomainKeySet {
    DomainKeySet {
        domain: DOMAIN.to_string(),
        keys: vec![key],
    }
}

fn home_keys() -> DomainKeySet {
    home_keys_with(domain_key())
}

fn domain_keys_json(set: &DomainKeySet) -> Value {
    json!({
        "domain": set.domain,
        "keys": set.keys.iter().map(|k| json!({
            "key_id": k.key_id,
            "public_key_hex": hex(&k.public_key),
            "fingerprint": k.fingerprint,
            "algorithm": k.algorithm.as_str(),
            "key_usage": k.key_usage.as_str(),
            "created_at": rfc3339(k.created_at),
            "expires_at": rfc3339(k.expires_at),
            "revoked_at": k.revoked_at.map(rfc3339),
        })).collect::<Vec<_>>(),
    })
}

fn signatures_json(sigs: &[ClaimSignature]) -> Value {
    sigs.iter()
        .map(|sig| {
            json!({
                "domain": sig.domain,
                "signed_by_key_id": sig.signed_by_key_id,
                "signature_hex": hex(&sig.signature),
            })
        })
        .collect()
}

fn one_domain_signature(tag: &str, bytes: &[u8], seed: &[u8; 32]) -> Vec<ClaimSignature> {
    vec![ClaimSignature {
        domain: DOMAIN.to_string(),
        signed_by_key_id: DOMAIN_SIGNING_KEY_ID.to_string(),
        signature: raw_sign(tag, bytes, seed),
    }]
}

fn write_json(dir: &Path, name: &str, value: &Value) {
    let mut text = serde_json::to_string_pretty(value).expect("serialize vector JSON");
    text.push('\n');
    let path = dir.join(name);
    std::fs::write(&path, &text).unwrap_or_else(|e| panic!("write {}: {}", path.display(), e));
    println!("wrote {}", path.display());
}

fn main() {
    if !cfg!(feature = "deterministic-signatures") {
        eprintln!("run with --features deterministic-signatures so the vectors are byte-stable");
        std::process::exit(2);
    }
    let out_dir: PathBuf = match std::env::args().nth(1) {
        Some(arg) => PathBuf::from(arg),
        None => Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sdks/regular-rp/conformance"),
    };
    std::fs::create_dir_all(&out_dir)
        .unwrap_or_else(|e| panic!("create {}: {}", out_dir.display(), e));

    write_json(&out_dir, "device_derivations.json", &derivation_vectors());
    write_json(
        &out_dir,
        "device_enrollment_request.json",
        &request_vectors(),
    );
    write_json(&out_dir, "device_enrollment.json", &enrollment_vectors());
    write_json(&out_dir, "device_proof.json", &proof_vectors());
    write_json(&out_dir, "device_enrollment_status.json", &status_vectors());
    println!("done.");
}

// ---------------------------------------------------------------------
// device_derivations.json
// ---------------------------------------------------------------------

fn derivation_vectors() -> Value {
    let device_pk = public_of(&DEVICE_SEED);
    let challenges = [
        ("authorize", b"example-signed-request".to_vec()),
        ("create-enrollment-token", b"laptop".to_vec()),
        ("create-enrollment-token", Vec::new()),
        ("unenroll", Vec::new()),
    ];
    json!({
        "note": "Pure derivations of the device module. device_key_id is the lowercase hex SHA-256 fingerprint of the public key bytes. token_digest is SHA-256 of the UTF-8 token text. A device operation challenge is SHA-256 of the deterministic CBOR array [\"Device\", op: tstr, body: bstr]. ALL KEYS IN THIS FILE ARE FIXED, PUBLICLY-KNOWN TEST-ONLY MATERIAL.",
        "device_key_ids": [{
            "algorithm": KeyAlgorithm::MlDsa65.as_str(),
            "public_key_hex": hex(&device_pk),
            "device_key_id": device::device_key_id(KeyAlgorithm::MlDsa65, &device_pk),
        }],
        "token_digests": [
            { "token": TOKEN, "digest_hex": hex(&device::token_digest(TOKEN)) },
            { "token": "", "digest_hex": hex(&device::token_digest("")) },
        ],
        "challenges": challenges.iter().map(|(op, body)| json!({
            "op": op,
            "body_hex": hex(body),
            "challenge_hex": hex(&device::device_operation_challenge(op, body)),
        })).collect::<Vec<_>>(),
    })
}

// ---------------------------------------------------------------------
// device_enrollment_request.json
// ---------------------------------------------------------------------

fn base_request() -> DeviceEnrollmentRequest {
    DeviceEnrollmentRequest {
        subject_domain: DOMAIN.to_string(),
        algorithm: KeyAlgorithm::MlDsa65,
        public_key: public_of(&DEVICE_SEED),
        protection: DeviceKeyProtection::Software,
        token_digest: device::token_digest(TOKEN).to_vec(),
        requested_at: requested_at(),
    }
}

fn raw_request(
    req: &DeviceEnrollmentRequest,
    tag: &str,
    seed: &[u8; 32],
) -> SignedDeviceEnrollmentRequest {
    let bytes = generated::encode_device_enrollment_request(req).unwrap();
    SignedDeviceEnrollmentRequest {
        signature: raw_sign(tag, &bytes, seed),
        request: bytes,
    }
}

fn request_case(
    name: &str,
    description: &str,
    signed: &SignedDeviceEnrollmentRequest,
    expected_domain: &str,
    token: &str,
    now: OffsetDateTime,
    expected: Result<(), DeviceError>,
) -> Value {
    let result =
        device::verify_enrollment_request(signed, expected_domain, token, now, SKEW_SECONDS);
    match (&expected, &result) {
        (Ok(()), Ok(_)) => {}
        (Err(e), Err(got)) => assert_eq!(e, got, "{name}"),
        _ => panic!("{name}: expected {expected:?}, got {result:?}"),
    }
    let mut case = json!({
        "name": name,
        "description": description,
        "signed": {
            "request_cbor_hex": hex(&signed.request),
            "signature_hex": hex(&signed.signature),
        },
        "expected_domain": expected_domain,
        "token": token,
        "now": rfc3339(now),
        "skew_seconds": SKEW_SECONDS,
        "expected_valid": expected.is_ok(),
    });
    if let Ok(v) = result {
        case["expected_device_key_id"] = json!(v.device_key_id());
    }
    case
}

fn request_vectors() -> Value {
    let req = base_request();
    let signed = device::sign_enrollment_request(&req, &DEVICE_SEED).unwrap();
    let bytes = signed.request.clone();
    let now = requested_at() + Duration::seconds(2);

    let positive = request_case(
        "valid_request",
        "The new device key signs its own enrollment request.",
        &signed,
        DOMAIN,
        TOKEN,
        now,
        Ok(()),
    );

    let mut negative = vec![
        request_case(
            "wrong_domain",
            "A valid request verified by a different home domain.",
            &signed,
            OTHER_DOMAIN,
            TOKEN,
            now,
            Err(DeviceError::IdentityMismatch {
                field: "subject_domain",
            }),
        ),
        request_case(
            "wrong_token",
            "The token does not hash to token_digest.",
            &signed,
            DOMAIN,
            "another-token",
            now,
            Err(DeviceError::TokenMismatch),
        ),
        request_case(
            "stale_requested_at",
            "now is more than skew_seconds after requested_at.",
            &signed,
            DOMAIN,
            TOKEN,
            requested_at() + Duration::seconds(SKEW_SECONDS + 1),
            Err(DeviceError::RequestTimeOutOfWindow),
        ),
        request_case(
            "future_requested_at",
            "now is more than skew_seconds before requested_at.",
            &signed,
            DOMAIN,
            TOKEN,
            requested_at() - Duration::seconds(SKEW_SECONDS + 1),
            Err(DeviceError::RequestTimeOutOfWindow),
        ),
    ];
    {
        let mut r = base_request();
        r.algorithm = KeyAlgorithm::XWing;
        negative.push(request_case(
            "unsupported_algorithm",
            "The request names x_wing, a KEM algorithm. Only ml_dsa_65 device keys are accepted for a new enrollment.",
            &raw_request(&r, device::ENROLLMENT_REQUEST_TAG, &DEVICE_SEED),
            DOMAIN,
            TOKEN,
            now,
            Err(DeviceError::UnsupportedAlgorithm(
                KeyAlgorithm::XWing.as_str().to_string(),
            )),
        ));
    }
    {
        // A classical device key: a real Ed25519 key that signs its own
        // request. A new enrollment is always ML-DSA-65, so this is refused
        // before and after the classical sunset.
        let (ed_pk, ed_sk) = crypto::keypair_from_seed(SigningAlgorithm::Ed25519, &DEVICE_SEED);
        let mut r = base_request();
        r.algorithm = KeyAlgorithm::Ed25519;
        r.public_key = ed_pk;
        let bytes = generated::encode_device_enrollment_request(&r).unwrap();
        let signed = SignedDeviceEnrollmentRequest {
            signature: crypto::sign_with_algorithm(
                SigningAlgorithm::Ed25519,
                &envelope_signature_input(device::ENROLLMENT_REQUEST_TAG, &bytes),
                &ed_sk,
            )
            .unwrap(),
            request: bytes,
        };
        negative.push(request_case(
            "classical_ed25519_device_key",
            "The request names a real Ed25519 key and that key signed it. A new enrollment must be ml_dsa_65, so the request is refused at any time.",
            &signed,
            DOMAIN,
            TOKEN,
            now,
            Err(DeviceError::UnsupportedAlgorithm(
                KeyAlgorithm::Ed25519.as_str().to_string(),
            )),
        ));
    }
    {
        let mut r = base_request();
        for (name, len) in [
            (
                "malformed_public_key_short",
                crypto::ML_DSA_65_PUBLIC_KEY_LEN - 1,
            ),
            (
                "malformed_public_key_long",
                crypto::ML_DSA_65_PUBLIC_KEY_LEN + 1,
            ),
            ("malformed_public_key_classical_length", 32),
        ] {
            r.public_key = vec![0u8; len];
            negative.push(request_case(
                name,
                &format!(
                    "The public key is {len} bytes. An ml_dsa_65 public key is {} bytes.",
                    crypto::ML_DSA_65_PUBLIC_KEY_LEN
                ),
                &raw_request(&r, device::ENROLLMENT_REQUEST_TAG, &DEVICE_SEED),
                DOMAIN,
                TOKEN,
                now,
                Err(DeviceError::MalformedPublicKey),
            ));
        }
    }
    negative.push(request_case(
        "possession_signature_by_other_key",
        "The request names the device key, but another key signed it.",
        &raw_request(&req, device::ENROLLMENT_REQUEST_TAG, &OTHER_DEVICE_SEED),
        DOMAIN,
        TOKEN,
        now,
        Err(DeviceError::BadSignature),
    ));
    negative.push(request_case(
        "signed_under_proof_tag",
        "The device key signed the same bytes under the device proof tag.",
        &raw_request(&req, device::PROOF_TAG, &DEVICE_SEED),
        DOMAIN,
        TOKEN,
        now,
        Err(DeviceError::BadSignature),
    ));
    {
        let mut r = base_request();
        r.protection = DeviceKeyProtection::Hardware;
        let tampered = SignedDeviceEnrollmentRequest {
            request: generated::encode_device_enrollment_request(&r).unwrap(),
            signature: signed.signature.clone(),
        };
        negative.push(request_case(
            "tampered_request",
            "protection changed to hardware after signing; original signature kept.",
            &tampered,
            DOMAIN,
            TOKEN,
            now,
            Err(DeviceError::BadSignature),
        ));
    }

    json!({
        "note": "DeviceEnrollmentRequest: the new device key signs CBOR([tag, request_bytes]) to prove possession. request_bytes is the exact deterministic CBOR encoding. token_digest is SHA-256 of the token text and is compared in constant time. requested_at must be within skew_seconds of now in both directions. Only ml_dsa_65 device keys are accepted for a new enrollment. ALL KEYS IN THIS FILE ARE FIXED, PUBLICLY-KNOWN TEST-ONLY MATERIAL.",
        "tag": device::ENROLLMENT_REQUEST_TAG,
        "request_cbor_hex": hex(&bytes),
        "signature_input_cbor_hex": hex(&device::enrollment_request_signature_input(&bytes)),
        "device_key": key_json("device", &DEVICE_SEED),
        "other_device_key": key_json("other_device", &OTHER_DEVICE_SEED),
        "cases": [positive],
        "negative_cases": negative,
    })
}

// ---------------------------------------------------------------------
// device_enrollment.json
// ---------------------------------------------------------------------

fn signed_enrollment() -> SignedDeviceEnrollment {
    let signed_req = device::sign_enrollment_request(&base_request(), &DEVICE_SEED).unwrap();
    let verified =
        device::verify_enrollment_request(&signed_req, DOMAIN, TOKEN, requested_at(), SKEW_SECONDS)
            .unwrap();
    device::sign_device_enrollment(
        &verified,
        SUBJECT,
        DOMAIN,
        enrolled_at(),
        &[domain_signer(&DOMAIN_SIGNING_SEED)],
    )
    .unwrap()
}

fn enrollment_record() -> DeviceEnrollment {
    generated::decode_device_enrollment(&signed_enrollment().enrollment).unwrap()
}

fn raw_enrollment(record: &DeviceEnrollment, tag: &str, seed: &[u8; 32]) -> SignedDeviceEnrollment {
    let bytes = generated::encode_device_enrollment(record).unwrap();
    SignedDeviceEnrollment {
        signatures: one_domain_signature(tag, &bytes, seed),
        enrollment: bytes,
    }
}

fn enrollment_json(signed: &SignedDeviceEnrollment) -> Value {
    json!({
        "enrollment_cbor_hex": hex(&signed.enrollment),
        "signatures": signatures_json(&signed.signatures),
    })
}

fn enrollment_case(
    name: &str,
    description: &str,
    signed: &SignedDeviceEnrollment,
    keys: &DomainKeySet,
    expected: Result<(), DeviceError>,
) -> Value {
    let result = device::verify_device_enrollment(signed, keys);
    match (&expected, &result) {
        (Ok(()), Ok(_)) => {}
        (Err(e), Err(got)) => assert_eq!(e, got, "{name}"),
        _ => panic!("{name}: expected {expected:?}, got {result:?}"),
    }
    let mut case = json!({
        "name": name,
        "description": description,
        "signed": enrollment_json(signed),
        "home_domain_keys": domain_keys_json(keys),
        "expected_valid": expected.is_ok(),
    });
    if let Ok(v) = result {
        case["expected"] = json!({
            "subject_user_id": v.subject_user_id(),
            "subject_domain": v.subject_domain(),
            "device_key_id": v.device_key_id(),
            "algorithm": v.algorithm().as_str(),
            "public_key_hex": hex(v.public_key()),
            "protection": v.protection().as_str(),
            "evidence_verified": v.evidence_verified(),
            "enrolled_at": rfc3339(v.enrolled_at()),
        });
    }
    case
}

fn enrollment_vectors() -> Value {
    let signed = signed_enrollment();
    let record = enrollment_record();

    let mut cases = vec![enrollment_case(
        "valid_enrollment",
        "The home domain signs the record with a key that is valid at enrolled_at.",
        &signed,
        &home_keys(),
        Ok(()),
    )];
    {
        let mut key = domain_key();
        key.revoked_at = Some(enrolled_at() + Duration::days(1));
        key.expires_at = enrolled_at() + Duration::days(2);
        cases.push(enrollment_case(
            "domain_key_revoked_after_enrolled_at",
            "The signing key was revoked and expired after enrolled_at. The record keeps its meaning (invariant I-7).",
            &signed,
            &home_keys_with(key),
            Ok(()),
        ));
    }

    let mut negative = Vec::new();
    negative.push(enrollment_case(
        "signed_by_non_domain_key",
        "The signature names the domain key id, but another key made it.",
        &raw_enrollment(&record, device::ENROLLMENT_TAG, &IMPOSTOR_DOMAIN_SEED),
        &home_keys(),
        Err(DeviceError::UntrustedRecord),
    ));
    {
        let mut key = domain_key();
        key.revoked_at = Some(enrolled_at());
        negative.push(enrollment_case(
            "domain_key_revoked_at_enrolled_at",
            "The domain key was revoked at enrolled_at.",
            &signed,
            &home_keys_with(key),
            Err(DeviceError::UntrustedRecord),
        ));
    }
    {
        let mut key = domain_key();
        key.expires_at = enrolled_at() - Duration::seconds(1);
        negative.push(enrollment_case(
            "domain_key_expired_before_enrolled_at",
            "The domain key expired before enrolled_at.",
            &signed,
            &home_keys_with(key),
            Err(DeviceError::UntrustedRecord),
        ));
    }
    {
        let mut r = record.clone();
        r.device_key_id = device_id_of(&OTHER_DEVICE_SEED);
        negative.push(enrollment_case(
            "device_key_id_mismatch",
            "device_key_id is the fingerprint of another key. The domain signature is genuine.",
            &raw_enrollment(&r, device::ENROLLMENT_TAG, &DOMAIN_SIGNING_SEED),
            &home_keys(),
            Err(DeviceError::DeviceKeyIdMismatch),
        ));
    }
    negative.push(enrollment_case(
        "signed_under_status_tag",
        "The domain signed the same bytes under the enrollment status tag.",
        &raw_enrollment(&record, device::ENROLLMENT_STATUS_TAG, &DOMAIN_SIGNING_SEED),
        &home_keys(),
        Err(DeviceError::UntrustedRecord),
    ));
    {
        let mut r = record.clone();
        r.evidence_verified = true;
        let tampered = SignedDeviceEnrollment {
            enrollment: generated::encode_device_enrollment(&r).unwrap(),
            signatures: signed.signatures.clone(),
        };
        negative.push(enrollment_case(
            "tampered_enrollment",
            "evidence_verified changed to true after signing; original signature kept.",
            &tampered,
            &home_keys(),
            Err(DeviceError::UntrustedRecord),
        ));
    }
    {
        let mut keys = home_keys();
        keys.domain = OTHER_DOMAIN.to_string();
        negative.push(enrollment_case(
            "other_home_domain",
            "The record is verified with the key set of another domain name.",
            &signed,
            &keys,
            Err(DeviceError::IdentityMismatch {
                field: "subject_domain",
            }),
        ));
    }

    json!({
        "note": "DeviceEnrollment: the home domain signs CBOR([tag, enrollment_bytes]) one time. The record has no expiry. A domain key counts when it is a signing key, the signature names the home domain, and the key was neither revoked nor expired at enrolled_at (revoked_at <= enrolled_at or expires_at <= enrolled_at refuses). At least one signature must verify. ALL KEYS IN THIS FILE ARE FIXED, PUBLICLY-KNOWN TEST-ONLY MATERIAL.",
        "tag": device::ENROLLMENT_TAG,
        "enrollment_cbor_hex": hex(&signed.enrollment),
        "signature_input_cbor_hex": hex(&device::enrollment_signature_input(&signed.enrollment)),
        "domain_signing_key": key_json("domain", &DOMAIN_SIGNING_SEED),
        "device_key": key_json("device", &DEVICE_SEED),
        "cases": cases,
        "negative_cases": negative,
    })
}

// ---------------------------------------------------------------------
// device_proof.json
// ---------------------------------------------------------------------

fn proof_challenge() -> [u8; 32] {
    device::device_operation_challenge("authorize", b"example-signed-request")
}

fn base_proof() -> DeviceProof {
    DeviceProof {
        subject_user_id: SUBJECT.to_string(),
        subject_domain: DOMAIN.to_string(),
        device_key_id: device_id_of(&DEVICE_SEED),
        audience: AUDIENCE.to_string(),
        challenge: proof_challenge().to_vec(),
        issued_at: proof_issued_at(),
        expires_at: proof_issued_at() + Duration::seconds(device::DEFAULT_PROOF_LIFETIME_SECONDS),
    }
}

fn raw_proof(
    proof: &DeviceProof,
    enrollment: SignedDeviceEnrollment,
    tag: &str,
    seed: &[u8; 32],
) -> SignedDeviceProof {
    let bytes = generated::encode_device_proof(proof).unwrap();
    SignedDeviceProof {
        signature: raw_sign(tag, &bytes, seed),
        proof: bytes,
        enrollment,
    }
}

fn proof_case(
    name: &str,
    description: &str,
    signed: &SignedDeviceProof,
    now: OffsetDateTime,
    expected: Result<(), DeviceError>,
) -> Value {
    let result = device::verify_device_proof(
        signed,
        &home_keys(),
        AUDIENCE,
        &proof_challenge(),
        now,
        SKEW_SECONDS,
        MAX_PROOF_LIFETIME_SECONDS,
    );
    match (&expected, &result) {
        (Ok(()), Ok(_)) => {}
        (Err(e), Err(got)) => assert_eq!(e, got, "{name}"),
        _ => panic!("{name}: expected {expected:?}, got {result:?}"),
    }
    let mut case = json!({
        "name": name,
        "description": description,
        "signed": {
            "proof_cbor_hex": hex(&signed.proof),
            "signature_hex": hex(&signed.signature),
            "enrollment": enrollment_json(&signed.enrollment),
        },
        "now": rfc3339(now),
        "expected_valid": expected.is_ok(),
    });
    if let Ok(v) = result {
        case["expected"] = json!({
            "subject_user_id": v.subject_user_id(),
            "subject_domain": v.subject_domain(),
            "device_key_id": v.device_key_id(),
            "proof_digest_hex": hex(&v.proof_digest()),
        });
    }
    case
}

fn proof_vectors() -> Value {
    let enrollment = signed_enrollment();
    let signed =
        device::sign_device_proof(&base_proof(), enrollment.clone(), &DEVICE_SEED).unwrap();
    let sign =
        |p: &DeviceProof| device::sign_device_proof(p, enrollment.clone(), &DEVICE_SEED).unwrap();

    let cases = vec![proof_case(
        "valid_proof",
        "The enrolled device signs a proof for the expected audience and challenge.",
        &signed,
        proof_now(),
        Ok(()),
    )];

    let mut negative = Vec::new();
    negative.push(proof_case(
        "proof_by_other_key",
        "Another key signed the proof. The attached record is genuine.",
        &raw_proof(
            &base_proof(),
            enrollment.clone(),
            device::PROOF_TAG,
            &OTHER_DEVICE_SEED,
        ),
        proof_now(),
        Err(DeviceError::BadSignature),
    ));
    {
        let mut p = base_proof();
        p.audience = OTHER_DOMAIN.to_string();
        negative.push(proof_case(
            "wrong_audience",
            "The proof is for another audience.",
            &sign(&p),
            proof_now(),
            Err(DeviceError::AudienceMismatch),
        ));
    }
    {
        let mut p = base_proof();
        p.challenge = device::device_operation_challenge("unenroll", b"").to_vec();
        negative.push(proof_case(
            "wrong_challenge",
            "The proof is bound to the unenroll challenge.",
            &sign(&p),
            proof_now(),
            Err(DeviceError::ChallengeMismatch),
        ));
    }
    negative.push(proof_case(
        "expired",
        "now is equal to expires_at.",
        &signed,
        base_proof().expires_at,
        Err(DeviceError::ProofExpired),
    ));
    {
        let mut p = base_proof();
        p.issued_at = proof_now() + Duration::seconds(SKEW_SECONDS + 1);
        p.expires_at = p.issued_at + Duration::seconds(60);
        negative.push(proof_case(
            "issued_in_future",
            "issued_at is more than skew_seconds after now.",
            &sign(&p),
            proof_now(),
            Err(DeviceError::ProofNotYetValid),
        ));
    }
    {
        let mut p = base_proof();
        p.expires_at = p.issued_at + Duration::seconds(MAX_PROOF_LIFETIME_SECONDS + 1);
        negative.push(proof_case(
            "lifetime_above_cap",
            "expires_at - issued_at is one second more than max_lifetime_seconds.",
            &sign(&p),
            proof_now(),
            Err(DeviceError::ProofLifetimeTooLong),
        ));
    }
    {
        let mut p = base_proof();
        p.expires_at = p.issued_at;
        negative.push(proof_case(
            "expires_at_not_after_issued_at",
            "expires_at is equal to issued_at.",
            &sign(&p),
            proof_now(),
            Err(DeviceError::BadProofWindow),
        ));
    }
    {
        let mut p = base_proof();
        p.subject_user_id = "018f3333-0000-7000-8000-000000000043".to_string();
        negative.push(proof_case(
            "subject_differs_from_enrollment",
            "The device signs a proof for another account than the record.",
            &raw_proof(&p, enrollment.clone(), device::PROOF_TAG, &DEVICE_SEED),
            proof_now(),
            Err(DeviceError::IdentityMismatch {
                field: "subject_user_id",
            }),
        ));
    }
    {
        let mut p = base_proof();
        p.device_key_id = device_id_of(&OTHER_DEVICE_SEED);
        negative.push(proof_case(
            "device_key_id_differs_from_enrollment",
            "The proof names another device_key_id than the record.",
            &raw_proof(&p, enrollment.clone(), device::PROOF_TAG, &DEVICE_SEED),
            proof_now(),
            Err(DeviceError::IdentityMismatch {
                field: "device_key_id",
            }),
        ));
    }
    negative.push(proof_case(
        "signed_under_request_tag",
        "The device key signed the same proof bytes under the enrollment request tag.",
        &raw_proof(
            &base_proof(),
            enrollment.clone(),
            device::ENROLLMENT_REQUEST_TAG,
            &DEVICE_SEED,
        ),
        proof_now(),
        Err(DeviceError::BadSignature),
    ));
    {
        let mut p = base_proof();
        p.expires_at -= Duration::seconds(1);
        let tampered = SignedDeviceProof {
            proof: generated::encode_device_proof(&p).unwrap(),
            signature: signed.signature.clone(),
            enrollment: enrollment.clone(),
        };
        negative.push(proof_case(
            "tampered_proof",
            "expires_at changed after signing; original signature kept.",
            &tampered,
            proof_now(),
            Err(DeviceError::BadSignature),
        ));
    }
    {
        let untrusted = raw_enrollment(
            &enrollment_record(),
            device::ENROLLMENT_TAG,
            &IMPOSTOR_DOMAIN_SEED,
        );
        negative.push(proof_case(
            "untrusted_enrollment",
            "A good device signature, but the attached record is signed by a key that is not a home domain key.",
            &raw_proof(&base_proof(), untrusted, device::PROOF_TAG, &DEVICE_SEED),
            proof_now(),
            Err(DeviceError::UntrustedRecord),
        ));
    }

    json!({
        "note": "DeviceProof: the enrolled device key signs CBOR([tag, proof_bytes]). The proof carries its SignedDeviceEnrollment. A verifier checks the record against home_domain_keys, that subject_user_id, subject_domain, and device_key_id equal the record, the signature by the enrolled key, audience, challenge (constant time), issued_at <= now + skew_seconds, expires_at > issued_at, expires_at - issued_at <= max_lifetime_seconds, and now < expires_at. proof_digest is SHA-256 of proof_bytes; a verifier records it to refuse replays. A proof shows where a request came from; it does not show that the device is still enrolled, and it gives no authority by itself. ALL KEYS IN THIS FILE ARE FIXED, PUBLICLY-KNOWN TEST-ONLY MATERIAL.",
        "tag": device::PROOF_TAG,
        "proof_cbor_hex": hex(&signed.proof),
        "signature_input_cbor_hex": hex(&device::proof_signature_input(&signed.proof)),
        "home_domain_keys": domain_keys_json(&home_keys()),
        "expected_audience": AUDIENCE,
        "expected_challenge_hex": hex(&proof_challenge()),
        "skew_seconds": SKEW_SECONDS,
        "max_lifetime_seconds": MAX_PROOF_LIFETIME_SECONDS,
        "device_key": key_json("device", &DEVICE_SEED),
        "other_device_key": key_json("other_device", &OTHER_DEVICE_SEED),
        "cases": cases,
        "negative_cases": negative,
    })
}

// ---------------------------------------------------------------------
// device_enrollment_status.json
// ---------------------------------------------------------------------

fn base_status(state: DeviceEnrollmentState) -> DeviceEnrollmentStatus {
    DeviceEnrollmentStatus {
        subject_user_id: SUBJECT.to_string(),
        subject_domain: DOMAIN.to_string(),
        device_key_id: device_id_of(&DEVICE_SEED),
        state,
        revoked_at: match state {
            DeviceEnrollmentState::Revoked => Some(ts("2026-12-02T09:00:00+00:00")),
            _ => None,
        },
        checked_at: checked_at(),
    }
}

fn raw_status(
    status: &DeviceEnrollmentStatus,
    tag: &str,
    seed: &[u8; 32],
) -> SignedDeviceEnrollmentStatus {
    let bytes = generated::encode_device_enrollment_status(status).unwrap();
    SignedDeviceEnrollmentStatus {
        signatures: one_domain_signature(tag, &bytes, seed),
        status: bytes,
    }
}

fn status_case(
    name: &str,
    description: &str,
    signed: &SignedDeviceEnrollmentStatus,
    keys: &DomainKeySet,
    expected_subject_user_id: &str,
    expected_device_key_id: &str,
    expected: Result<(), DeviceError>,
) -> Value {
    let result = device::verify_enrollment_status(
        signed,
        keys,
        expected_subject_user_id,
        expected_device_key_id,
    );
    match (&expected, &result) {
        (Ok(()), Ok(_)) => {}
        (Err(e), Err(got)) => assert_eq!(e, got, "{name}"),
        _ => panic!("{name}: expected {expected:?}, got {result:?}"),
    }
    let mut case = json!({
        "name": name,
        "description": description,
        "signed": {
            "status_cbor_hex": hex(&signed.status),
            "signatures": signatures_json(&signed.signatures),
        },
        "home_domain_keys": domain_keys_json(keys),
        "expected_subject_user_id": expected_subject_user_id,
        "expected_device_key_id": expected_device_key_id,
        "expected_valid": expected.is_ok(),
    });
    if let Ok(v) = result {
        case["expected"] = json!({
            "state": v.state().as_str(),
            "revoked_at": v.revoked_at().map(rfc3339),
            "checked_at": rfc3339(v.checked_at()),
        });
    }
    case
}

fn status_vectors() -> Value {
    let device_id = device_id_of(&DEVICE_SEED);
    let sign = |s: &DeviceEnrollmentStatus| {
        device::sign_enrollment_status(s, &[domain_signer(&DOMAIN_SIGNING_SEED)]).unwrap()
    };
    let enrolled = sign(&base_status(DeviceEnrollmentState::Enrolled));

    let mut cases = Vec::new();
    for state in [
        DeviceEnrollmentState::Enrolled,
        DeviceEnrollmentState::Revoked,
        DeviceEnrollmentState::Unknown,
    ] {
        cases.push(status_case(
            &format!("valid_{}", state.as_str()),
            "A status signed by a home domain key that is valid at checked_at.",
            &sign(&base_status(state)),
            &home_keys(),
            SUBJECT,
            &device_id,
            Ok(()),
        ));
    }

    let mut negative = Vec::new();
    negative.push(status_case(
        "other_device",
        "A genuine status, but the caller asked about another device.",
        &enrolled,
        &home_keys(),
        SUBJECT,
        &device_id_of(&OTHER_DEVICE_SEED),
        Err(DeviceError::IdentityMismatch {
            field: "device_key_id",
        }),
    ));
    negative.push(status_case(
        "other_subject",
        "A genuine status, but the caller asked about another account.",
        &enrolled,
        &home_keys(),
        "018f3333-0000-7000-8000-000000000043",
        &device_id,
        Err(DeviceError::IdentityMismatch {
            field: "subject_user_id",
        }),
    ));
    negative.push(status_case(
        "signed_under_enrollment_tag",
        "The domain signed the same status bytes under the enrollment tag.",
        &raw_status(
            &base_status(DeviceEnrollmentState::Enrolled),
            device::ENROLLMENT_TAG,
            &DOMAIN_SIGNING_SEED,
        ),
        &home_keys(),
        SUBJECT,
        &device_id,
        Err(DeviceError::UntrustedRecord),
    ));
    {
        let mut s = base_status(DeviceEnrollmentState::Unknown);
        s.revoked_at = Some(checked_at());
        negative.push(status_case(
            "unknown_with_revoked_at",
            "state unknown must have no revoked_at. The domain signature is genuine.",
            &raw_status(&s, device::ENROLLMENT_STATUS_TAG, &DOMAIN_SIGNING_SEED),
            &home_keys(),
            SUBJECT,
            &device_id,
            Err(DeviceError::InconsistentStatus),
        ));
        let mut r = base_status(DeviceEnrollmentState::Revoked);
        r.revoked_at = None;
        negative.push(status_case(
            "revoked_without_revoked_at",
            "state revoked must have revoked_at. The domain signature is genuine.",
            &raw_status(&r, device::ENROLLMENT_STATUS_TAG, &DOMAIN_SIGNING_SEED),
            &home_keys(),
            SUBJECT,
            &device_id,
            Err(DeviceError::InconsistentStatus),
        ));
    }
    {
        let tampered = SignedDeviceEnrollmentStatus {
            status: generated::encode_device_enrollment_status(&base_status(
                DeviceEnrollmentState::Revoked,
            ))
            .unwrap(),
            signatures: enrolled.signatures.clone(),
        };
        negative.push(status_case(
            "tampered_status",
            "The enrolled status bytes replaced by revoked bytes; original signature kept.",
            &tampered,
            &home_keys(),
            SUBJECT,
            &device_id,
            Err(DeviceError::UntrustedRecord),
        ));
    }
    {
        let mut key = domain_key();
        key.expires_at = checked_at();
        negative.push(status_case(
            "domain_key_expired_at_checked_at",
            "The domain key expired at checked_at.",
            &enrolled,
            &home_keys_with(key),
            SUBJECT,
            &device_id,
            Err(DeviceError::UntrustedRecord),
        ));
    }

    json!({
        "note": "DeviceEnrollmentStatus: the home domain signs CBOR([tag, status_bytes]). A verifier checks subject_domain equals the home domain, subject_user_id and device_key_id equal what it asked about, state revoked has revoked_at and the other states have none, and at least one signature by a home domain signing key that was valid at checked_at. How old checked_at may be is the decision of the verifier. ALL KEYS IN THIS FILE ARE FIXED, PUBLICLY-KNOWN TEST-ONLY MATERIAL.",
        "tag": device::ENROLLMENT_STATUS_TAG,
        "status_cbor_hex": hex(&enrolled.status),
        "signature_input_cbor_hex": hex(&device::enrollment_status_signature_input(&enrolled.status)),
        "domain_signing_key": key_json("domain", &DOMAIN_SIGNING_SEED),
        "cases": cases,
        "negative_cases": negative,
    })
}
