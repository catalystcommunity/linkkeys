//! Consumer zero for the device vectors in `sdks/regular-rp/conformance/`
//! (`device_*.json`). It reads the checked-in JSON and verifies every
//! positive and negative case against the real `liblinkkeys::device`
//! implementation.
//!
//! This is an integration test, so it may read files. The vectors come from
//! `crates/liblinkkeys/examples/generate_device_vectors.rs`. This test
//! follows `application_key_conformance.rs` in structure.

use liblinkkeys::claims::DomainKeySet;
use liblinkkeys::device;
use liblinkkeys::generated::types::{
    ClaimSignature, DomainPublicKey, KeyAlgorithm, KeyUsage, SignedDeviceEnrollment,
    SignedDeviceEnrollmentRequest, SignedDeviceEnrollmentStatus, SignedDeviceProof,
};
use serde_json::Value;
use std::path::PathBuf;
use time::OffsetDateTime;

fn conformance_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../sdks/regular-rp/conformance")
}

fn load(name: &str) -> Value {
    let path = conformance_dir().join(name);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("read {}: {} (run the generator?)", path.display(), e));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("parse {}: {}", path.display(), e))
}

fn hex_decode(s: &str) -> Vec<u8> {
    assert_eq!(s.len() % 2, 0, "odd-length hex string: {s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn s(v: &Value, field: &str) -> String {
    v[field]
        .as_str()
        .unwrap_or_else(|| panic!("missing/non-string field {field:?} in {v}"))
        .to_string()
}

fn time(v: &Value, field: &str) -> OffsetDateTime {
    liblinkkeys::timestamp::parse_rfc3339(&s(v, field))
        .unwrap_or_else(|e| panic!("bad timestamp field {field:?} in {v}: {e}"))
}

fn opt_time(v: &Value, field: &str) -> Option<OffsetDateTime> {
    v.get(field)
        .and_then(|f| f.as_str())
        .map(|_| time(v, field))
}

fn label(case: &Value) -> String {
    s(case, "name")
}

fn all_cases(d: &Value) -> Vec<&Value> {
    let positive = d["cases"].as_array().unwrap();
    let negative = d["negative_cases"].as_array().unwrap();
    assert!(!positive.is_empty() && !negative.is_empty());
    for c in positive {
        assert!(c["expected_valid"].as_bool().unwrap(), "{}", label(c));
    }
    for c in negative {
        assert!(!c["expected_valid"].as_bool().unwrap(), "{}", label(c));
    }
    positive.iter().chain(negative.iter()).collect()
}

fn domain_keys_from(v: &Value) -> DomainKeySet {
    let keys = v["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| DomainPublicKey {
            key_id: s(k, "key_id"),
            public_key: hex_decode(&s(k, "public_key_hex")),
            fingerprint: s(k, "fingerprint"),
            algorithm: KeyAlgorithm::from_label(&s(k, "algorithm")).unwrap(),
            key_usage: KeyUsage::from_label(&s(k, "key_usage")).unwrap(),
            created_at: time(k, "created_at"),
            expires_at: time(k, "expires_at"),
            revoked_at: opt_time(k, "revoked_at"),
            signed_by_key_id: None,
            key_signature: None,
        })
        .collect();
    DomainKeySet {
        domain: s(v, "domain"),
        keys,
    }
}

fn signatures_from(v: &Value) -> Vec<ClaimSignature> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|sig| ClaimSignature {
            domain: s(sig, "domain"),
            signed_by_key_id: s(sig, "signed_by_key_id"),
            signature: hex_decode(&s(sig, "signature_hex")),
        })
        .collect()
}

fn enrollment_from(v: &Value) -> SignedDeviceEnrollment {
    SignedDeviceEnrollment {
        enrollment: hex_decode(&s(v, "enrollment_cbor_hex")),
        signatures: signatures_from(&v["signatures"]),
    }
}

// ---------------------------------------------------------------------
// device_derivations.json
// ---------------------------------------------------------------------

#[test]
fn derivations_match() {
    let d = load("device_derivations.json");
    for c in d["device_key_ids"].as_array().unwrap() {
        let alg = KeyAlgorithm::from_label(&s(c, "algorithm")).unwrap();
        assert_eq!(
            device::device_key_id(alg, &hex_decode(&s(c, "public_key_hex"))),
            s(c, "device_key_id")
        );
    }
    for c in d["token_digests"].as_array().unwrap() {
        assert_eq!(
            hex(&device::token_digest(&s(c, "token"))),
            s(c, "digest_hex")
        );
    }
    for c in d["challenges"].as_array().unwrap() {
        assert_eq!(
            hex(&device::device_operation_challenge(
                &s(c, "op"),
                &hex_decode(&s(c, "body_hex"))
            )),
            s(c, "challenge_hex")
        );
    }
}

// ---------------------------------------------------------------------
// device_enrollment_request.json
// ---------------------------------------------------------------------

#[test]
fn enrollment_request_vectors() {
    let d = load("device_enrollment_request.json");
    assert_eq!(s(&d, "tag"), device::ENROLLMENT_REQUEST_TAG);
    assert_eq!(
        hex(&device::enrollment_request_signature_input(&hex_decode(
            &s(&d, "request_cbor_hex")
        ))),
        s(&d, "signature_input_cbor_hex")
    );
    for case in all_cases(&d) {
        let signed = SignedDeviceEnrollmentRequest {
            request: hex_decode(&s(&case["signed"], "request_cbor_hex")),
            signature: hex_decode(&s(&case["signed"], "signature_hex")),
        };
        let result = device::verify_enrollment_request(
            &signed,
            &s(case, "expected_domain"),
            &s(case, "token"),
            time(case, "now"),
            case["skew_seconds"].as_i64().unwrap(),
        );
        assert_eq!(
            result.is_ok(),
            case["expected_valid"].as_bool().unwrap(),
            "{}: {:?}",
            label(case),
            result
        );
        if let Ok(v) = result {
            assert_eq!(v.device_key_id(), s(case, "expected_device_key_id"));
        }
    }
}

// ---------------------------------------------------------------------
// device_enrollment.json
// ---------------------------------------------------------------------

#[test]
fn enrollment_vectors() {
    let d = load("device_enrollment.json");
    assert_eq!(s(&d, "tag"), device::ENROLLMENT_TAG);
    assert_eq!(
        hex(&device::enrollment_signature_input(&hex_decode(&s(
            &d,
            "enrollment_cbor_hex"
        )))),
        s(&d, "signature_input_cbor_hex")
    );
    for case in all_cases(&d) {
        let signed = enrollment_from(&case["signed"]);
        let keys = domain_keys_from(&case["home_domain_keys"]);
        let result = device::verify_device_enrollment(&signed, &keys);
        assert_eq!(
            result.is_ok(),
            case["expected_valid"].as_bool().unwrap(),
            "{}: {:?}",
            label(case),
            result
        );
        if let Ok(v) = result {
            let e = &case["expected"];
            assert_eq!(v.subject_user_id(), s(e, "subject_user_id"));
            assert_eq!(v.subject_domain(), s(e, "subject_domain"));
            assert_eq!(v.device_key_id(), s(e, "device_key_id"));
            assert_eq!(v.algorithm().as_str(), s(e, "algorithm"));
            assert_eq!(hex(v.public_key()), s(e, "public_key_hex"));
            assert_eq!(v.protection().as_str(), s(e, "protection"));
            assert_eq!(
                v.evidence_verified(),
                e["evidence_verified"].as_bool().unwrap()
            );
            assert_eq!(v.enrolled_at(), time(e, "enrolled_at"));
        }
    }
}

// ---------------------------------------------------------------------
// device_proof.json
// ---------------------------------------------------------------------

#[test]
fn proof_vectors() {
    let d = load("device_proof.json");
    assert_eq!(s(&d, "tag"), device::PROOF_TAG);
    assert_eq!(
        hex(&device::proof_signature_input(&hex_decode(&s(
            &d,
            "proof_cbor_hex"
        )))),
        s(&d, "signature_input_cbor_hex")
    );
    let keys = domain_keys_from(&d["home_domain_keys"]);
    let audience = s(&d, "expected_audience");
    let challenge = hex_decode(&s(&d, "expected_challenge_hex"));
    let skew = d["skew_seconds"].as_i64().unwrap();
    let max_lifetime = d["max_lifetime_seconds"].as_i64().unwrap();
    for case in all_cases(&d) {
        let signed = SignedDeviceProof {
            proof: hex_decode(&s(&case["signed"], "proof_cbor_hex")),
            signature: hex_decode(&s(&case["signed"], "signature_hex")),
            enrollment: enrollment_from(&case["signed"]["enrollment"]),
        };
        let result = device::verify_device_proof(
            &signed,
            &keys,
            &audience,
            &challenge,
            time(case, "now"),
            skew,
            max_lifetime,
        );
        assert_eq!(
            result.is_ok(),
            case["expected_valid"].as_bool().unwrap(),
            "{}: {:?}",
            label(case),
            result
        );
        if let Ok(v) = result {
            let e = &case["expected"];
            assert_eq!(v.subject_user_id(), s(e, "subject_user_id"));
            assert_eq!(v.subject_domain(), s(e, "subject_domain"));
            assert_eq!(v.device_key_id(), s(e, "device_key_id"));
            assert_eq!(hex(&v.proof_digest()), s(e, "proof_digest_hex"));
        }
    }
}

// ---------------------------------------------------------------------
// device_enrollment_status.json
// ---------------------------------------------------------------------

#[test]
fn enrollment_status_vectors() {
    let d = load("device_enrollment_status.json");
    assert_eq!(s(&d, "tag"), device::ENROLLMENT_STATUS_TAG);
    assert_eq!(
        hex(&device::enrollment_status_signature_input(&hex_decode(&s(
            &d,
            "status_cbor_hex"
        )))),
        s(&d, "signature_input_cbor_hex")
    );
    for case in all_cases(&d) {
        let signed = SignedDeviceEnrollmentStatus {
            status: hex_decode(&s(&case["signed"], "status_cbor_hex")),
            signatures: signatures_from(&case["signed"]["signatures"]),
        };
        let keys = domain_keys_from(&case["home_domain_keys"]);
        let result = device::verify_enrollment_status(
            &signed,
            &keys,
            &s(case, "expected_subject_user_id"),
            &s(case, "expected_device_key_id"),
        );
        assert_eq!(
            result.is_ok(),
            case["expected_valid"].as_bool().unwrap(),
            "{}: {:?}",
            label(case),
            result
        );
        if let Ok(v) = result {
            let e = &case["expected"];
            assert_eq!(v.state().as_str(), s(e, "state"));
            assert_eq!(v.revoked_at(), opt_time(e, "revoked_at"));
            assert_eq!(v.checked_at(), time(e, "checked_at"));
        }
    }
}
