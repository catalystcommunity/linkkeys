//! Consumer zero for the application claim and application session vectors
//! in `sdks/regular-rp/conformance/` (`application_claims.json` and
//! `application_session.json`). Reads the checked-in JSON and checks every
//! positive AND negative case against the real implementation, with each
//! input built from the JSON alone, the way another language's SDK must.
//!
//! Regenerate the vectors with
//! `cargo run -p liblinkkeys --features deterministic-signatures --example
//! generate_application_session_vectors -- sdks/regular-rp/conformance/`.
//!
//! ML-DSA-65 signs in hedged mode unless the `deterministic-signatures`
//! feature is on, so a signature made here is compared with the vector's
//! byte for byte only under that feature. Without it, both signatures must
//! verify over the published signature input, and every other byte of the
//! signed envelope must match.

use liblinkkeys::application_claims as ac;
use liblinkkeys::application_keys::{
    self as ak, ApplicationKeyRef, ApplicationSigner, InstanceRef,
};
use liblinkkeys::application_session as asn;
use liblinkkeys::claims::DomainKeySet;
use liblinkkeys::crypto::{self, SigningAlgorithm};
use liblinkkeys::generated::{
    self,
    types::{
        ApplicationClaim, ApplicationClaimRequest, ApplicationRef, DomainPublicKey, KeyAlgorithm,
        KeyUsage,
    },
};
use serde_json::Value;
use std::path::PathBuf;
use time::OffsetDateTime;

fn load(name: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../sdks/regular-rp/conformance")
        .join(name);
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("read {}: {e} (run the generator?)", path.display()));
    serde_json::from_str(&text).unwrap()
}

fn unhex(v: &Value) -> Vec<u8> {
    let s = v.as_str().unwrap();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Check a signature this test made against the vector's signature over the
/// same input. See the module doc for why the bytes may differ.
fn check_signature(ours: &[u8], vector: &[u8], input: &[u8], public: &[u8]) {
    crypto::verify_with_algorithm(SigningAlgorithm::MlDsa65, input, ours, public)
        .expect("our signature verifies");
    crypto::verify_with_algorithm(SigningAlgorithm::MlDsa65, input, vector, public)
        .expect("the vector signature verifies");
    if cfg!(feature = "deterministic-signatures") {
        assert_eq!(ours, vector, "deterministic signature bytes");
    }
}

fn s(v: &Value) -> String {
    v.as_str().unwrap().to_string()
}

fn time(v: &Value) -> OffsetDateTime {
    liblinkkeys::timestamp::parse_rfc3339(v.as_str().unwrap()).unwrap()
}

fn app_ref(v: &Value) -> ApplicationRef {
    ApplicationRef {
        subject_user_id: s(&v["subject_user_id"]),
        subject_domain: s(&v["subject_domain"]),
        application_id: s(&v["application_id"]),
    }
}

fn domain_keys(v: &Value) -> Vec<DomainPublicKey> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|k| DomainPublicKey {
            key_id: s(&k["key_id"]),
            public_key: unhex(&k["public_key_hex"]),
            fingerprint: s(&k["fingerprint"]),
            algorithm: KeyAlgorithm::from_label(k["algorithm"].as_str().unwrap()).unwrap(),
            key_usage: KeyUsage::from_label(k["key_usage"].as_str().unwrap()).unwrap(),
            created_at: time(&k["created_at"]),
            expires_at: time(&k["expires_at"]),
            revoked_at: k["revoked_at"].as_str().map(|_| time(&k["revoked_at"])),
            signed_by_key_id: None,
            key_signature: None,
        })
        .collect()
}

fn domain_key_sets(v: &Value) -> Vec<DomainKeySet> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|set| DomainKeySet {
            domain: s(&set["domain"]),
            keys: domain_keys(&set["keys"]),
        })
        .collect()
}

fn key_refs(v: &Value) -> Vec<ApplicationKeyRef> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|k| ApplicationKeyRef {
            key_id: s(&k["key_id"]),
            key_usage: KeyUsage::from_label(k["key_usage"].as_str().unwrap()).unwrap(),
            algorithm: KeyAlgorithm::from_label(k["algorithm"].as_str().unwrap()).unwrap(),
            public_key: unhex(&k["public_key_hex"]),
            fingerprint: s(&k["fingerprint"]),
            created_at: time(&k["created_at"]),
            expires_at: time(&k["expires_at"]),
            revoked_at: k["revoked_at"].as_str().map(|_| time(&k["revoked_at"])),
        })
        .collect()
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array().unwrap().iter().map(s).collect()
}

fn cases(section: &Value) -> Vec<&Value> {
    let mut out: Vec<&Value> = section["cases"].as_array().unwrap().iter().collect();
    out.extend(section["negative_cases"].as_array().unwrap().iter());
    out
}

fn expect(case: &Value, ok: bool) {
    let expected = case["expected_valid"].as_bool().unwrap();
    assert_eq!(
        ok, expected,
        "case {}: expected_valid = {expected}, got valid = {ok}",
        case["name"]
    );
}

// ---------------------------------------------------------------------------
// application_claims.json
// ---------------------------------------------------------------------------

#[test]
fn application_claim_signing() {
    let v = load("application_claims.json");
    assert_eq!(v["tags"]["application_claim"], ac::APPLICATION_CLAIM_TAG);
    assert_eq!(
        v["tags"]["application_claims_request"],
        ac::APPLICATION_CLAIMS_REQUEST_TAG
    );
    let sig = &v["signing"];
    let inputs = &sig["inputs"];
    let app = app_ref(&v["application"]);
    let private = unhex(&v["home_key"]["private_key_hex"]);
    let value = unhex(&inputs["claim_value_hex"]);
    let claim = ac::sign_application_claim(
        &ac::ApplicationClaimSpec {
            claim_id: inputs["claim_id"].as_str().unwrap(),
            application: &app,
            claim_type: inputs["claim_type"].as_str().unwrap(),
            claim_value: &value,
            attested_at: time(&inputs["attested_at"]),
            expires_at: time(&inputs["expires_at"]),
        },
        &[liblinkkeys::claims::ClaimSigner {
            domain: inputs["signing_domain"].as_str().unwrap(),
            key_id: v["home_key"]["key_id"].as_str().unwrap(),
            algorithm: SigningAlgorithm::MlDsa65,
            private_key_bytes: &private,
        }],
    )
    .unwrap();
    let payload = ac::application_claim_sign_payload(
        &claim.claim_id,
        &claim.claim_type,
        &claim.claim_value,
        &app,
        inputs["signing_domain"].as_str().unwrap(),
        liblinkkeys::timestamp::SignedTime::new(&claim.expires_at).unwrap(),
        liblinkkeys::timestamp::SignedTime::new(&claim.attested_at).unwrap(),
    );
    assert_eq!(payload, unhex(&sig["payload_cbor_hex"]));
    assert_ne!(payload, unhex(&sig["user_claim_payload_cbor_hex"]));
    let mut claim = claim;
    let vector_sig = unhex(&sig["signature_hex"]);
    check_signature(
        &claim.signatures[0].signature,
        &vector_sig,
        &payload,
        &unhex(&v["home_key"]["public_key_hex"]),
    );
    claim.signatures[0].signature = vector_sig;
    assert_eq!(
        generated::encode_application_claim(&claim).unwrap(),
        unhex(&sig["claim_cbor_hex"])
    );
}

#[test]
fn application_claim_verification() {
    let v = load("application_claims.json");
    for case in cases(&v["verify"]) {
        let claim = generated::decode_application_claim(&unhex(&case["claim_cbor_hex"])).unwrap();
        let expected = app_ref(&case["expected_application"]);
        let now = time(&case["now"]);
        let keys = if case["domain_keys"].is_array() {
            domain_key_sets(&case["domain_keys"])
        } else {
            domain_key_sets(&v["domain_keys"])
        };
        let ok = ac::verify_application_claim(&claim, &expected, &keys, now).is_ok();
        expect(case, ok);

        let check = ac::check_application_claim(&claim, &expected, &keys, now);
        let want = &case["expected_check"];
        assert_eq!(
            check.claim_status.as_str(),
            want["claim_status"].as_str().unwrap(),
            "case {}",
            case["name"]
        );
        let domains: Vec<(String, String)> = check
            .signing_domains
            .iter()
            .map(|d| (d.domain.clone(), d.status.as_str().to_string()))
            .collect();
        let want_domains: Vec<(String, String)> = want["signing_domains"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| (s(&d["domain"]), s(&d["status"])))
            .collect();
        assert_eq!(domains, want_domains, "case {}", case["name"]);
        assert_eq!(check.verified, want["verified"].as_bool().unwrap());
        assert_eq!(check.verified, ok, "case {}", case["name"]);
    }
}

#[test]
fn application_claim_is_not_a_user_claim() {
    let v = load("application_claims.json");
    let keys = domain_key_sets(&v["domain_keys"]);
    for case in cases(&v["user_claim_cross_check"]) {
        let claim = generated::decode_claim(&unhex(&case["claim_cbor_hex"])).unwrap();
        let ok = liblinkkeys::claims::verify_claim_signatures(
            &claim,
            case["subject_domain"].as_str().unwrap(),
            &keys,
        )
        .is_ok();
        expect(case, ok);
    }
}

#[test]
fn application_claims_request() {
    let v = load("application_claims.json");
    let r = &v["claims_request"];
    let skew = r["skew_seconds"].as_i64().unwrap();
    let default_keys = key_refs(&r["instance_keys"]);

    // Signing gives the exact bytes.
    let inputs = &r["inputs"];
    let request = generated::types::ApplicationClaimsRequest {
        application: app_ref(&inputs["application"]),
        instance_id: s(&inputs["instance_id"]),
        requested_at: time(&inputs["requested_at"]),
        nonce: unhex(&inputs["nonce_hex"]),
    };
    let private = unhex(&r["signer"]["private_key_hex"]);
    let signed = ac::sign_application_claims_request(
        &request,
        &ApplicationSigner {
            key_id: r["signer"]["key_id"].as_str().unwrap(),
            algorithm: SigningAlgorithm::MlDsa65,
            private_key_bytes: &private,
        },
    )
    .unwrap();
    assert_eq!(signed.request, unhex(&r["request_cbor_hex"]));
    let input = ac::application_claims_request_signature_input(&signed.request);
    assert_eq!(input, unhex(&r["signature_input_cbor_hex"]));
    let vector_signed =
        generated::decode_signed_application_claims_request(&unhex(&r["signed_cbor_hex"])).unwrap();
    check_signature(
        &signed.signature.signature,
        &vector_signed.signature.signature,
        &input,
        &unhex(&r["signer"]["public_key_hex"]),
    );
    let mut signed = signed;
    signed.signature.signature = vector_signed.signature.signature;
    assert_eq!(
        generated::encode_signed_application_claims_request(&signed).unwrap(),
        unhex(&r["signed_cbor_hex"])
    );
    assert_eq!(
        ac::peek_application_claims_request(&signed).unwrap(),
        request
    );

    for case in cases(r) {
        let signed =
            generated::decode_signed_application_claims_request(&unhex(&case["signed_cbor_hex"]))
                .unwrap();
        let keys = if case["instance_keys"].is_array() {
            key_refs(&case["instance_keys"])
        } else {
            default_keys.clone()
        };
        let result =
            ac::verify_application_claims_request(&signed, &keys, time(&case["now"]), skew);
        if let Ok(verified) = &result {
            assert_eq!(verified.application(), &request.application);
            assert_eq!(verified.nonce(), request.nonce.as_slice());
        }
        expect(case, result.is_ok());
    }
}

#[test]
fn application_claim_selection() {
    let v = load("application_claims.json");
    for case in v["selection"]["cases"].as_array().unwrap() {
        let request = ApplicationClaimRequest {
            required: strings(&case["required"]),
            optional: strings(&case["optional"]),
        };
        let held: Vec<ApplicationClaim> = strings(&case["held_types"])
            .into_iter()
            .map(|claim_type| ApplicationClaim {
                claim_id: format!("held-{claim_type}"),
                application: app_ref(&v["application"]),
                claim_type,
                claim_value: vec![],
                signatures: vec![],
                attested_at: OffsetDateTime::UNIX_EPOCH,
                expires_at: OffsetDateTime::UNIX_EPOCH,
            })
            .collect();
        let selection =
            ac::select_claims_for_request(&request, &held, &strings(&case["allowed_types"]));
        let given: Vec<String> = selection
            .claims
            .iter()
            .map(|c| c.claim_type.clone())
            .collect();
        assert_eq!(
            given,
            strings(&case["expected_given_types"]),
            "case {}",
            case["name"]
        );
        assert_eq!(
            selection.missing_required,
            strings(&case["expected_missing_required"]),
            "case {}",
            case["name"]
        );
    }
}

// ---------------------------------------------------------------------------
// application_session.json
// ---------------------------------------------------------------------------

fn caller_key_set(v: &Value, now: OffsetDateTime) -> ak::VerifiedApplicationKeySet {
    let caller = app_ref(&v["caller"]);
    let instance_id = s(&v["caller_instance_id"]);
    let set_json = &v["caller_key_set"];
    let attestations: Vec<_> = set_json["attestations_cbor_hex"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| generated::decode_signed_application_key_attestation(&unhex(h)).unwrap())
        .collect();
    let revocations: Vec<_> = set_json["revocations_cbor_hex"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| generated::decode_application_key_revocation(&unhex(h)).unwrap())
        .collect();
    let set = ak::verify_application_key_set(
        &attestations,
        &revocations,
        &domain_keys(&set_json["home_domain_keys"]),
        &InstanceRef {
            subject_user_id: &caller.subject_user_id,
            subject_domain: &caller.subject_domain,
            application_id: &caller.application_id,
            instance_id: &instance_id,
        },
        now,
        v["skew_seconds"].as_i64().unwrap(),
    );
    assert!(set.rejected.is_empty(), "{:?}", set.rejected);
    set
}

fn verify_open(
    v: &Value,
    case: &Value,
) -> Result<asn::VerifiedApplicationSession, asn::ApplicationSessionError> {
    let signed =
        generated::decode_signed_application_session_open(&unhex(&case["signed_cbor_hex"]))
            .unwrap();
    let now = case.get("now").map(time).unwrap_or_else(|| time(&v["now"]));
    let own = case
        .get("own_application")
        .map(app_ref)
        .unwrap_or_else(|| app_ref(&v["audience"]));
    let challenge = unhex(
        case.get("issued_challenge_hex")
            .unwrap_or(&v["issued_challenge_hex"]),
    );
    let challenge_expires_at = time(
        case.get("challenge_expires_at")
            .unwrap_or(&v["challenge_expires_at"]),
    );
    let keys = caller_key_set(v, now);
    // The audience reads the caller before it resolves keys.
    let peek = asn::peek_session_open(&signed).unwrap();
    assert_eq!(peek.caller, app_ref(&v["caller"]));
    assert_eq!(peek.instance_id, s(&v["caller_instance_id"]));
    asn::verify_session_open(
        &signed,
        &asn::SessionOpenContext {
            own_application: &own,
            issued_challenge: &challenge,
            challenge_expires_at,
            caller_keys: &keys,
            max_lifetime_seconds: v["max_lifetime_seconds"].as_i64().unwrap(),
            now,
            skew_seconds: v["skew_seconds"].as_i64().unwrap(),
        },
    )
}

fn caller_signer_key(v: &Value) -> (String, Vec<u8>) {
    (
        s(&v["caller_signer"]["key_id"]),
        unhex(&v["caller_signer"]["private_key_hex"]),
    )
}

#[test]
fn session_open_signing() {
    let v = load("application_session.json");
    assert_eq!(v["tags"]["session_open"], asn::SESSION_OPEN_TAG);
    assert_eq!(v["tags"]["call"], asn::CALL_TAG);
    assert_eq!(v["auth_prefix"], asn::CALL_AUTH_PREFIX);
    let o = &v["session_open"];
    let open = generated::types::ApplicationSessionOpen {
        caller: app_ref(&v["caller"]),
        instance_id: s(&v["caller_instance_id"]),
        audience: app_ref(&v["audience"]),
        challenge: unhex(&v["issued_challenge_hex"]),
        session_id: unhex(&o["inputs"]["session_id_hex"]),
        opened_at: time(&o["inputs"]["opened_at"]),
        expires_at: time(&o["inputs"]["expires_at"]),
    };
    let (key_id, private) = caller_signer_key(&v);
    let signed = asn::sign_session_open(
        &open,
        &ApplicationSigner {
            key_id: &key_id,
            algorithm: SigningAlgorithm::MlDsa65,
            private_key_bytes: &private,
        },
        vec![],
    )
    .unwrap();
    assert_eq!(signed.open, unhex(&o["open_cbor_hex"]));
    let input = asn::session_open_signature_input(&signed.open);
    assert_eq!(input, unhex(&o["signature_input_cbor_hex"]));
    let vector_signed =
        generated::decode_signed_application_session_open(&unhex(&o["signed_cbor_hex"])).unwrap();
    check_signature(
        &signed.signature.signature,
        &vector_signed.signature.signature,
        &input,
        &unhex(&v["caller_signer"]["public_key_hex"]),
    );
    let mut signed = signed;
    signed.signature.signature = vector_signed.signature.signature;
    assert_eq!(
        generated::encode_signed_application_session_open(&signed).unwrap(),
        unhex(&o["signed_cbor_hex"])
    );
}

#[test]
fn session_open_verification() {
    let v = load("application_session.json");
    for case in cases(&v["session_open"]) {
        let result = verify_open(&v, case);
        if let (Ok(session), Some(want)) = (&result, case.get("expected_session")) {
            assert_eq!(session.key_id(), want["key_id"].as_str().unwrap());
            assert_eq!(session.session_id(), unhex(&want["session_id_hex"]));
            assert_eq!(session.expires_at(), time(&want["expires_at"]));
        }
        expect(case, result.is_ok());
    }
}

fn valid_session(v: &Value) -> asn::VerifiedApplicationSession {
    let case = v["session_open"]["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "valid")
        .unwrap();
    verify_open(v, case).unwrap()
}

#[test]
fn call_signing() {
    let v = load("application_session.json");
    let c = &v["call"];
    let (key_id, private) = caller_signer_key(&v);
    let signed = asn::sign_call(
        &unhex(&v["session_open"]["inputs"]["session_id_hex"]),
        c["inputs"]["counter"].as_u64().unwrap(),
        &unhex(&c["inputs"]["request_digest_hex"]),
        time(&c["inputs"]["called_at"]),
        &ApplicationSigner {
            key_id: &key_id,
            algorithm: SigningAlgorithm::MlDsa65,
            private_key_bytes: &private,
        },
    )
    .unwrap();
    assert_eq!(signed.call, unhex(&c["call_cbor_hex"]));
    let input = asn::call_signature_input(&signed.call);
    assert_eq!(input, unhex(&c["signature_input_cbor_hex"]));
    let vector_signed =
        generated::decode_signed_application_call(&unhex(&c["signed_cbor_hex"])).unwrap();
    check_signature(
        &signed.signature.signature,
        &vector_signed.signature.signature,
        &input,
        &unhex(&v["caller_signer"]["public_key_hex"]),
    );
    let mut signed = signed;
    signed.signature.signature = vector_signed.signature.signature;
    assert_eq!(
        generated::encode_signed_application_call(&signed).unwrap(),
        unhex(&c["signed_cbor_hex"])
    );
}

#[test]
fn call_verification() {
    let v = load("application_session.json");
    let session = valid_session(&v);
    let max_age = v["max_call_age_seconds"].as_i64().unwrap();
    let skew = v["skew_seconds"].as_i64().unwrap();
    for case in cases(&v["call"]) {
        let signed =
            generated::decode_signed_application_call(&unhex(&case["signed_cbor_hex"])).unwrap();
        let result = asn::verify_call(
            &session,
            &signed,
            &unhex(&case["expected_request_digest_hex"]),
            time(&case["now"]),
            max_age,
            skew,
        );
        if let (Ok(call), Some(counter)) = (&result, case["expected_counter"].as_u64()) {
            assert_eq!(call.counter(), counter);
        }
        expect(case, result.is_ok());
    }
}

#[test]
fn request_digest() {
    let v = load("application_session.json");
    let d = &v["request_digest"];
    let digest = asn::csil_rpc_request_digest(
        d["service"].as_str().unwrap(),
        d["op"].as_str().unwrap(),
        &unhex(&d["payload_hex"]),
    );
    assert_eq!(digest.to_vec(), unhex(&d["digest_hex"]));
    use sha2::Digest as _;
    assert_eq!(
        sha2::Sha256::digest(unhex(&d["digest_input_cbor_hex"])).to_vec(),
        digest.to_vec()
    );
}

#[test]
fn auth_text() {
    let v = load("application_session.json");
    let a = &v["auth_text"];
    let signed =
        generated::decode_signed_application_call(&unhex(&a["signed_call_cbor_hex"])).unwrap();
    let text = a["text"].as_str().unwrap();
    assert_eq!(asn::encode_call_auth(&signed), text);
    assert!(asn::is_call_auth(text));
    assert_eq!(asn::decode_call_auth(text).unwrap(), signed);
    for bad in a["invalid_texts"].as_array().unwrap() {
        assert!(
            asn::decode_call_auth(bad.as_str().unwrap()).is_err(),
            "{bad} decoded"
        );
    }
}

#[test]
fn replay_window() {
    let v = load("application_session.json");
    let r = &v["replay_window"];
    assert_eq!(r["size"].as_u64().unwrap(), asn::REPLAY_WINDOW_SIZE);
    for case in r["cases"].as_array().unwrap() {
        let mut window = asn::ReplayWindow::new();
        for step in case["steps"].as_array().unwrap() {
            let counter = step["counter"].as_u64().unwrap();
            assert_eq!(
                window.check_and_record(counter),
                step["expected_accepted"].as_bool().unwrap(),
                "case {} counter {counter}",
                case["name"]
            );
        }
    }
}
