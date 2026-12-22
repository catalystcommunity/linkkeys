//! Generates the cross-language conformance vectors for application claims
//! and application sessions, checked into `sdks/regular-rp/conformance/`:
//!
//! - `application_claims.json`: the application claim payload and signature,
//!   claim verification and `ClaimCheck` results, the claims request, and
//!   claim selection.
//! - `application_session.json`: the session open, the call, the CSIL-RPC
//!   request digest, the `lkapp1.` auth text, and the replay window.
//!
//! ## Determinism
//!
//! All key material is FIXED test-only seeds: every signing key is ML-DSA-65
//! and the agreement key is X-Wing, each derived from its 32-byte seed. All
//! timestamps are fixed RFC 3339 constants. ML-DSA-65 signing is hedged in
//! production; this generator must run with the `deterministic-signatures`
//! feature, which makes it use the FIPS 204 deterministic variant (all-zero
//! hedge), so two runs give byte-identical output. `main` refuses to run
//! without that feature.
//!
//! A DOMAIN signing key that signs an application-key attestation is checked
//! against wall-clock time by the Rust implementation, so domain keys here
//! have a far-future expiry. Application claim signatures are checked at the
//! claim's `attested_at`, and application keys at the published `now`.
//!
//! ## Usage
//!
//! ```sh
//! cargo run -p liblinkkeys --features deterministic-signatures \
//!     --example generate_application_session_vectors -- sdks/regular-rp/conformance/
//! ```
//!
//! With no argument, output goes to `sdks/regular-rp/conformance/` relative to
//! the repo root.

use liblinkkeys::application_claims::{self as ac, ApplicationClaimSpec};
use liblinkkeys::application_keys::{
    self as ak, ApplicationKeyRef, ApplicationSigner, InstanceRef,
};
use liblinkkeys::application_session as asn;
use liblinkkeys::claims::{ClaimSigner, ClaimSpec};
use liblinkkeys::crypto::{self, SigningAlgorithm};
use liblinkkeys::generated::{
    self,
    types::{
        ApplicationCall, ApplicationClaim, ApplicationClaimRequest, ApplicationClaimsRequest,
        ApplicationKeySignature, ApplicationRef, ApplicationSessionOpen, Claim, ClaimCheck,
        DomainPublicKey, KeyAlgorithm, KeyUsage, SignedApplicationCall,
        SignedApplicationClaimsRequest, SignedApplicationSessionOpen,
    },
};
use liblinkkeys::local_rp::envelope_signature_input;
use liblinkkeys::timestamp::{Rfc3339, SignedTime};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use time::{Duration, OffsetDateTime};

// Fixed test-only key material. NEVER use these seeds for anything real.
const HOME_DOMAIN: &str = "home.conformance.example";
const HOME_KEY_SEED: [u8; 32] = [0x71; 32];
const HOME_KEY_ID: &str = "home-key-1";
const OTHER_DOMAIN: &str = "other.conformance.example";
const OTHER_KEY_SEED: [u8; 32] = [0x72; 32];
const OTHER_KEY_ID: &str = "other-key-1";

const CALLER_DOMAIN: &str = "caller.conformance.example";
const CALLER_DOMAIN_KEY_SEED: [u8; 32] = [0x73; 32];
const CALLER_DOMAIN_KEY_ID: &str = "caller-domain-key-1";
const CALLER_INSTANCE: &str = "caller-instance-1";

const KEY_A_SEED: [u8; 32] = [0x81; 32];
const KEY_A_ID: &str = "caller-key-a";
const KEY_B_SEED: [u8; 32] = [0x82; 32];
const KEY_B_ID: &str = "caller-key-b";
const KEY_REVOKED_SEED: [u8; 32] = [0x83; 32];
const KEY_REVOKED_ID: &str = "caller-key-revoked";
const KEY_STALE_SEED: [u8; 32] = [0x84; 32];
const KEY_STALE_ID: &str = "caller-key-stale-attestation";
const KEY_EXPIRED_SEED: [u8; 32] = [0x85; 32];
const KEY_EXPIRED_ID: &str = "caller-key-expired";
const KEY_AGREE_SEED: [u8; 32] = [0x86; 32];
const KEY_AGREE_ID: &str = "caller-key-agree";
const STRANGER_SEED: [u8; 32] = [0x87; 32];

const DOMAIN_KEY_FAR_EXPIRES: &str = "2126-01-01T00:00:00Z";
const SKEW_SECONDS: i64 = 60;
const MAX_LIFETIME_SECONDS: i64 = 3_600;
const MAX_CALL_AGE_SECONDS: i64 = 300;
const CHALLENGE: [u8; 32] = [0xc4; 32];
const SESSION_ID: [u8; 16] = [0x5e; 16];
const RPC_SERVICE: &str = "Billing";
const RPC_OP: &str = "charge";
const RPC_PAYLOAD: &[u8] = b"conformance-payload";

fn t(s: &str) -> OffsetDateTime {
    liblinkkeys::timestamp::parse_rfc3339(s).unwrap()
}

/// The JSON form of a timestamp: whole-second RFC 3339 with `Z`.
fn ts(t: &OffsetDateTime) -> String {
    t.to_rfc3339_secs_z()
}

/// The verification time of most cases.
fn now() -> OffsetDateTime {
    t("2026-10-06T12:00:00Z")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

struct Fixture {
    key_id: &'static str,
    public: Vec<u8>,
    private: Vec<u8>,
}

fn fixture(key_id: &'static str, seed: [u8; 32]) -> Fixture {
    let (public, private) = crypto::keypair_from_seed(SigningAlgorithm::MlDsa65, &seed);
    Fixture {
        key_id,
        public,
        private,
    }
}

impl Fixture {
    fn app_signer(&self) -> ApplicationSigner<'_> {
        ApplicationSigner {
            key_id: self.key_id,
            algorithm: SigningAlgorithm::MlDsa65,
            private_key_bytes: &self.private,
        }
    }

    fn domain_signer<'a>(&'a self, domain: &'a str) -> ClaimSigner<'a> {
        ClaimSigner {
            domain,
            key_id: self.key_id,
            algorithm: SigningAlgorithm::MlDsa65,
            private_key_bytes: &self.private,
        }
    }

    fn key_ref(&self) -> ApplicationKeyRef {
        ApplicationKeyRef {
            key_id: self.key_id.into(),
            key_usage: KeyUsage::Sign,
            algorithm: KeyAlgorithm::MlDsa65,
            public_key: self.public.to_vec(),
            fingerprint: crypto::fingerprint(&self.public),
            created_at: t("2026-01-01T00:00:00Z"),
            expires_at: t("2027-01-01T00:00:00Z"),
            revoked_at: None,
        }
    }

    fn domain_key(&self) -> DomainPublicKey {
        DomainPublicKey {
            key_id: self.key_id.into(),
            public_key: self.public.to_vec(),
            fingerprint: crypto::fingerprint(&self.public),
            algorithm: KeyAlgorithm::MlDsa65,
            key_usage: KeyUsage::Sign,
            created_at: t("2026-01-01T00:00:00Z"),
            expires_at: t(DOMAIN_KEY_FAR_EXPIRES),
            revoked_at: None,
            signed_by_key_id: None,
            key_signature: None,
        }
    }

    fn json(&self) -> Value {
        json!({
            "key_id": self.key_id,
            "private_key_hex": hex(&self.private),
            "public_key_hex": hex(&self.public),
            "fingerprint": crypto::fingerprint(&self.public),
        })
    }
}

fn key_ref_json(k: &ApplicationKeyRef) -> Value {
    json!({
        "key_id": k.key_id,
        "key_usage": k.key_usage.as_str(),
        "algorithm": k.algorithm.as_str(),
        "public_key_hex": hex(&k.public_key),
        "fingerprint": k.fingerprint,
        "created_at": ts(&k.created_at),
        "expires_at": ts(&k.expires_at),
        "revoked_at": k.revoked_at.as_ref().map(ts),
    })
}

fn domain_key_json(k: &DomainPublicKey) -> Value {
    json!({
        "key_id": k.key_id,
        "key_usage": k.key_usage.as_str(),
        "algorithm": k.algorithm.as_str(),
        "public_key_hex": hex(&k.public_key),
        "fingerprint": k.fingerprint,
        "created_at": ts(&k.created_at),
        "expires_at": ts(&k.expires_at),
        "revoked_at": k.revoked_at.as_ref().map(ts),
    })
}

fn app_ref_json(a: &ApplicationRef) -> Value {
    json!({
        "subject_user_id": a.subject_user_id,
        "subject_domain": a.subject_domain,
        "application_id": a.application_id,
    })
}

fn domain_key_set_json(domain: &str, keys: &[DomainPublicKey]) -> Value {
    json!({
        "domain": domain,
        "keys": keys.iter().map(domain_key_json).collect::<Vec<_>>(),
    })
}

fn check_json(c: &ClaimCheck) -> Value {
    json!({
        "claim_status": c.claim_status.as_str(),
        "signing_domains": c.signing_domains.iter().map(|d| json!({
            "domain": d.domain,
            "status": d.status.as_str(),
        })).collect::<Vec<_>>(),
        "verified": c.verified,
    })
}

fn write_json(dir: &Path, name: &str, value: &Value) {
    let path = dir.join(name);
    let mut text = serde_json::to_string_pretty(value).unwrap();
    text.push('\n');
    std::fs::write(&path, text).unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
    println!("wrote {}", path.display());
}

fn main() {
    if !cfg!(feature = "deterministic-signatures") {
        eprintln!("run with --features deterministic-signatures so the vectors are byte-stable");
        std::process::exit(2);
    }
    let dir = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../sdks/regular-rp/conformance")
        });
    std::fs::create_dir_all(&dir).unwrap();
    write_json(&dir, "application_claims.json", &claims_vectors());
    write_json(&dir, "application_session.json", &session_vectors());
}

// ---------------------------------------------------------------------------
// Application claims
// ---------------------------------------------------------------------------

/// The application the claims are about. Its home domain is `HOME_DOMAIN`.
fn subject_app() -> ApplicationRef {
    ApplicationRef {
        subject_user_id: "018f4444-0000-7000-8000-0000000000b1".into(),
        subject_domain: HOME_DOMAIN.into(),
        application_id: "billing-app".into(),
    }
}

fn claim_attested_at() -> OffsetDateTime {
    t("2026-10-06T11:00:00Z")
}

fn claim_expires_at() -> OffsetDateTime {
    t("2026-10-06T13:00:00Z")
}

fn claim_spec<'a>(
    application: &'a ApplicationRef,
    value: &'static [u8],
) -> ApplicationClaimSpec<'a> {
    ApplicationClaimSpec {
        claim_id: "app-claim-1",
        application,
        claim_type: "tier",
        claim_value: value,
        attested_at: claim_attested_at(),
        expires_at: claim_expires_at(),
    }
}

fn claim_hex(c: &ApplicationClaim) -> String {
    hex(&generated::encode_application_claim(c).unwrap())
}

fn claims_vectors() -> Value {
    let home = fixture(HOME_KEY_ID, HOME_KEY_SEED);
    let other = fixture(OTHER_KEY_ID, OTHER_KEY_SEED);
    let app = subject_app();
    let home_keys = vec![home.domain_key()];
    let other_keys = vec![other.domain_key()];
    let default_keys = json!([
        domain_key_set_json(HOME_DOMAIN, &home_keys),
        domain_key_set_json(OTHER_DOMAIN, &other_keys),
    ]);

    // The good claim.
    let claim = ac::sign_application_claim(
        &claim_spec(&app, b"gold"),
        &[home.domain_signer(HOME_DOMAIN)],
    )
    .unwrap();
    let payload = ac::application_claim_sign_payload(
        &claim.claim_id,
        &claim.claim_type,
        &claim.claim_value,
        &app,
        HOME_DOMAIN,
        SignedTime::new(&claim.expires_at).unwrap(),
        SignedTime::new(&claim.attested_at).unwrap(),
    );

    // Variants.
    let co_signed = ac::sign_application_claim(
        &claim_spec(&app, b"gold"),
        &[
            home.domain_signer(HOME_DOMAIN),
            other.domain_signer(OTHER_DOMAIN),
        ],
    )
    .unwrap();
    let other_only = ac::sign_application_claim(
        &claim_spec(&app, b"gold"),
        &[other.domain_signer(OTHER_DOMAIN)],
    )
    .unwrap();
    let unsigned = ac::sign_application_claim(&claim_spec(&app, b"gold"), &[]).unwrap();
    let mut tampered = claim.clone();
    tampered.claim_value = b"platinum".to_vec();
    let mut fractional = claim.clone();
    fractional.attested_at += Duration::milliseconds(500);
    // The longest life a verifier accepts, and one second more.
    let longest = ac::MAX_APPLICATION_CLAIM_LIFETIME_SECONDS;
    let with_life = |seconds: i64| {
        let mut spec = claim_spec(&app, b"gold");
        spec.expires_at = claim_attested_at() + Duration::seconds(seconds);
        ac::sign_application_claim(&spec, &[home.domain_signer(HOME_DOMAIN)]).unwrap()
    };
    let longest_life = with_life(longest);
    let too_long_life = with_life(longest + 1);
    let mut moved = claim.clone();
    moved.application.application_id = "other-app".into();

    // A user claim with the same fields, signed by the same key. Its
    // signature must not verify as an application claim.
    let user_claim = liblinkkeys::claims::sign_claim(
        &ClaimSpec {
            claim_id: "app-claim-1",
            claim_type: "tier",
            claim_value: b"gold",
            user_id: &app.subject_user_id,
            subject_domain: &app.subject_domain,
            expires_at: Some(claim_expires_at()),
            attested_at: claim_attested_at(),
        },
        &[home.domain_signer(HOME_DOMAIN)],
    )
    .unwrap();
    let user_sig_as_app = ApplicationClaim {
        signatures: user_claim.signatures.clone(),
        ..claim.clone()
    };
    let app_sig_as_user = Claim {
        signatures: claim.signatures.clone(),
        ..user_claim.clone()
    };

    let mut home_revoked_before = home.domain_key();
    home_revoked_before.revoked_at = Some(t("2026-10-06T10:00:00Z"));
    let mut home_revoked_after = home.domain_key();
    home_revoked_after.revoked_at = Some(t("2026-10-06T11:30:00Z"));
    let mut home_expired_before = home.domain_key();
    home_expired_before.expires_at = t("2026-10-06T10:00:00Z");

    let with_app = |name: &str, field: &str, value: &str| {
        let mut a = app.clone();
        match field {
            "subject_user_id" => a.subject_user_id = value.into(),
            "subject_domain" => a.subject_domain = value.into(),
            _ => a.application_id = value.into(),
        }
        (name.to_string(), a)
    };

    // (name, claim, expected application, now, domain key sets)
    let all_keys = [
        ac_keyset(HOME_DOMAIN, &home_keys),
        ac_keyset(OTHER_DOMAIN, &other_keys),
    ];
    let mut verify_cases = Vec::new();
    let mut negative_cases = Vec::new();
    let mut add = |name: &str,
                   c: &ApplicationClaim,
                   expected: &ApplicationRef,
                   at: OffsetDateTime,
                   key_sets: Option<Vec<(&str, Vec<DomainPublicKey>)>>| {
        let sets: Vec<liblinkkeys::claims::DomainKeySet> = match &key_sets {
            Some(s) => s.iter().map(|(d, k)| ac_keyset(d, k)).collect(),
            None => all_keys.iter().map(clone_keyset).collect(),
        };
        let ok = ac::verify_application_claim(c, expected, &sets, at).is_ok();
        let check = ac::check_application_claim(c, expected, &sets, at);
        assert_eq!(ok, check.verified, "case {name}: check and verify disagree");
        let mut case = json!({
            "name": name,
            "claim_cbor_hex": claim_hex(c),
            "expected_application": app_ref_json(expected),
            "now": ts(&at),
            "expected_check": check_json(&check),
            "expected_valid": ok,
        });
        if let Some(s) = key_sets {
            case["domain_keys"] =
                Value::Array(s.iter().map(|(d, k)| domain_key_set_json(d, k)).collect());
        }
        if ok {
            verify_cases.push(case);
        } else {
            negative_cases.push(case);
        }
    };

    add("valid", &claim, &app, now(), None);
    add(
        "valid_at_expiry_instant",
        &claim,
        &app,
        claim_expires_at(),
        None,
    );
    add(
        "valid_co_signed_by_second_domain",
        &co_signed,
        &app,
        now(),
        None,
    );
    add(
        "valid_signer_key_revoked_after_attestation",
        &claim,
        &app,
        now(),
        Some(vec![(HOME_DOMAIN, vec![home_revoked_after])]),
    );
    for (name, a) in [
        with_app("wrong_subject_user_id", "subject_user_id", "someone-else"),
        with_app("wrong_subject_domain", "subject_domain", OTHER_DOMAIN),
        with_app("wrong_application_id", "application_id", "other-app"),
    ] {
        add(&name, &claim, &a, now(), None);
    }
    add(
        "application_id_moved_after_signing",
        &moved,
        &moved.application.clone(),
        now(),
        None,
    );
    add(
        "user_claim_signature_as_application_claim",
        &user_sig_as_app,
        &app,
        now(),
        None,
    );
    add("home_domain_did_not_sign", &other_only, &app, now(), None);
    add(
        "expired",
        &claim,
        &app,
        claim_expires_at() + Duration::seconds(1),
        None,
    );
    add("fractional_attested_at", &fractional, &app, now(), None);
    add("valid_longest_life", &longest_life, &app, now(), None);
    add("life_too_long", &too_long_life, &app, now(), None);
    add("unsigned", &unsigned, &app, now(), None);
    add(
        "signer_key_revoked_before_attestation",
        &claim,
        &app,
        now(),
        Some(vec![(HOME_DOMAIN, vec![home_revoked_before])]),
    );
    add(
        "signer_key_expired_before_attestation",
        &claim,
        &app,
        now(),
        Some(vec![(HOME_DOMAIN, vec![home_expired_before])]),
    );
    add("tampered_value", &tampered, &app, now(), None);
    add(
        "second_domain_keys_unavailable",
        &co_signed,
        &app,
        now(),
        Some(vec![(HOME_DOMAIN, home_keys.clone())]),
    );

    let user_cross = json!({
        "description": "User-claim verification (claims::verify_claim_signatures, subject domain = home domain). The control case is a real user claim. The other case carries the signatures of the application claim and must fail.",
        "cases": [{
            "name": "user_claim_control",
            "claim_cbor_hex": hex(&generated::encode_claim(&user_claim).unwrap()),
            "subject_domain": HOME_DOMAIN,
            "expected_valid": true,
        }],
        "negative_cases": [{
            "name": "application_claim_signature_as_user_claim",
            "claim_cbor_hex": hex(&generated::encode_claim(&app_sig_as_user).unwrap()),
            "subject_domain": HOME_DOMAIN,
            "expected_valid": false,
        }],
    });
    // The generator itself checks the cross case.
    let home_set = [ac_keyset(HOME_DOMAIN, &home_keys)];
    assert!(
        liblinkkeys::claims::verify_claim_signatures(&user_claim, HOME_DOMAIN, &home_set).is_ok()
    );
    assert!(
        liblinkkeys::claims::verify_claim_signatures(&app_sig_as_user, HOME_DOMAIN, &home_set)
            .is_err()
    );

    json!({
        "description": "Application claims. The home domain signs CBOR([tag, claim_id, claim_type, claim_value (bytes), \"subject_user_id@subject_domain\", application_id, signing_domain, expires_at (unix seconds), attested_at (unix seconds)]). A claim verifies only for its own application, when each signing domain has a signature by a key valid at attested_at, when the home domain (application.subject_domain) is a signing domain, and when now is not after expires_at.",
        "tags": {
            "application_claim": ac::APPLICATION_CLAIM_TAG,
            "application_claims_request": ac::APPLICATION_CLAIMS_REQUEST_TAG,
        },
        "home_domain": HOME_DOMAIN,
        "home_key": home.json(),
        "other_domain": OTHER_DOMAIN,
        "other_key": other.json(),
        "domain_keys": default_keys,
        "application": app_ref_json(&app),
        "signing": {
            "inputs": {
                "claim_id": claim.claim_id,
                "claim_type": claim.claim_type,
                "claim_value_hex": hex(&claim.claim_value),
                "attested_at": ts(&claim.attested_at),
                "expires_at": ts(&claim.expires_at),
                "signing_domain": HOME_DOMAIN,
            },
            "payload_cbor_hex": hex(&payload),
            "signature_hex": hex(&claim.signatures[0].signature),
            "claim_cbor_hex": claim_hex(&claim),
            "user_claim_payload_cbor_hex": hex(&liblinkkeys::claims::claim_sign_payload(
                "app-claim-1",
                "tier",
                b"gold",
                &app.subject_user_id,
                HOME_DOMAIN,
                HOME_DOMAIN,
                Some(SignedTime::new(&claim_expires_at()).unwrap()),
                SignedTime::new(&claim_attested_at()).unwrap(),
            )),
        },
        "verify": {
            "description": "Each case: decode claim_cbor_hex, verify it for expected_application at now with domain_keys (the case's own, else the top-level set). expected_check is the ClaimCheck result. When the home domain did not sign, verified is false but no entry is added for it.",
            "cases": verify_cases,
            "negative_cases": negative_cases,
        },
        "user_claim_cross_check": user_cross,
        "claims_request": claims_request_vectors(),
        "selection": selection_vectors(),
    })
}

fn ac_keyset(domain: &str, keys: &[DomainPublicKey]) -> liblinkkeys::claims::DomainKeySet {
    liblinkkeys::claims::DomainKeySet {
        domain: domain.into(),
        keys: keys.to_vec(),
    }
}

fn clone_keyset(s: &liblinkkeys::claims::DomainKeySet) -> liblinkkeys::claims::DomainKeySet {
    ac_keyset(&s.domain, &s.keys)
}

fn claims_request_vectors() -> Value {
    let key = fixture(KEY_A_ID, KEY_A_SEED);
    let stranger = fixture(KEY_A_ID, STRANGER_SEED);
    let request = ApplicationClaimsRequest {
        application: subject_app(),
        instance_id: "billing-instance-1".into(),
        requested_at: now(),
        nonce: vec![0x9a; 32],
    };
    let signed = ac::sign_application_claims_request(&request, &key.app_signer()).unwrap();
    let keys = vec![key.key_ref()];

    let raw = |r: &ApplicationClaimsRequest, tag: &str, signer: &Fixture| {
        let bytes = generated::encode_application_claims_request(r).unwrap();
        SignedApplicationClaimsRequest {
            signature: ApplicationKeySignature {
                signed_by_key_id: signer.key_id.into(),
                signature: crypto::sign_with_algorithm(
                    SigningAlgorithm::MlDsa65,
                    &envelope_signature_input(tag, &bytes),
                    &signer.private,
                )
                .unwrap(),
            },
            request: bytes,
        }
    };
    let mut short_nonce = request.clone();
    short_nonce.nonce = vec![0x9a; 8];
    let mut agree = key.key_ref();
    agree.key_usage = KeyUsage::Agree;
    let mut revoked = key.key_ref();
    revoked.revoked_at = Some(t("2026-10-06T11:00:00Z"));
    let mut tampered = signed.clone();
    let mut other_instance = request.clone();
    other_instance.instance_id = "billing-instance-2".into();
    tampered.request = generated::encode_application_claims_request(&other_instance).unwrap();

    let mut cases = Vec::new();
    let mut negative_cases = Vec::new();
    let mut add = |name: &str,
                   s: &SignedApplicationClaimsRequest,
                   at: OffsetDateTime,
                   case_keys: Option<Vec<ApplicationKeyRef>>| {
        let k = case_keys.clone().unwrap_or_else(|| keys.clone());
        let ok = ac::verify_application_claims_request(s, &k, at, SKEW_SECONDS).is_ok();
        let mut case = json!({
            "name": name,
            "signed_cbor_hex": hex(&generated::encode_signed_application_claims_request(s).unwrap()),
            "now": ts(&at),
            "expected_valid": ok,
        });
        if let Some(k) = case_keys {
            case["instance_keys"] = Value::Array(k.iter().map(key_ref_json).collect());
        }
        if ok {
            cases.push(case);
        } else {
            negative_cases.push(case);
        }
    };
    add("valid", &signed, now(), None);
    add(
        "valid_at_skew_edge",
        &signed,
        now() + Duration::seconds(SKEW_SECONDS),
        None,
    );
    add(
        "requested_at_too_old",
        &signed,
        now() + Duration::seconds(SKEW_SECONDS + 1),
        None,
    );
    add(
        "requested_at_in_future",
        &signed,
        now() - Duration::seconds(SKEW_SECONDS + 1),
        None,
    );
    add("tampered_request", &tampered, now(), None);
    add(
        "signed_under_act_as_grant_request_tag",
        &raw(&request, liblinkkeys::act_as::GRANT_REQUEST_TAG, &key),
        now(),
        None,
    );
    add(
        "signed_by_unknown_key",
        &raw(&request, ac::APPLICATION_CLAIMS_REQUEST_TAG, &stranger),
        now(),
        None,
    );
    add("agree_key", &signed, now(), Some(vec![agree]));
    add("revoked_key", &signed, now(), Some(vec![revoked]));
    add(
        "nonce_too_short",
        &raw(&short_nonce, ac::APPLICATION_CLAIMS_REQUEST_TAG, &key),
        now(),
        None,
    );

    json!({
        "description": "An application instance signs CBOR([tag, CBOR(ApplicationClaimsRequest)]) with one ML-DSA-65 signing key. The home domain verifies with that instance's keys (instance_keys, from its own records): the nonce is 16 to 64 bytes, requested_at is within skew_seconds of now, the key is a valid ML-DSA-65 signing key at now, and the signature verifies.",
        "skew_seconds": SKEW_SECONDS,
        "signer": key.json(),
        "instance_keys": keys.iter().map(key_ref_json).collect::<Vec<_>>(),
        "inputs": {
            "application": app_ref_json(&request.application),
            "instance_id": request.instance_id,
            "requested_at": ts(&request.requested_at),
            "nonce_hex": hex(&request.nonce),
        },
        "request_cbor_hex": hex(&signed.request),
        "signature_input_cbor_hex": hex(&ac::application_claims_request_signature_input(&signed.request)),
        "signed_cbor_hex": hex(&generated::encode_signed_application_claims_request(&signed).unwrap()),
        "cases": cases,
        "negative_cases": negative_cases,
    })
}

fn selection_vectors() -> Value {
    let types = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let held_claim = |claim_type: &str| ApplicationClaim {
        claim_id: format!("held-{claim_type}"),
        application: subject_app(),
        claim_type: claim_type.into(),
        claim_value: b"v".to_vec(),
        signatures: vec![],
        attested_at: claim_attested_at(),
        expires_at: claim_expires_at(),
    };
    let case = |name: &str,
                required: &[&str],
                optional: &[&str],
                held: &[&str],
                allowed: &[&str]| {
        let request = ApplicationClaimRequest {
            required: types(required),
            optional: types(optional),
        };
        let held_claims: Vec<ApplicationClaim> = held.iter().map(|c| held_claim(c)).collect();
        let selection = ac::select_claims_for_request(&request, &held_claims, &types(allowed));
        json!({
            "name": name,
            "required": required,
            "optional": optional,
            "held_types": held,
            "allowed_types": allowed,
            "expected_given_types": selection.claims.iter().map(|c| c.claim_type.clone()).collect::<Vec<_>>(),
            "expected_missing_required": selection.missing_required,
        })
    };
    json!({
        "description": "Pure selection. A claim is given when its type is requested (required or optional), allowed, and held. Types are taken in request order, required first, each one time. missing_required lists each required type that is not given.",
        "cases": [
            case("all_present", &["tier"], &["region"], &["region", "tier"], &["tier", "region"]),
            case("not_allowed_and_not_held", &["tier", "region", "secret", "tier"], &["contact", "absent", "region"], &["contact", "tier", "secret", "unasked"], &["tier", "contact", "unasked", "region"]),
            case("empty_request", &[], &[], &["tier"], &["tier"]),
        ],
    })
}

// ---------------------------------------------------------------------------
// Application sessions
// ---------------------------------------------------------------------------

fn caller() -> ApplicationRef {
    ApplicationRef {
        subject_user_id: "018f4444-0000-7000-8000-0000000000c1".into(),
        subject_domain: CALLER_DOMAIN.into(),
        application_id: "caller-app".into(),
    }
}

fn audience() -> ApplicationRef {
    ApplicationRef {
        subject_user_id: "018f4444-0000-7000-8000-0000000000d1".into(),
        subject_domain: "audience.conformance.example".into(),
        application_id: "audience-app".into(),
    }
}

fn caller_instance() -> InstanceRef<'static> {
    // The caller() values, as 'static text.
    InstanceRef {
        subject_user_id: "018f4444-0000-7000-8000-0000000000c1",
        subject_domain: CALLER_DOMAIN,
        application_id: "caller-app",
        instance_id: CALLER_INSTANCE,
    }
}

struct CallerKeys {
    a: Fixture,
    b: Fixture,
    revoked: Fixture,
    stale: Fixture,
    expired: Fixture,
    stranger: Fixture,
    agree_public: Vec<u8>,
    domain: Fixture,
}

impl CallerKeys {
    fn new() -> Self {
        Self {
            a: fixture(KEY_A_ID, KEY_A_SEED),
            b: fixture(KEY_B_ID, KEY_B_SEED),
            revoked: fixture(KEY_REVOKED_ID, KEY_REVOKED_SEED),
            stale: fixture(KEY_STALE_ID, KEY_STALE_SEED),
            expired: fixture(KEY_EXPIRED_ID, KEY_EXPIRED_SEED),
            stranger: fixture(KEY_A_ID, STRANGER_SEED),
            agree_public: crypto::kem_keypair_from_seed(&KEY_AGREE_SEED).0,
            domain: fixture(CALLER_DOMAIN_KEY_ID, CALLER_DOMAIN_KEY_SEED),
        }
    }

    /// The signed attestations of the caller instance.
    fn attestations(&self) -> Vec<generated::types::SignedApplicationKeyAttestation> {
        let attest = |key: &ApplicationKeyRef, attested_at: &str| {
            let a = ak::build_attestation(&caller_instance(), key, t(attested_at), 86_400);
            ak::sign_attestation(&a, &[self.domain.domain_signer(CALLER_DOMAIN)]).unwrap()
        };
        let mut expired = self.expired.key_ref();
        expired.expires_at = t("2026-10-06T06:00:00Z");
        let agree = ApplicationKeyRef {
            key_id: KEY_AGREE_ID.into(),
            key_usage: KeyUsage::Agree,
            algorithm: KeyAlgorithm::XWing,
            public_key: self.agree_public.clone(),
            fingerprint: crypto::fingerprint(&self.agree_public),
            created_at: t("2026-01-01T00:00:00Z"),
            expires_at: t("2027-01-01T00:00:00Z"),
            revoked_at: None,
        };
        vec![
            attest(&self.a.key_ref(), "2026-10-06T00:00:00Z"),
            attest(&self.b.key_ref(), "2026-10-06T00:00:00Z"),
            attest(&self.revoked.key_ref(), "2026-10-06T00:00:00Z"),
            // Attested two days before `now`: the attestation expired.
            attest(&self.stale.key_ref(), "2026-10-04T00:00:00Z"),
            attest(&expired, "2026-10-06T00:00:00Z"),
            attest(&agree, "2026-10-06T00:00:00Z"),
        ]
    }

    /// Keys A and B revoke the revoked key.
    fn revocations(&self) -> Vec<generated::types::ApplicationKeyRevocation> {
        vec![ak::sign_revocation(
            &caller_instance(),
            KEY_REVOKED_ID,
            &crypto::fingerprint(&self.revoked.public),
            &t("2026-10-06T06:00:00Z"),
            &[self.a.app_signer(), self.b.app_signer()],
        )
        .unwrap()]
    }

    fn key_set(&self, at: OffsetDateTime) -> ak::VerifiedApplicationKeySet {
        let set = ak::verify_application_key_set(
            &self.attestations(),
            &self.revocations(),
            &[self.domain.domain_key()],
            &caller_instance(),
            at,
            SKEW_SECONDS,
        );
        assert!(set.rejected.is_empty(), "{:?}", set.rejected);
        set
    }
}

fn base_open() -> ApplicationSessionOpen {
    ApplicationSessionOpen {
        caller: caller(),
        instance_id: CALLER_INSTANCE.into(),
        audience: audience(),
        challenge: CHALLENGE.to_vec(),
        session_id: SESSION_ID.to_vec(),
        opened_at: now(),
        expires_at: now() + Duration::minutes(30),
    }
}

/// Sign the CBOR of `open` under `tag` with `signer`, naming `key_id`.
fn raw_open(
    open: &ApplicationSessionOpen,
    tag: &str,
    key_id: &str,
    signer: &Fixture,
) -> SignedApplicationSessionOpen {
    let bytes = generated::encode_application_session_open(open).unwrap();
    SignedApplicationSessionOpen {
        signature: ApplicationKeySignature {
            signed_by_key_id: key_id.into(),
            signature: crypto::sign_with_algorithm(
                SigningAlgorithm::MlDsa65,
                &envelope_signature_input(tag, &bytes),
                &signer.private,
            )
            .unwrap(),
        },
        open: bytes,
        claims: vec![],
    }
}

fn raw_call(
    call: &ApplicationCall,
    tag: &str,
    key_id: &str,
    signer: &Fixture,
) -> SignedApplicationCall {
    let bytes = generated::encode_application_call(call).unwrap();
    SignedApplicationCall {
        signature: ApplicationKeySignature {
            signed_by_key_id: key_id.into(),
            signature: crypto::sign_with_algorithm(
                SigningAlgorithm::MlDsa65,
                &envelope_signature_input(tag, &bytes),
                &signer.private,
            )
            .unwrap(),
        },
        call: bytes,
    }
}

#[derive(Clone)]
struct OpenCtx {
    own: ApplicationRef,
    challenge: Vec<u8>,
    challenge_expires_at: OffsetDateTime,
    now: OffsetDateTime,
}

impl OpenCtx {
    fn default_ctx() -> Self {
        Self {
            own: audience(),
            challenge: CHALLENGE.to_vec(),
            challenge_expires_at: now() + Duration::minutes(5),
            now: now(),
        }
    }

    fn verify(
        &self,
        keys: &CallerKeys,
        signed: &SignedApplicationSessionOpen,
    ) -> Result<asn::VerifiedApplicationSession, asn::ApplicationSessionError> {
        let set = keys.key_set(self.now);
        asn::verify_session_open(
            signed,
            &asn::SessionOpenContext {
                own_application: &self.own,
                issued_challenge: &self.challenge,
                challenge_expires_at: self.challenge_expires_at,
                caller_keys: &set,
                max_lifetime_seconds: MAX_LIFETIME_SECONDS,
                now: self.now,
                skew_seconds: SKEW_SECONDS,
            },
        )
    }
}

fn session_vectors() -> Value {
    let keys = CallerKeys::new();
    let open = base_open();
    let signed = asn::sign_session_open(&open, &keys.a.app_signer(), vec![]).unwrap();
    let session = OpenCtx::default_ctx().verify(&keys, &signed).unwrap();

    // -- Open cases --------------------------------------------------------
    let mut open_cases = Vec::new();
    let mut open_negative = Vec::new();
    let mut add_open = |name: &str, s: &SignedApplicationSessionOpen, ctx: &OpenCtx| {
        let result = ctx.verify(&keys, s);
        let base = OpenCtx::default_ctx();
        let mut case = json!({
            "name": name,
            "signed_cbor_hex": hex(&generated::encode_signed_application_session_open(s).unwrap()),
            "expected_valid": result.is_ok(),
        });
        if ctx.now != base.now {
            case["now"] = json!(ts(&ctx.now));
        }
        if ctx.own != base.own {
            case["own_application"] = app_ref_json(&ctx.own);
        }
        if ctx.challenge != base.challenge {
            case["issued_challenge_hex"] = json!(hex(&ctx.challenge));
        }
        if ctx.challenge_expires_at != base.challenge_expires_at {
            case["challenge_expires_at"] = json!(ts(&ctx.challenge_expires_at));
        }
        match result {
            Ok(v) => {
                case["expected_session"] = json!({
                    "key_id": v.key_id(),
                    "session_id_hex": hex(v.session_id()),
                    "expires_at": ts(&v.expires_at()),
                });
                open_cases.push(case);
            }
            Err(_) => open_negative.push(case),
        }
    };
    let ctx = OpenCtx::default_ctx;
    let with = |f: &dyn Fn(&mut OpenCtx)| {
        let mut c = ctx();
        f(&mut c);
        c
    };
    let sign_a = |o: &ApplicationSessionOpen| raw_open(o, asn::SESSION_OPEN_TAG, KEY_A_ID, &keys.a);

    add_open("valid", &signed, &ctx());
    add_open(
        "valid_signed_by_second_key",
        &asn::sign_session_open(&open, &keys.b.app_signer(), vec![]).unwrap(),
        &ctx(),
    );
    let mut long = open.clone();
    long.expires_at = now() + Duration::days(7);
    add_open("lifetime_capped", &sign_a(&long), &ctx());
    let mut id32 = open.clone();
    id32.session_id = vec![0x5e; 32];
    add_open("session_id_32_bytes", &sign_a(&id32), &ctx());
    add_open(
        "opened_at_at_skew_edge",
        &signed,
        &with(&|c| c.now = now() + Duration::seconds(SKEW_SECONDS)),
    );

    add_open(
        "wrong_audience",
        &signed,
        &with(&|c| c.own.application_id = "someone-else".into()),
    );
    add_open(
        "wrong_challenge",
        &signed,
        &with(&|c| c.challenge = vec![0x11; 32]),
    );
    add_open(
        "challenge_expired",
        &signed,
        &with(&|c| c.challenge_expires_at = now()),
    );
    add_open(
        "opened_at_too_old",
        &signed,
        &with(&|c| c.now = now() + Duration::seconds(SKEW_SECONDS + 1)),
    );
    add_open(
        "opened_at_in_future",
        &signed,
        &with(&|c| c.now = now() - Duration::seconds(SKEW_SECONDS + 1)),
    );
    let mut no_life = open.clone();
    no_life.expires_at = open.opened_at;
    add_open("expires_at_not_after_opened_at", &sign_a(&no_life), &ctx());
    for len in [15usize, 33] {
        let mut o = open.clone();
        o.session_id = vec![0x5e; len];
        add_open(&format!("session_id_{len}_bytes"), &sign_a(&o), &ctx());
    }
    add_open(
        "unknown_key",
        &raw_open(&open, asn::SESSION_OPEN_TAG, "caller-key-unknown", &keys.a),
        &ctx(),
    );
    add_open(
        "agree_key",
        &raw_open(&open, asn::SESSION_OPEN_TAG, KEY_AGREE_ID, &keys.a),
        &ctx(),
    );
    add_open(
        "revoked_key",
        &asn::sign_session_open(&open, &keys.revoked.app_signer(), vec![]).unwrap(),
        &ctx(),
    );
    add_open(
        "expired_attestation",
        &asn::sign_session_open(&open, &keys.stale.app_signer(), vec![]).unwrap(),
        &ctx(),
    );
    add_open(
        "expired_key",
        &asn::sign_session_open(&open, &keys.expired.app_signer(), vec![]).unwrap(),
        &ctx(),
    );
    add_open(
        "bad_signature",
        &raw_open(&open, asn::SESSION_OPEN_TAG, KEY_A_ID, &keys.stranger),
        &ctx(),
    );
    let mut tampered = signed.clone();
    let mut changed = open.clone();
    changed.expires_at += Duration::minutes(1);
    tampered.open = generated::encode_application_session_open(&changed).unwrap();
    add_open("tampered_open", &tampered, &ctx());
    add_open(
        "signed_under_act_as_presentation_tag",
        &raw_open(
            &open,
            liblinkkeys::act_as::PRESENTATION_TAG,
            KEY_A_ID,
            &keys.a,
        ),
        &ctx(),
    );
    add_open(
        "signed_under_call_tag",
        &raw_open(&open, asn::CALL_TAG, KEY_A_ID, &keys.a),
        &ctx(),
    );

    // -- Call cases --------------------------------------------------------
    let digest = asn::csil_rpc_request_digest(RPC_SERVICE, RPC_OP, RPC_PAYLOAD);
    let called_at = now() + Duration::seconds(10);
    let call = asn::sign_call(&SESSION_ID, 1, &digest, called_at, &keys.a.app_signer()).unwrap();
    let base_call = ApplicationCall {
        session_id: SESSION_ID.to_vec(),
        counter: 1,
        request_digest: digest.to_vec(),
        called_at,
    };
    let call_now = called_at;
    let mut call_cases = Vec::new();
    let mut call_negative = Vec::new();
    let mut add_call =
        |name: &str, s: &SignedApplicationCall, at: OffsetDateTime, expected_digest: &[u8]| {
            let result = asn::verify_call(
                &session,
                s,
                expected_digest,
                at,
                MAX_CALL_AGE_SECONDS,
                SKEW_SECONDS,
            );
            let mut case = json!({
                "name": name,
                "signed_cbor_hex": hex(&generated::encode_signed_application_call(s).unwrap()),
                "now": ts(&at),
                "expected_request_digest_hex": hex(expected_digest),
                "expected_valid": result.is_ok(),
            });
            match result {
                Ok(v) => {
                    case["expected_counter"] = json!(v.counter());
                    call_cases.push(case);
                }
                Err(_) => call_negative.push(case),
            }
        };
    let mutate = |f: &dyn Fn(&mut ApplicationCall)| {
        let mut c = base_call.clone();
        f(&mut c);
        raw_call(&c, asn::CALL_TAG, KEY_A_ID, &keys.a)
    };
    add_call("valid", &call, call_now, &digest);
    add_call(
        "valid_counter_large",
        &mutate(&|c| c.counter = 1_000_000),
        call_now,
        &digest,
    );
    add_call(
        "valid_at_max_age_edge",
        &call,
        called_at + Duration::seconds(MAX_CALL_AGE_SECONDS + SKEW_SECONDS),
        &digest,
    );
    add_call("session_expired", &call, session.expires_at(), &digest);
    add_call(
        "wrong_session_id",
        &mutate(&|c| c.session_id = vec![0x11; 16]),
        call_now,
        &digest,
    );
    add_call(
        "signed_by_another_key_of_the_instance",
        &raw_call(&base_call, asn::CALL_TAG, KEY_B_ID, &keys.b),
        call_now,
        &digest,
    );
    add_call(
        "bad_signature",
        &raw_call(&base_call, asn::CALL_TAG, KEY_A_ID, &keys.stranger),
        call_now,
        &digest,
    );
    add_call(
        "signed_under_session_open_tag",
        &raw_call(&base_call, asn::SESSION_OPEN_TAG, KEY_A_ID, &keys.a),
        call_now,
        &digest,
    );
    let mut tampered_call = call.clone();
    let mut changed_call = base_call.clone();
    changed_call.counter = 2;
    tampered_call.call = generated::encode_application_call(&changed_call).unwrap();
    add_call("tampered_call", &tampered_call, call_now, &digest);
    add_call(
        "wrong_digest",
        &call,
        call_now,
        &asn::csil_rpc_request_digest(RPC_SERVICE, "refund", RPC_PAYLOAD),
    );
    add_call(
        "called_at_too_old",
        &call,
        called_at + Duration::seconds(MAX_CALL_AGE_SECONDS + SKEW_SECONDS + 1),
        &digest,
    );
    add_call(
        "called_at_in_future",
        &call,
        called_at - Duration::seconds(SKEW_SECONDS + 1),
        &digest,
    );
    add_call(
        "counter_zero",
        &mutate(&|c| c.counter = 0),
        call_now,
        &digest,
    );
    add_call(
        "counter_negative",
        &mutate(&|c| c.counter = -1),
        call_now,
        &digest,
    );

    // -- Digest, auth text, replay window ----------------------------------
    let digest_input = {
        let mut out = Vec::new();
        ciborium::ser::into_writer(
            &(RPC_SERVICE, RPC_OP, serde_bytes::Bytes::new(RPC_PAYLOAD)),
            &mut out,
        )
        .unwrap();
        out
    };
    let auth = asn::encode_call_auth(&call);
    assert_eq!(asn::decode_call_auth(&auth).unwrap(), call);

    let replay = |name: &str, ops: &[u64]| {
        let mut w = asn::ReplayWindow::new();
        let steps: Vec<Value> = ops
            .iter()
            .map(|c| json!({"counter": c, "expected_accepted": w.check_and_record(*c)}))
            .collect();
        json!({"name": name, "steps": steps})
    };

    json!({
        "description": "Application sessions. The caller signs CBOR([tag, CBOR(ApplicationSessionOpen)]) and CBOR([tag, CBOR(ApplicationCall)]) with an ML-DSA-65 application signing key. The audience builds the caller instance key set from caller_key_set with application_keys::verify_application_key_set at the case's now, then verifies. A valid session proves the origin of a call only.",
        "tags": {
            "session_open": asn::SESSION_OPEN_TAG,
            "call": asn::CALL_TAG,
        },
        "auth_prefix": asn::CALL_AUTH_PREFIX,
        "skew_seconds": SKEW_SECONDS,
        "max_lifetime_seconds": MAX_LIFETIME_SECONDS,
        "max_call_age_seconds": MAX_CALL_AGE_SECONDS,
        "min_session_id_bytes": asn::MIN_SESSION_ID_BYTES,
        "max_session_id_bytes": asn::MAX_SESSION_ID_BYTES,
        "now": ts(&now()),
        "audience": app_ref_json(&audience()),
        "caller": app_ref_json(&caller()),
        "caller_instance_id": CALLER_INSTANCE,
        "caller_signer": keys.a.json(),
        "caller_key_set": {
            "home_domain_keys": [domain_key_json(&keys.domain.domain_key())],
            "attestations_cbor_hex": keys.attestations().iter().map(|a| hex(&generated::encode_signed_application_key_attestation(a).unwrap())).collect::<Vec<_>>(),
            "revocations_cbor_hex": keys.revocations().iter().map(|r| hex(&generated::encode_application_key_revocation(r).unwrap())).collect::<Vec<_>>(),
        },
        "issued_challenge_hex": hex(&CHALLENGE),
        "challenge_expires_at": ts(&(now() + Duration::minutes(5))),
        "session_open": {
            "inputs": {
                "session_id_hex": hex(&open.session_id),
                "opened_at": ts(&open.opened_at),
                "expires_at": ts(&open.expires_at),
            },
            "open_cbor_hex": hex(&signed.open),
            "signature_input_cbor_hex": hex(&asn::session_open_signature_input(&signed.open)),
            "signed_cbor_hex": hex(&generated::encode_signed_application_session_open(&signed).unwrap()),
            "cases": open_cases,
            "negative_cases": open_negative,
        },
        "call": {
            "description": "Each case is verified against the session of the session_open 'valid' case.",
            "inputs": {
                "counter": 1,
                "called_at": ts(&called_at),
                "request_digest_hex": hex(&digest),
            },
            "call_cbor_hex": hex(&call.call),
            "signature_input_cbor_hex": hex(&asn::call_signature_input(&call.call)),
            "signed_cbor_hex": hex(&generated::encode_signed_application_call(&call).unwrap()),
            "cases": call_cases,
            "negative_cases": call_negative,
        },
        "request_digest": {
            "service": RPC_SERVICE,
            "op": RPC_OP,
            "payload_hex": hex(RPC_PAYLOAD),
            "digest_input_cbor_hex": hex(&digest_input),
            "digest_hex": hex(&digest),
        },
        "auth_text": {
            "signed_call_cbor_hex": hex(&generated::encode_signed_application_call(&call).unwrap()),
            "text": auth,
            "invalid_texts": ["Bearer abc", "lkapp1.!!!", "lkapp1.AAAA", "LKAPP1.AAAA"],
        },
        "replay_window": {
            "description": "A 64-wide sliding window. Run each step in order on a new window; check_and_record must give expected_accepted.",
            "size": asn::REPLAY_WINDOW_SIZE,
            "cases": [
                replay("duplicate", &[1, 1, 2, 2, 1]),
                replay("zero", &[0, 1, 0]),
                replay("out_of_order_inside_window", &[10, 8, 9, 1, 8]),
                replay("too_old", &[100, 37, 36, 1]),
                replay("large_jump", &[1, 2, 1000, 2, 1000, 999, 937, 936]),
            ],
        },
    })
}
