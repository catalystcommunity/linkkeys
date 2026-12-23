//! Integration test for consent-grant persistence, including the recorded
//! `offered_claims` — the RP's self-asserted DomainClaims that make its offered
//! terms a non-repudiable record. Exercises the real schema/migration/model path
//! on a database.

use crate::common;

use common::data_factory::{bytes_value, create_consent_grant, create_user, DataMap};
use liblinkkeys::crypto::{generate_keypair, SigningAlgorithm};
use liblinkkeys::domain_claims::{sign_domain_claim, DomainClaimSpec};
use liblinkkeys::generated::types::{ApplicationRef, DomainClaim};
use serde_json::{json, Value};

const RP: &str = "rp.example";

#[test]
fn consent_grant_records_offered_claims() {
    let pool = common::create_test_pool();
    let user = create_user(&pool, &DataMap::new());

    // The RP self-asserts a privacy_policy DomainClaim; CBOR it as the IDP records it.
    let (_pk, sk) = generate_keypair(SigningAlgorithm::MlDsa65);
    let claim = sign_domain_claim(
        &DomainClaimSpec {
            claim_type: "privacy_policy",
            claim_value: b"GDPR-strict-v1",
            subject_domain: RP,
            expires_at: None,
            attested_at: liblinkkeys::timestamp::parse_rfc3339("2020-01-01T00:00:00+00:00")
                .unwrap(),
        },
        &[liblinkkeys::claims::ClaimSigner {
            domain: RP,
            key_id: "rp-1",
            algorithm: SigningAlgorithm::MlDsa65,
            private_key_bytes: &sk,
        }],
    )
    .unwrap();
    // Offered claims are stored as a CBOR array of each claim's canonical codec
    // bytes (the generated codec has no `Vec<DomainClaim>` helper), matching the
    // server's `encode_domain_claim_list`.
    let offered = [claim];
    let encoded: Vec<Vec<u8>> = offered
        .iter()
        .map(liblinkkeys::generated::encode_domain_claim)
        .collect::<Result<_, _>>()
        .unwrap();
    let mut offered_cbor = Vec::new();
    ciborium::ser::into_writer(&encoded, &mut offered_cbor).unwrap();

    create_consent_grant(
        &pool,
        &DataMap::from([
            ("user_id".into(), json!(user.id)),
            ("audience".into(), json!(RP)),
            ("application".into(), Value::Null),
            ("claim_types".into(), json!(["email"])),
            ("offered_claims".into(), bytes_value(&offered_cbor)),
        ]),
    );

    let row = pool
        .find_active_consent_grant(&user.id, RP, None)
        .expect("query")
        .expect("a grant exists");

    assert_eq!(row.claim_types, vec!["email".to_string()]);
    let recorded = row.offered_claims.expect("offered_claims recorded");
    let encoded: Vec<Vec<u8>> = ciborium::de::from_reader(&recorded[..]).unwrap();
    let decoded: Vec<DomainClaim> = encoded
        .iter()
        .map(|b| liblinkkeys::generated::decode_domain_claim(b).unwrap())
        .collect();
    assert_eq!(decoded.len(), 1);
    assert_eq!(decoded[0].claim_type, "privacy_policy");
    assert_eq!(decoded[0].claim_value, b"GDPR-strict-v1");
}

#[test]
fn consent_grant_without_offered_claims_is_null() {
    let pool = common::create_test_pool();
    let user = create_user(&pool, &DataMap::new());

    create_consent_grant(
        &pool,
        &DataMap::from([
            ("user_id".into(), json!(user.id)),
            ("audience".into(), json!(RP)),
            ("application".into(), Value::Null),
            ("requested_types".into(), json!(["email"])),
        ]),
    );

    let row = pool
        .find_active_consent_grant(&user.id, RP, None)
        .expect("query")
        .expect("a grant exists");
    assert!(row.offered_claims.is_none());
}

fn upsert(pool: &linkkeys::db::DbPool, user_id: &str, app: Option<&ApplicationRef>, claim: &str) {
    let application = match app {
        Some(app) => json!({
            "subject_user_id": app.subject_user_id,
            "application_id": app.application_id,
        }),
        None => Value::Null,
    };
    create_consent_grant(
        pool,
        &DataMap::from([
            ("user_id".into(), json!(user_id)),
            ("audience".into(), json!(RP)),
            ("application".into(), application),
            ("claim_types".into(), json!([claim])),
        ]),
    );
}

fn app(application_id: &str) -> ApplicationRef {
    ApplicationRef {
        subject_user_id: "00000000-0000-0000-0000-0000000000aa".to_string(),
        subject_domain: RP.to_string(),
        application_id: application_id.to_string(),
    }
}

#[test]
fn consent_grants_are_per_application() {
    let pool = common::create_test_pool();
    let user = create_user(&pool, &DataMap::new());
    let grafana = app("homegrafana");
    let wiki = app("wiki");

    upsert(&pool, &user.id, Some(&grafana), "email");
    // A sibling application, and a request with no application, see nothing.
    assert!(pool
        .find_active_consent_grant(&user.id, RP, Some(&wiki))
        .expect("query")
        .is_none());
    assert!(pool
        .find_active_consent_grant(&user.id, RP, None)
        .expect("query")
        .is_none());

    upsert(&pool, &user.id, Some(&wiki), "phone");
    upsert(&pool, &user.id, None, "name");
    // Replacing one application's grant leaves the others alone.
    upsert(&pool, &user.id, Some(&grafana), "display_name");

    let claims = |a: Option<&ApplicationRef>| {
        pool.find_active_consent_grant(&user.id, RP, a)
            .expect("query")
            .expect("grant exists")
            .claim_types
    };
    assert_eq!(claims(Some(&grafana)), vec!["display_name"]);
    assert_eq!(claims(Some(&wiki)), vec!["phone"]);
    assert_eq!(claims(None), vec!["name"]);
    let row = pool
        .find_active_consent_grant(&user.id, RP, Some(&grafana))
        .unwrap()
        .unwrap();
    assert_eq!(row.app_application_id.as_deref(), Some("homegrafana"));
    assert!(pool
        .has_active_consent_grant_for_audience(&user.id, RP)
        .unwrap());
    assert!(!pool
        .has_active_consent_grant_for_audience(&user.id, "other.example")
        .unwrap());
}
