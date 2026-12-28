// Test data factory: shared via `mod common;` in each test binary.
// `#[allow(dead_code)]` on each item because not every test binary uses
// every helper — Rust treats each test binary as its own crate, so any
// unused helper would otherwise be flagged per-binary.

use serde_json::Value;
use std::collections::HashMap;

use liblinkkeys::generated::types::{ApplicationRef, RelyingPartyApplication};
use linkkeys::db::act_as::{ActAsGrantRecord, GranteeColumns};
use linkkeys::db::application_claims::{
    ApplicationClaimRecord, ApplicationClaimTypeRecord, NewApplicationClaim,
};
use linkkeys::db::models::{
    AppAccessPolicy, AppAccessTarget, ApplicationInstance, ApplicationKey,
    ApplicationKeyAttestationRecord, ApplicationKeyRevocationRecord, AuthCredential,
    ClaimTypePolicy, ConsentGrantRow, DomainKey, GuestbookEntry, LocalRp, LocalRpClaimTicket,
    Relation, ReleasePolicy, TrustedIssuer, User,
};
use linkkeys::db::DbPool;

#[allow(dead_code)]
pub type DataMap = HashMap<String, Value>;

#[allow(dead_code)]
pub fn create_guestbook_entry(pool: &DbPool, overrides: &DataMap) -> GuestbookEntry {
    let name = extract_str(overrides, "name", || {
        format!("test-guest-{}", rand_suffix())
    });
    pool.guestbook_create(&name)
        .expect("Failed to create test guestbook entry")
}

#[allow(dead_code)]
pub fn create_user(pool: &DbPool, overrides: &DataMap) -> User {
    let username = extract_str(overrides, "username", || {
        format!("test-user-{}", rand_suffix())
    });
    let display_name = extract_str(overrides, "display_name", || {
        format!("Test User {}", rand_suffix())
    });
    pool.create_user(&username, &display_name)
        .expect("Failed to create test user")
}

#[allow(dead_code)]
pub fn create_auth_credential(
    pool: &DbPool,
    user_id: &str,
    credential_type: &str,
    credential_hash: &str,
) -> AuthCredential {
    pool.create_auth_credential(user_id, credential_type, credential_hash)
        .expect("Failed to create test auth credential")
}

#[allow(dead_code)]
pub fn create_domain_key(pool: &DbPool) -> DomainKey {
    let (pk_bytes, sk_bytes) =
        liblinkkeys::crypto::generate_keypair(liblinkkeys::crypto::SigningAlgorithm::MlDsa65);
    let encrypted = liblinkkeys::crypto::encrypt_private_key(&sk_bytes, b"test-passphrase")
        .expect("Failed to encrypt test key");
    let fp = liblinkkeys::crypto::fingerprint(&pk_bytes);
    let expires = liblinkkeys::timestamp::now_whole_milliseconds() + time::Duration::days(365);

    pool.create_domain_key(&pk_bytes, &encrypted, &fp, "ml_dsa_65", expires)
        .expect("Failed to create test domain key")
}

/// Create a domain X-Wing ENCRYPTION key vouched by `signing_key`, mirroring
/// what a real domain does when it provisions the dedicated encryption key
/// `encrypt_token_for_rp`/`decrypt_token_core` seal/open against (never a
/// converted signing key). Returns the raw (public, private) key bytes so
/// callers can seal/open directly in the test.
#[allow(dead_code)]
pub fn create_domain_encryption_key(pool: &DbPool, signing_key: &DomainKey) -> (Vec<u8>, Vec<u8>) {
    let sk_bytes = liblinkkeys::crypto::decrypt_private_key(
        &signing_key.private_key_encrypted,
        b"test-passphrase",
    )
    .expect("decrypt test signing key");

    let (enc_pub, enc_priv) = liblinkkeys::crypto::generate_kem_keypair();
    let enc_fp = liblinkkeys::crypto::fingerprint(&enc_pub);
    let enc_priv_encrypted =
        liblinkkeys::crypto::encrypt_private_key(&enc_priv, b"test-passphrase")
            .expect("encrypt test encryption key");
    // Whole-second expiry, as production does: the vouch signs it.
    let expires = liblinkkeys::timestamp::now_whole_seconds() + time::Duration::days(365);
    let vouch = liblinkkeys::dns::sign_key_vouch(
        &enc_fp,
        &expires,
        linkkeys::conversions::stored_signing_algorithm(&signing_key.algorithm)
            .expect("test signing key algorithm"),
        &sk_bytes,
    )
    .expect("sign test key vouch");

    pool.create_domain_encryption_key(
        &enc_pub,
        &enc_priv_encrypted,
        &enc_fp,
        &signing_key.id,
        &vouch,
        expires,
    )
    .expect("Failed to create test domain encryption key");

    (enc_pub, enc_priv)
}

#[allow(dead_code)]
pub fn create_relation(
    pool: &DbPool,
    subject_type: &str,
    subject_id: &str,
    relation: &str,
    object_type: &str,
    object_id: &str,
) -> Relation {
    pool.create_relation(subject_type, subject_id, relation, object_type, object_id)
        .expect("Failed to create test relation")
}

/// Create a claim-type registry entry directly via `DbPool::upsert_claim_policy`
/// (the same call `services::admin::set_claim_type` makes). Overrides: `claim_type`, `label`, `description`,
/// `value_type` (default `"text"`), `max_bytes` (default `33792`), `set_rule`
/// (default `"user_self"`), `signing_rule` (default `"self_signed"`),
/// `requires_approval`, `user_settable`, `default_auto_sign`, `suggested`
/// (bool flags, default `false`).
#[allow(dead_code)]
pub fn create_claim_policy(pool: &DbPool, overrides: &DataMap) -> ClaimTypePolicy {
    let claim_type = extract_str(overrides, "claim_type", || {
        format!("test-claim-{}", rand_suffix())
    });
    let label = extract_str(overrides, "label", || {
        format!("Test Claim {}", rand_suffix())
    });
    let description = extract_str(overrides, "description", String::new);
    let value_type = extract_str(overrides, "value_type", || "text".to_string());
    let max_bytes = overrides
        .get("max_bytes")
        .and_then(|v| v.as_i64())
        .unwrap_or(33792);
    let set_rule = extract_str(overrides, "set_rule", || "user_self".to_string());
    let signing_rule = extract_str(overrides, "signing_rule", || "self_signed".to_string());
    let requires_approval = extract_bool(overrides, "requires_approval", false);
    let user_settable = extract_bool(overrides, "user_settable", false);
    let default_auto_sign = extract_bool(overrides, "default_auto_sign", false);
    let suggested = extract_bool(overrides, "suggested", false);

    let policy = ClaimTypePolicy {
        claim_type,
        label,
        description,
        value_type,
        max_bytes,
        set_rule,
        signing_rule,
        requires_approval,
        user_settable,
        default_auto_sign,
        suggested,
        unique_value: extract_bool(overrides, "unique_value", false),
    };
    pool.upsert_claim_policy(policy.clone())
        .expect("Failed to create test claim policy");
    policy
}

/// Create a trusted-issuer entry directly via `DbPool::add_trusted_issuer`
/// (the same call `services::admin::add_trusted_issuer` makes).
#[allow(dead_code)]
pub fn create_trusted_issuer(
    pool: &DbPool,
    claim_type: &str,
    issuer_domain: &str,
) -> TrustedIssuer {
    pool.add_trusted_issuer(claim_type, issuer_domain)
        .expect("Failed to create test trusted issuer");
    TrustedIssuer {
        claim_type: claim_type.to_string(),
        issuer_domain: issuer_domain.to_string(),
    }
}

/// Create an app access policy directly via `DbPool::save_app_access_policy`.
/// Overrides: `name`, `mode` (default `"deny"`), `patterns` (JSON array,
/// default `["*.blocked.example"]`), `message`, and `targets` (JSON array of
/// objects with `kind`, `user_id`, `group_name`, `claim_type`,
/// `claim_operator`, `claim_value`; default one `everyone` target). Values are
/// stored as given: tests that need validation call the service instead.
#[allow(dead_code)]
pub fn create_app_access_policy(pool: &DbPool, overrides: &DataMap) -> AppAccessPolicy {
    let strings = |value: &Value| -> Vec<String> {
        value
            .as_array()
            .expect("a JSON array")
            .iter()
            .map(|v| v.as_str().expect("a string").to_string())
            .collect()
    };
    let field =
        |target: &Value, key: &str| target.get(key).and_then(Value::as_str).map(str::to_string);
    let policy = AppAccessPolicy {
        id: uuid::Uuid::now_v7().to_string(),
        name: extract_str(overrides, "name", || {
            format!("test-policy-{}", rand_suffix())
        }),
        mode: extract_str(overrides, "mode", || "deny".to_string()),
        message: overrides
            .get("message")
            .and_then(Value::as_str)
            .map(str::to_string),
        patterns: overrides
            .get("patterns")
            .map(strings)
            .unwrap_or_else(|| vec!["*.blocked.example".to_string()]),
        targets: overrides
            .get("targets")
            .map(|targets| {
                targets
                    .as_array()
                    .expect("a JSON array")
                    .iter()
                    .map(|t| AppAccessTarget {
                        kind: field(t, "kind").expect("a target kind"),
                        user_id: field(t, "user_id"),
                        group_name: field(t, "group_name"),
                        claim_type: field(t, "claim_type"),
                        claim_operator: field(t, "claim_operator"),
                        claim_value: field(t, "claim_value"),
                    })
                    .collect()
            })
            .unwrap_or_else(|| {
                vec![AppAccessTarget {
                    kind: "everyone".to_string(),
                    user_id: None,
                    group_name: None,
                    claim_type: None,
                    claim_operator: None,
                    claim_value: None,
                }]
            }),
    };
    pool.save_app_access_policy(&policy)
        .expect("Failed to create test app access policy");
    policy
}

/// Create a release-rule entry directly via `DbPool::upsert_release_policy`
/// (the same call `services::admin::set_release_rule` makes).
#[allow(dead_code)]
pub fn create_release_rule(
    pool: &DbPool,
    audience: &str,
    claim_type: &str,
    disposition: &str,
) -> ReleasePolicy {
    pool.upsert_release_policy(audience, claim_type, disposition)
        .expect("Failed to create test release rule");
    ReleasePolicy {
        audience: audience.to_string(),
        claim_type: claim_type.to_string(),
        disposition: disposition.to_string(),
    }
}

/// Queue a self-asserted claim for admin approval directly via
/// `DbPool::enqueue_approval` (the same call `services::self_service::
/// set_my_claim` makes for a `requires_approval` claim type). Returns the
/// approval queue entry id.
#[allow(dead_code)]
pub fn create_pending_approval(
    pool: &DbPool,
    user_id: &str,
    claim_type: &str,
    claim_value: &[u8],
) -> String {
    pool.enqueue_approval(user_id, claim_type, claim_value)
        .expect("Failed to queue test approval")
}

/// Create a local RP registry row directly (bypassing the pending-queue
/// guard, which is exercised separately via
/// `linkkeys::services::local_rp::record_login_attempt`). Overrides:
/// `app_name`, `local_domain_hint`, `status` (default `"pending"`). The
/// signing/encryption keys and fingerprint are always freshly generated
/// (fingerprint is `crypto::fingerprint` of the generated signing key, so it
/// is always internally consistent).
#[allow(dead_code)]
pub fn create_local_rp(pool: &DbPool, overrides: &DataMap) -> LocalRp {
    create_local_rp_with_signing_key(pool, overrides).0
}

/// Like [`create_local_rp`], but also returns the raw ML-DSA-65 signing
/// secret key bytes (32-byte seed) generated for the row. `create_local_rp` discards
/// this key, so any test that needs to construct a signed request on the
/// local RP's behalf (e.g. a `SignedLocalRpTicketRedemptionRequest`
/// possession proof) must use this variant instead. Same overrides as
/// `create_local_rp`.
#[allow(dead_code)]
pub fn create_local_rp_with_signing_key(pool: &DbPool, overrides: &DataMap) -> (LocalRp, Vec<u8>) {
    let (signing_pk_bytes, signing_sk_bytes) =
        liblinkkeys::crypto::generate_keypair(liblinkkeys::local_rp::LOCAL_RP_SIGNING_ALGORITHM);
    let (enc_pk, _enc_sk) = liblinkkeys::crypto::generate_kem_keypair();
    let fingerprint = liblinkkeys::crypto::fingerprint(&signing_pk_bytes);

    let app_name = extract_str(overrides, "app_name", || {
        format!("Test App {}", rand_suffix())
    });
    let status = extract_str(overrides, "status", || "pending".to_string());
    let local_domain_hint = overrides
        .get("local_domain_hint")
        .and_then(|v| v.as_str())
        .map(str::to_string);

    let rp = pool
        .insert_local_rp(
            &fingerprint,
            &signing_pk_bytes,
            &enc_pk,
            &app_name,
            local_domain_hint.as_deref(),
            &status,
            None,
        )
        .expect("Failed to create test local RP");

    (rp, signing_sk_bytes)
}

/// Create a claim-get ticket, hierarchically filling in a fresh `approved`
/// local RP and/or a fresh user when `fingerprint`/`user_id` overrides are
/// absent. Overrides: `fingerprint`, `user_id`, `user_domain` (default
/// `"test.com"`), `ticket_hash`, `granted_claims` (JSON array of strings,
/// default `["handle", "email"]`), `expires_at` (RFC3339, default now + 1h).
#[allow(dead_code)]
pub fn create_local_rp_claim_ticket(pool: &DbPool, overrides: &DataMap) -> LocalRpClaimTicket {
    let fingerprint = match overrides.get("fingerprint").and_then(|v| v.as_str()) {
        Some(fp) => fp.to_string(),
        None => {
            let mut rp_overrides = DataMap::new();
            rp_overrides.insert("status".to_string(), Value::String("approved".to_string()));
            create_local_rp(pool, &rp_overrides).fingerprint
        }
    };
    let user_id = match overrides.get("user_id").and_then(|v| v.as_str()) {
        Some(uid) => uid.to_string(),
        None => create_user(pool, &DataMap::new()).id,
    };
    let user_domain = extract_str(overrides, "user_domain", || "test.com".to_string());
    let ticket_hash = extract_str(overrides, "ticket_hash", || {
        liblinkkeys::crypto::fingerprint(format!("test-ticket-{}", rand_suffix()).as_bytes())
    });
    let granted_claims: Vec<String> = overrides
        .get("granted_claims")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_else(|| vec!["handle".to_string(), "email".to_string()]);
    let expires_at = overrides
        .get("expires_at")
        .and_then(|v| v.as_str())
        .and_then(|s| liblinkkeys::timestamp::parse_rfc3339(s).ok())
        .unwrap_or_else(|| {
            liblinkkeys::timestamp::now_whole_milliseconds() + time::Duration::hours(1)
        });

    linkkeys::services::local_rp::issue_ticket(
        pool,
        &ticket_hash,
        &fingerprint,
        &user_id,
        &user_domain,
        &granted_claims,
        expires_at,
    )
    .expect("Failed to create test local RP claim ticket")
}

/// Create an application instance directly via
/// `DbPool::upsert_application_instance` (idempotent insert-or-get, same call
/// application-key enrollment makes). Overrides: `subject_user_id` (default: a
/// fresh test user), `application_id` (default `test-app-<rand>`),
/// `instance_id` (default `test-instance-<rand>`), `enrolled_at` (RFC3339,
/// default now).
#[allow(dead_code)]
pub fn create_application_instance(pool: &DbPool, overrides: &DataMap) -> ApplicationInstance {
    let subject_user_id = match overrides.get("subject_user_id").and_then(|v| v.as_str()) {
        Some(uid) => uid.to_string(),
        None => create_user(pool, &DataMap::new()).id,
    };
    let application_id = extract_str(overrides, "application_id", || {
        format!("test-app-{}", rand_suffix())
    });
    let instance_id = extract_str(overrides, "instance_id", || {
        format!("test-instance-{}", rand_suffix())
    });
    let enrolled_at = extract_datetime(overrides, "enrolled_at", time::OffsetDateTime::now_utc);

    pool.upsert_application_instance(&subject_user_id, &application_id, &instance_id, enrolled_at)
        .expect("Failed to create test application instance")
}

/// Create an application public key directly via `DbPool::insert_application_key`.
/// Overrides: `key_id` (default `test-appkey-<rand>`), `key_usage` (default
/// `"sign"`; use `"agree"` for an X-Wing key), `algorithm` (default
/// `"ml_dsa_65"` for `sign`, `"x_wing"` for `agree`), `created_at` (RFC3339, default now), `expires_at` (RFC3339,
/// default now + 90 days). The public key bytes and fingerprint are always
/// freshly generated (never overridable — a test that needs a specific key
/// pair should generate it and call `DbPool::insert_application_key` directly).
#[allow(dead_code)]
pub fn create_application_key(
    pool: &DbPool,
    instance_row_id: &str,
    overrides: &DataMap,
) -> ApplicationKey {
    let key_usage = extract_str(overrides, "key_usage", || "sign".to_string());
    let agree = key_usage == "agree";
    let algorithm = extract_str(overrides, "algorithm", || {
        if agree { "x_wing" } else { "ml_dsa_65" }.to_string()
    });
    let public_key = if agree {
        liblinkkeys::crypto::generate_kem_keypair().0
    } else {
        liblinkkeys::crypto::generate_keypair(liblinkkeys::crypto::SigningAlgorithm::MlDsa65).0
    };
    let fingerprint = liblinkkeys::crypto::fingerprint(&public_key);
    let key_id = extract_str(overrides, "key_id", || {
        format!("test-appkey-{}", rand_suffix())
    });
    let created_at = extract_datetime(overrides, "created_at", time::OffsetDateTime::now_utc);
    let expires_at = extract_datetime(overrides, "expires_at", || {
        liblinkkeys::timestamp::now_whole_milliseconds() + time::Duration::days(90)
    });

    pool.insert_application_key(
        instance_row_id,
        &key_id,
        &key_usage,
        &algorithm,
        &public_key,
        &fingerprint,
        created_at,
        expires_at,
    )
    .expect("Failed to create test application key")
}

/// Create (or renew) an application key's attestation directly via
/// `DbPool::upsert_application_key_attestation`. Overrides:
/// `signed_attestation` (UTF-8 test payload, default a random test string —
/// storage tests never need real CBOR, just distinguishable opaque bytes),
/// `attested_at` (RFC3339, default now), `expires_at` (RFC3339, default now +
/// 24h, matching the design's default attestation lifetime).
#[allow(dead_code)]
pub fn create_application_key_attestation(
    pool: &DbPool,
    application_key_row_id: &str,
    overrides: &DataMap,
) -> ApplicationKeyAttestationRecord {
    let signed_attestation = overrides
        .get("signed_attestation")
        .and_then(|v| v.as_str())
        .map(|s| s.as_bytes().to_vec())
        .unwrap_or_else(|| format!("test-attestation-{}", rand_suffix()).into_bytes());
    let attested_at = extract_datetime(overrides, "attested_at", time::OffsetDateTime::now_utc);
    let expires_at = extract_datetime(overrides, "expires_at", || {
        liblinkkeys::timestamp::now_whole_milliseconds() + time::Duration::hours(24)
    });

    pool.upsert_application_key_attestation(
        application_key_row_id,
        &signed_attestation,
        attested_at,
        expires_at,
    )
    .expect("Failed to create test application key attestation");

    pool.get_application_key_attestation(application_key_row_id)
        .expect("Failed to load test application key attestation")
        .expect("Application key attestation missing after upsert")
}

/// Record an application-key revocation directly via
/// `DbPool::insert_application_key_revocation`. Overrides: `target_key_id`
/// (default `test-appkey-<rand>`), `target_fingerprint` (default a fresh test
/// fingerprint), `revoked_at` (RFC3339, default now), `record` (UTF-8 test
/// payload, default a random test string).
#[allow(dead_code)]
pub fn create_application_key_revocation(
    pool: &DbPool,
    instance_row_id: &str,
    overrides: &DataMap,
) -> ApplicationKeyRevocationRecord {
    let target_key_id = extract_str(overrides, "target_key_id", || {
        format!("test-appkey-{}", rand_suffix())
    });
    let target_fingerprint = extract_str(overrides, "target_fingerprint", || {
        liblinkkeys::crypto::fingerprint(format!("test-fp-{}", rand_suffix()).as_bytes())
    });
    let revoked_at = extract_datetime(overrides, "revoked_at", time::OffsetDateTime::now_utc);
    let record = overrides
        .get("record")
        .and_then(|v| v.as_str())
        .map(|s| s.as_bytes().to_vec())
        .unwrap_or_else(|| format!("test-revocation-{}", rand_suffix()).into_bytes());

    pool.insert_application_key_revocation(
        instance_row_id,
        &target_key_id,
        &target_fingerprint,
        revoked_at,
        &record,
    )
    .expect("Failed to create test application key revocation");

    pool.list_application_key_revocations_since(instance_row_id, None)
        .expect("Failed to load test application key revocations")
        .into_iter()
        .find(|r| r.target_key_id == target_key_id)
        .expect("Application key revocation missing after insert")
}

/// The application `test-app` of the relying party `subject_domain`, as a
/// sign-in request names it. The application principal is a fixed UUID, so
/// every test that names the same domain names the same application.
#[allow(dead_code)]
pub fn rp_application(subject_domain: &str) -> RelyingPartyApplication {
    RelyingPartyApplication {
        application: ApplicationRef {
            subject_user_id: "00000000-0000-0000-0000-0000000000ab".to_string(),
            subject_domain: subject_domain.to_string(),
            application_id: "test-app".to_string(),
        },
        display_name: "Test App".to_string(),
    }
}

/// Make an API key for `user_id` and store its credential. Returns the key.
#[allow(dead_code)]
pub fn api_key_for(pool: &DbPool, user_id: &str) -> String {
    let (api_key, hash) = linkkeys::services::auth::generate_api_key(user_id);
    create_auth_credential(
        pool,
        user_id,
        linkkeys::services::auth::CREDENTIAL_TYPE_API_KEY,
        &hash,
    );
    api_key
}

/// A timestamp as a `DataMap` value (RFC 3339 text).
#[allow(dead_code)]
pub fn time_value(t: time::OffsetDateTime) -> Value {
    use liblinkkeys::timestamp::Rfc3339 as _;
    Value::String(t.to_rfc3339())
}

/// Store a saved approval (consent grant) directly via
/// `DbPool::upsert_consent_grant`, as a new decision of the user does. It
/// replaces any grant for the same (user, audience, application). Storage
/// only: `signed_grant` is placeholder bytes. Overrides: `id` (default a new
/// UUID), `user_id` (default a fresh test user), `subject_domain` (default
/// `DOMAIN_NAME`, else `"test.com"`), `audience` (default `"rp.test"`),
/// `application` (JSON object with `subject_user_id` and `application_id`,
/// or JSON `null` for a grant with no application; default the
/// [`rp_application`] of `audience`), `claim_types` (JSON array, default
/// `[]`), `requested_types` (JSON array, default `claim_types`),
/// `signed_grant` (bytes, default `"grant"`), `offered_claims` (bytes,
/// default none), `issued_at` (RFC 3339, default now in whole seconds),
/// `expires_at` (RFC 3339, default `issued_at` + 30 days). A bytes value is
/// UTF-8 text or a JSON array of byte values ([`bytes_value`]).
#[allow(dead_code)]
pub fn create_consent_grant(pool: &DbPool, overrides: &DataMap) -> ConsentGrantRow {
    let id = extract_str(overrides, "id", || uuid::Uuid::now_v7().to_string());
    let user_id = match overrides.get("user_id").and_then(Value::as_str) {
        Some(uid) => uid.to_string(),
        None => create_user(pool, &DataMap::new()).id,
    };
    let subject_domain = extract_str(overrides, "subject_domain", || {
        std::env::var("DOMAIN_NAME").unwrap_or_else(|_| "test.com".to_string())
    });
    let audience = extract_str(overrides, "audience", || "rp.test".to_string());
    let application: Option<ApplicationRef> = match overrides.get("application") {
        Some(Value::Null) => None,
        Some(app) => Some(ApplicationRef {
            subject_user_id: app
                .get("subject_user_id")
                .and_then(Value::as_str)
                .expect("application.subject_user_id")
                .to_string(),
            subject_domain: audience.clone(),
            application_id: app
                .get("application_id")
                .and_then(Value::as_str)
                .expect("application.application_id")
                .to_string(),
        }),
        None => Some(rp_application(&audience).application),
    };
    let claim_types = extract_strings(overrides, "claim_types", Vec::new);
    let requested_types = extract_strings(overrides, "requested_types", || claim_types.clone());
    let signed_grant =
        extract_bytes(overrides, "signed_grant").unwrap_or_else(|| b"grant".to_vec());
    let offered_claims = extract_bytes(overrides, "offered_claims");
    let issued_at = extract_datetime(
        overrides,
        "issued_at",
        liblinkkeys::timestamp::now_whole_seconds,
    );
    let expires_at = extract_datetime(overrides, "expires_at", || {
        issued_at + time::Duration::days(30)
    });
    pool.upsert_consent_grant(
        &id,
        &user_id,
        &subject_domain,
        &audience,
        application.as_ref(),
        &claim_types,
        &requested_types,
        &signed_grant,
        offered_claims.as_deref(),
        issued_at,
        expires_at,
    )
    .expect("Failed to create test consent grant");
    ConsentGrantRow {
        id,
        user_id,
        subject_domain,
        audience,
        claim_types,
        requested_types,
        signed_grant,
        offered_claims,
        issued_at,
        expires_at,
        revoked_at: None,
        app_subject_user_id: application.as_ref().map(|a| a.subject_user_id.clone()),
        app_application_id: application.map(|a| a.application_id),
    }
}

/// Create an application claim-type registry entry directly via
/// `DbPool::upsert_application_claim_type`. Overrides: `claim_type` (default
/// `test-app-claim-<rand>`), `label`, `description`, `value_type` (default
/// `"text"`), `max_bytes` (default 256), `set_by` (default
/// `"administrator"`).
#[allow(dead_code)]
pub fn create_application_claim_type(
    pool: &DbPool,
    overrides: &DataMap,
) -> ApplicationClaimTypeRecord {
    let record = ApplicationClaimTypeRecord {
        claim_type: extract_str(overrides, "claim_type", || {
            format!("test-app-claim-{}", rand_suffix())
        }),
        label: extract_str(overrides, "label", || {
            format!("Test App Claim {}", rand_suffix())
        }),
        description: extract_str(overrides, "description", String::new),
        value_type: extract_str(overrides, "value_type", || "text".to_string()),
        max_bytes: overrides
            .get("max_bytes")
            .and_then(Value::as_i64)
            .map(|n| i32::try_from(n).expect("max_bytes fits i32"))
            .unwrap_or(256),
        set_by: extract_str(overrides, "set_by", || "administrator".to_string()),
    };
    pool.upsert_application_claim_type(&record)
        .expect("Failed to create test application claim type");
    record
}

/// Store an application claim directly via `DbPool::upsert_application_claim`.
/// Storage only: `signed_claim` is placeholder bytes. A test that needs a
/// real signed claim uses `services::application_claims`. Overrides: `id`
/// (default a new UUID), `subject_user_id` (default a fresh test user),
/// `application_id` (default `test-app`), `claim_type` (default a fresh
/// [`create_application_claim_type`] entry), `claim_value` (UTF-8 text,
/// default `"value"`), `signed_claim` (UTF-8 text, default a random test
/// string), `attested_at` (RFC 3339, default now in whole seconds),
/// `expires_at` (RFC 3339, default `attested_at` + 1 day), `set_by_user_id`
/// (default none).
#[allow(dead_code)]
pub fn create_application_claim(pool: &DbPool, overrides: &DataMap) -> ApplicationClaimRecord {
    let id = extract_str(overrides, "id", || uuid::Uuid::now_v7().to_string());
    let subject_user_id = match overrides.get("subject_user_id").and_then(Value::as_str) {
        Some(uid) => uid.to_string(),
        None => create_user(pool, &DataMap::new()).id,
    };
    let application_id = extract_str(overrides, "application_id", || "test-app".to_string());
    let claim_type = match overrides.get("claim_type").and_then(Value::as_str) {
        Some(t) => t.to_string(),
        None => create_application_claim_type(pool, &DataMap::new()).claim_type,
    };
    let claim_value = extract_str(overrides, "claim_value", || "value".to_string()).into_bytes();
    let signed_claim = extract_str(overrides, "signed_claim", || {
        format!("test-signed-claim-{}", rand_suffix())
    })
    .into_bytes();
    let attested_at = extract_datetime(
        overrides,
        "attested_at",
        liblinkkeys::timestamp::now_whole_seconds,
    );
    let expires_at = extract_datetime(overrides, "expires_at", || {
        attested_at + time::Duration::days(1)
    });
    let set_by_user_id = overrides
        .get("set_by_user_id")
        .and_then(Value::as_str)
        .map(str::to_string);
    pool.upsert_application_claim(&NewApplicationClaim {
        id: &id,
        subject_user_id: &subject_user_id,
        application_id: &application_id,
        claim_type: &claim_type,
        claim_value: &claim_value,
        signed_claim: &signed_claim,
        attested_at,
        expires_at,
        set_by_user_id: set_by_user_id.as_deref(),
    })
    .expect("Failed to create test application claim");
    pool.find_application_claim(&subject_user_id, &application_id, &claim_type)
        .expect("Failed to load test application claim")
        .expect("Application claim missing after upsert")
}

/// Bytes as a `DataMap` value: a JSON array of byte values.
#[allow(dead_code)]
pub fn bytes_value(bytes: &[u8]) -> Value {
    Value::Array(bytes.iter().map(|b| Value::from(*b)).collect())
}

/// A bytes override: UTF-8 text, or a JSON array of byte values.
#[allow(dead_code)]
fn extract_bytes(overrides: &DataMap, key: &str) -> Option<Vec<u8>> {
    match overrides.get(key)? {
        Value::String(text) => Some(text.as_bytes().to_vec()),
        Value::Array(values) => Some(
            values
                .iter()
                .map(|v| {
                    v.as_u64()
                        .and_then(|n| u8::try_from(n).ok())
                        .unwrap_or_else(|| panic!("{key} holds byte values"))
                })
                .collect(),
        ),
        other => panic!("{key} is text or an array of bytes, not {other}"),
    }
}

#[allow(dead_code)]
fn extract_strings(
    overrides: &DataMap,
    key: &str,
    default: impl FnOnce() -> Vec<String>,
) -> Vec<String> {
    match overrides.get(key) {
        Some(value) => value
            .as_array()
            .unwrap_or_else(|| panic!("{key} is a JSON array"))
            .iter()
            .map(|v| {
                v.as_str()
                    .unwrap_or_else(|| panic!("{key} holds strings"))
                    .to_string()
            })
            .collect(),
        None => default(),
    }
}

#[allow(dead_code)]
fn extract_str(overrides: &DataMap, key: &str, default: impl Fn() -> String) -> String {
    overrides
        .get(key)
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .unwrap_or_else(default)
}

/// Create an act-as grant series directly via `DbPool::insert_act_as_grant`.
/// Storage only: `signed_grant` is placeholder bytes. A test that needs a
/// real signed grant inserts its own record. Overrides: `user_id` (default: a fresh test
/// user), `grant_id` (default: a new UUID), `local_rp_fingerprint` (selects a
/// local-RP grantee; default: an application grantee), `approved_scope`
/// (JSON array, default `["read"]`), `lifetime_seconds` (default 3600),
/// `issued_at` (RFC3339, default now), `expires_at` (default issued_at +
/// lifetime), `renewable_until` (default expires_at).
#[allow(dead_code)]
pub fn create_act_as_grant(pool: &DbPool, overrides: &DataMap) -> ActAsGrantRecord {
    let user_id = match overrides.get("user_id").and_then(|v| v.as_str()) {
        Some(uid) => uid.to_string(),
        None => create_user(pool, &DataMap::new()).id,
    };
    let grant_id = extract_str(overrides, "grant_id", || uuid::Uuid::now_v7().to_string());
    let grantee = match overrides
        .get("local_rp_fingerprint")
        .and_then(|v| v.as_str())
    {
        Some(fp) => GranteeColumns::LocalRp {
            fingerprint: fp.to_string(),
        },
        None => GranteeColumns::Application {
            subject_user_id: uuid::Uuid::now_v7().to_string(),
            subject_domain: "grantee.test".to_string(),
            application_id: format!("grantee-app-{}", rand_suffix()),
        },
    };
    let approved_scope: Vec<String> = overrides
        .get("approved_scope")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_else(|| vec!["read".to_string()]);
    let lifetime_seconds = overrides
        .get("lifetime_seconds")
        .and_then(|v| v.as_i64())
        .unwrap_or(3600);
    let issued_at = extract_datetime(overrides, "issued_at", time::OffsetDateTime::now_utc);
    let expires_at = extract_datetime(overrides, "expires_at", || {
        issued_at + time::Duration::seconds(lifetime_seconds)
    });
    let renewable_until = extract_datetime(overrides, "renewable_until", || expires_at);
    let record = ActAsGrantRecord {
        grant_id,
        user_id,
        grantee,
        audience_subject_user_id: uuid::Uuid::now_v7().to_string(),
        audience_subject_domain: "audience.test".to_string(),
        audience_application_id: format!("audience-app-{}", rand_suffix()),
        approved_scope,
        lifetime_seconds,
        series_issued_at: liblinkkeys::timestamp::whole_seconds(issued_at),
        renewable_until: liblinkkeys::timestamp::whole_seconds(renewable_until),
        signed_grant: b"placeholder-signed-grant".to_vec(),
        issued_at: liblinkkeys::timestamp::whole_seconds(issued_at),
        expires_at: liblinkkeys::timestamp::whole_seconds(expires_at),
        revoked_at: None,
        signed_revocation: None,
    };
    pool.insert_act_as_grant(&record)
        .expect("Failed to create test act-as grant");
    record
}

#[allow(dead_code)]
fn extract_bool(overrides: &DataMap, key: &str, default: bool) -> bool {
    overrides
        .get(key)
        .and_then(|v| v.as_bool())
        .unwrap_or(default)
}

#[allow(dead_code)]
fn extract_datetime(
    overrides: &DataMap,
    key: &str,
    default: impl Fn() -> time::OffsetDateTime,
) -> time::OffsetDateTime {
    overrides
        .get(key)
        .and_then(|v| v.as_str())
        .and_then(|s| liblinkkeys::timestamp::parse_rfc3339(s).ok())
        .unwrap_or_else(default)
}

#[allow(dead_code)]
fn rand_suffix() -> String {
    use rand::Rng;
    let n: u32 = rand::thread_rng().gen();
    format!("{:08x}", n)
}
