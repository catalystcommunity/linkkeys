//! Application claim values: who is a subject, administrator and
//! self-service changes, value validation, the signature, renewal on read,
//! removal, identity changes, and `ApplicationClaims/get-claims`. Real
//! database in a rolled-back transaction.

mod common;

use common::data_factory::{create_application_instance, create_user, DataMap};
use liblinkkeys::application_claims as ac;
use liblinkkeys::application_keys::ApplicationSigner;
use liblinkkeys::claims::DomainKeySet;
use liblinkkeys::crypto::{generate_ed25519_keypair, SigningAlgorithm};
use liblinkkeys::generated::types::{
    ApplicationClaim, ApplicationClaimSetter, ApplicationClaimsRequest, ApplicationRef, Claim,
    ClaimValueType, ListApplicationClaimsRequest, ListMyApplicationClaimsRequest,
    RemoveApplicationClaimRequest, RemoveMyApplicationClaimRequest, SetApplicationClaimRequest,
    SetApplicationClaimTypeRequest, SetApplicationIdRequest, SetMyApplicationClaimRequest,
    SignedApplicationClaimsRequest,
};
use linkkeys::db::models::User;
use linkkeys::db::DbPool;
use linkkeys::services::application_claims as svc;
use serde_json::Value;
use std::sync::{Mutex, MutexGuard};
use time::{Duration, OffsetDateTime};

const DOMAIN: &str = "app-claims.test";

/// The warm domain signer is process-wide. Each test holds this guard and
/// clears the cache first, so it signs with the keys of its own database.
static SIGNING: Mutex<()> = Mutex::new(());

struct Env {
    pool: DbPool,
    admin: User,
    _guard: MutexGuard<'static, ()>,
}

fn setup() -> Env {
    let guard = SIGNING.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("DOMAIN_NAME", DOMAIN);
    std::env::set_var("DOMAIN_KEY_PASSPHRASE", "test-passphrase");
    linkkeys::services::warm_signer::invalidate();
    let pool = common::create_test_pool();
    common::data_factory::create_domain_key(&pool);
    svc::seed_default_claim_types(&pool).unwrap();
    svc::set_claim_type(
        &pool,
        SetApplicationClaimTypeRequest {
            claim_type: "rank".to_string(),
            label: "Rank".to_string(),
            description: None,
            value_type: ClaimValueType::Int,
            max_bytes: 4,
            set_by: ApplicationClaimSetter::AccountOwner,
        },
    )
    .unwrap();
    let admin = create_user(&pool, &DataMap::new());
    Env {
        pool,
        admin,
        _guard: guard,
    }
}

fn now() -> OffsetDateTime {
    liblinkkeys::timestamp::now_whole_seconds()
}

fn application_account(pool: &DbPool, app: &str) -> User {
    pool.create_account(&format!("acct-{app}"), "An App", Some(app))
        .unwrap()
}

/// A human account with one enrolled instance of `app`. Returns the account
/// and the instance row id.
fn human_with(pool: &DbPool, app: &str) -> (User, String) {
    let human = create_user(pool, &DataMap::new());
    let instance = enroll(pool, &human.id, app, "instance-1");
    (human, instance)
}

fn enroll(pool: &DbPool, subject: &str, app: &str, instance: &str) -> String {
    create_application_instance(
        pool,
        &DataMap::from([
            (
                "subject_user_id".to_string(),
                Value::String(subject.to_string()),
            ),
            ("application_id".to_string(), Value::String(app.into())),
            ("instance_id".to_string(), Value::String(instance.into())),
        ]),
    )
    .id
}

fn admin_set(
    env: &Env,
    subject: &str,
    app: &str,
    claim_type: &str,
    value: &[u8],
) -> Result<ApplicationClaim, liblinkkeys::generated::services::ServiceError> {
    admin_set_at(env, subject, app, claim_type, value, now())
}

fn admin_set_at(
    env: &Env,
    subject: &str,
    app: &str,
    claim_type: &str,
    value: &[u8],
    at: OffsetDateTime,
) -> Result<ApplicationClaim, liblinkkeys::generated::services::ServiceError> {
    svc::admin_set_claim(
        &env.pool,
        &env.admin,
        SetApplicationClaimRequest {
            subject_user_id: subject.to_string(),
            application_id: app.to_string(),
            claim_type: claim_type.to_string(),
            claim_value: value.to_vec(),
        },
        at,
    )
    .map(|r| r.claim)
}

fn my_set(
    env: &Env,
    user: &User,
    app: &str,
    claim_type: &str,
    value: &[u8],
) -> Result<ApplicationClaim, liblinkkeys::generated::services::ServiceError> {
    svc::set_my_claim(
        &env.pool,
        user,
        SetMyApplicationClaimRequest {
            application_id: app.to_string(),
            claim_type: claim_type.to_string(),
            claim_value: value.to_vec(),
        },
        now(),
    )
    .map(|r| r.claim)
}

fn admin_list(env: &Env, subject: &str, at: OffsetDateTime) -> Vec<ApplicationClaim> {
    svc::admin_list_claims(
        &env.pool,
        ListApplicationClaimsRequest {
            subject_user_id: subject.to_string(),
            application_id: None,
        },
        at,
    )
    .unwrap()
    .claims
}

fn reload(pool: &DbPool, user: &User) -> User {
    pool.find_user_by_id(&user.id).unwrap()
}

fn domain_keys(pool: &DbPool) -> Vec<DomainKeySet> {
    vec![DomainKeySet {
        domain: DOMAIN.to_string(),
        keys: pool
            .list_active_domain_keys()
            .unwrap()
            .iter()
            .map(Into::into)
            .collect(),
    }]
}

fn app_ref(subject: &str, app: &str) -> ApplicationRef {
    ApplicationRef {
        subject_user_id: subject.to_string(),
        subject_domain: DOMAIN.to_string(),
        application_id: app.to_string(),
    }
}

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// The startup gate refuses a lifetime that is not a number, that is below
/// `max(60, 10 x APPLICATION_KEY_CLOCK_SKEW_SECONDS)`, or that is above the
/// limit. Explicit values, so no test changes the process environment.
#[test]
fn the_startup_gate_checks_the_claim_lifetime() {
    let check = |raw: Option<&str>, skew: i64| svc::ApplicationClaimConfig::from_values(raw, skew);
    // Not set: the default.
    assert_eq!(
        check(None, 30).unwrap().lifetime_seconds,
        svc::DEFAULT_LIFETIME_SECONDS
    );
    // Not a whole number of zero or more.
    for raw in ["", "ten", "-1", "1.5", " 600"] {
        let err = check(Some(raw), 0).unwrap_err();
        assert!(
            err.contains("APPLICATION_CLAIM_LIFETIME_SECONDS"),
            "{raw:?}: {err}"
        );
    }
    // The minimum is 60 when ten times the skew is less.
    assert!(check(Some("59"), 5).is_err());
    assert_eq!(check(Some("60"), 5).unwrap().lifetime_seconds, 60);
    assert!(check(Some("0"), 0).is_err());
    // Else ten times the skew.
    let err = check(Some("299"), 30).unwrap_err();
    assert!(err.contains("at least 300"), "{err}");
    assert_eq!(check(Some("300"), 30).unwrap().lifetime_seconds, 300);
    // The maximum.
    let max = svc::MAX_LIFETIME_SECONDS;
    assert_eq!(
        check(Some(&max.to_string()), 30).unwrap().lifetime_seconds,
        max
    );
    assert!(check(Some(&(max + 1).to_string()), 30).is_err());
}

// ---------------------------------------------------------------------------
// Audit
// ---------------------------------------------------------------------------

/// An administrator change writes one audit record: the event, the
/// administrator as the actor, the account as the subject, and a detail with
/// ids only (never the claim value). A remove that finds nothing writes no
/// record.
#[test]
fn administrator_changes_write_audit_records_with_ids_only() {
    let env = setup();
    let app = application_account(&env.pool, "billing");
    admin_set(
        &env,
        &app.id,
        "billing",
        "publisher",
        b"Secret Publisher Co",
    )
    .unwrap();
    let remove = || {
        svc::admin_remove_claim(
            &env.pool,
            &env.admin,
            RemoveApplicationClaimRequest {
                subject_user_id: app.id.clone(),
                application_id: "billing".to_string(),
                claim_type: "publisher".to_string(),
            },
        )
        .unwrap()
        .removed
    };
    assert!(remove());
    assert!(!remove(), "nothing left to remove");

    let records: Vec<_> = env
        .pool
        .list_audit(1000)
        .unwrap()
        .into_iter()
        .filter(|e| e.subject.as_deref() == Some(app.id.as_str()))
        .filter(|e| e.event.starts_with("application_claim."))
        .collect();
    let mut events: Vec<&str> = records.iter().map(|e| e.event.as_str()).collect();
    events.sort();
    assert_eq!(
        events,
        vec!["application_claim.removed", "application_claim.set"]
    );
    for record in &records {
        assert_eq!(record.actor.as_deref(), Some(env.admin.id.as_str()));
        assert_eq!(record.detail.as_deref(), Some("billing/publisher"));
    }
}

// ---------------------------------------------------------------------------
// Subjects
// ---------------------------------------------------------------------------

#[test]
fn an_admin_sets_claims_for_an_application_and_for_a_human_enrollment() {
    let env = setup();
    let app = application_account(&env.pool, "billing");
    let claim = admin_set(&env, &app.id, "billing", "publisher", b"Example Co").unwrap();
    assert_eq!(claim.application, app_ref(&app.id, "billing"));
    assert_eq!(claim.claim_value, b"Example Co");

    let (human, _) = human_with(&env.pool, "notes");
    admin_set(&env, &human.id, "notes", "display_name", b"Notes").unwrap();

    // A second set replaces the value and keeps the claim id.
    let again = admin_set(&env, &app.id, "billing", "publisher", b"Other Co").unwrap();
    assert_eq!(again.claim_id, claim.claim_id);
    let listed = admin_list(&env, &app.id, now());
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].claim_value, b"Other Co");
}

#[test]
fn an_admin_cannot_set_a_claim_for_an_invalid_subject() {
    let env = setup();
    let app = application_account(&env.pool, "billing");
    let (human, _) = human_with(&env.pool, "notes");
    let admin_account = env
        .pool
        .create_admin_account("root-admin", "Root", "not-a-real-hash")
        .unwrap();

    // Wrong application id for an application account.
    let e = admin_set(&env, &app.id, "other", "publisher", b"x").unwrap_err();
    assert_eq!(e.code, 400, "{}", e.message);
    // An administrator account is never a subject.
    let e = admin_set(&env, &admin_account.id, "notes", "publisher", b"x").unwrap_err();
    assert_eq!(e.code, 400, "{}", e.message);
    // A human account without an enrollment of the application, and an
    // unknown account, get the same answer.
    let unknown_app = admin_set(&env, &human.id, "never-enrolled", "publisher", b"x").unwrap_err();
    let unknown_account = admin_set(
        &env,
        &uuid::Uuid::now_v7().to_string(),
        "notes",
        "publisher",
        b"x",
    )
    .unwrap_err();
    assert_eq!(unknown_app.code, 404);
    assert_eq!(
        (unknown_app.code, unknown_app.message),
        (unknown_account.code, unknown_account.message)
    );
    // An inactive account.
    env.pool.deactivate_user(&human.id).unwrap();
    let e = admin_set(&env, &human.id, "notes", "publisher", b"x").unwrap_err();
    assert_eq!(e.code, 400, "{}", e.message);
    // An unknown claim type.
    let e = admin_set(&env, &app.id, "billing", "no-such-type", b"x").unwrap_err();
    assert_eq!(e.code, 404);
    assert!(env
        .pool
        .list_application_claims(&app.id, None)
        .unwrap()
        .is_empty());
}

#[test]
fn the_value_must_pass_the_rule_of_its_type() {
    let env = setup();
    let app = application_account(&env.pool, "billing");
    for (claim_type, value) in [
        ("homepage_url", b"not a url".as_slice()),
        ("rank", b"abc".as_slice()),
        ("rank", b"12345".as_slice()),
        ("display_name", &[b'x'; 257][..]),
    ] {
        let e = admin_set(&env, &app.id, "billing", claim_type, value).unwrap_err();
        assert_eq!(e.code, 400, "{claim_type}");
    }
    admin_set(
        &env,
        &app.id,
        "billing",
        "homepage_url",
        b"https://example.com/",
    )
    .unwrap();
    admin_set(&env, &app.id, "billing", "rank", b"7").unwrap();
}

// ---------------------------------------------------------------------------
// Self-service
// ---------------------------------------------------------------------------

#[test]
fn a_human_owner_sets_and_removes_account_owner_claims_only() {
    let env = setup();
    let (human, _) = human_with(&env.pool, "notes");

    let claim = my_set(&env, &human, "notes", "display_name", b"My Notes").unwrap();
    assert_eq!(claim.application, app_ref(&human.id, "notes"));

    let e = my_set(&env, &human, "notes", "publisher", b"Me").unwrap_err();
    assert_eq!(e.code, 403, "an administrator type is not for the owner");

    let e = my_set(&env, &human, "other-app", "display_name", b"Not mine").unwrap_err();
    assert_eq!(e.code, 404, "an application the account did not enroll");

    // The same limits apply to removal.
    let remove = |app: &str, claim_type: &str| {
        svc::remove_my_claim(
            &env.pool,
            &human,
            RemoveMyApplicationClaimRequest {
                application_id: app.to_string(),
                claim_type: claim_type.to_string(),
            },
        )
    };
    admin_set(&env, &human.id, "notes", "publisher", b"Admin Co").unwrap();
    assert_eq!(remove("notes", "publisher").unwrap_err().code, 403);
    assert_eq!(remove("other-app", "display_name").unwrap_err().code, 404);
    assert!(remove("notes", "display_name").unwrap().removed);
    assert!(!remove("notes", "display_name").unwrap().removed);

    let mine = svc::list_my_claims(
        &env.pool,
        &human,
        ListMyApplicationClaimsRequest {
            application_id: Some("notes".to_string()),
        },
        now(),
    )
    .unwrap()
    .claims;
    assert_eq!(mine.len(), 1);
    assert_eq!(mine[0].claim_type, "publisher");
}

#[test]
fn an_application_account_reads_but_never_sets_its_own_claims() {
    let env = setup();
    let app = application_account(&env.pool, "billing");
    let e = my_set(&env, &app, "billing", "display_name", b"Billing").unwrap_err();
    assert_eq!(e.code, 403);
    let e = svc::remove_my_claim(
        &env.pool,
        &app,
        RemoveMyApplicationClaimRequest {
            application_id: "billing".to_string(),
            claim_type: "display_name".to_string(),
        },
    )
    .unwrap_err();
    assert_eq!(e.code, 403);

    admin_set(&env, &app.id, "billing", "display_name", b"Billing").unwrap();
    let mine = svc::list_my_claims(
        &env.pool,
        &app,
        ListMyApplicationClaimsRequest {
            application_id: None,
        },
        now(),
    )
    .unwrap()
    .claims;
    assert_eq!(mine.len(), 1);
    assert_eq!(mine[0].claim_value, b"Billing");
}

#[test]
fn self_service_runs_through_the_account_dispatch() {
    let env = setup();
    let (human, _) = human_with(&env.pool, "notes");
    let (api_key, hash) = linkkeys::services::auth::generate_api_key(&human.id);
    common::data_factory::create_auth_credential(
        &env.pool,
        &human.id,
        linkkeys::services::auth::CREDENTIAL_TYPE_API_KEY,
        &hash,
    );
    let payload = liblinkkeys::generated::encode_set_my_application_claim_request(
        &SetMyApplicationClaimRequest {
            application_id: "notes".to_string(),
            claim_type: "display_name".to_string(),
            claim_value: b"Notes".to_vec(),
        },
    )
    .unwrap();
    let (status, _) = linkkeys::tcp::dispatch_for_test_authed(
        "Account",
        "set-my-application-claim",
        payload,
        Some(&api_key),
        &env.pool,
        None,
    );
    assert_eq!(status, 0);
    let payload = liblinkkeys::generated::encode_list_my_application_claims_request(
        &ListMyApplicationClaimsRequest {
            application_id: None,
        },
    )
    .unwrap();
    let (status, body) = linkkeys::tcp::dispatch_for_test_authed(
        "Account",
        "list-my-application-claims",
        payload,
        Some(&api_key),
        &env.pool,
        None,
    );
    assert_eq!(status, 0);
    let claims = liblinkkeys::generated::decode_list_application_claims_response(&body)
        .unwrap()
        .claims;
    assert_eq!(claims.len(), 1);
    assert_eq!(claims[0].claim_value, b"Notes");
}

// ---------------------------------------------------------------------------
// Signatures
// ---------------------------------------------------------------------------

#[test]
fn the_claim_verifies_as_an_application_claim_and_never_as_a_user_claim() {
    let env = setup();
    let app = application_account(&env.pool, "billing");
    let claim = admin_set(&env, &app.id, "billing", "display_name", b"Billing").unwrap();
    let keys = domain_keys(&env.pool);

    let verified =
        ac::verify_application_claim(&claim, &app_ref(&app.id, "billing"), &keys, now()).unwrap();
    assert_eq!(verified.signing_domains(), [DOMAIN.to_string()]);
    assert!(claim.expires_at > claim.attested_at);
    assert_eq!(
        claim.expires_at - claim.attested_at,
        Duration::seconds(svc::config().lifetime_seconds)
    );

    // Not for another application.
    assert!(
        ac::verify_application_claim(&claim, &app_ref(&app.id, "other"), &keys, now()).is_err()
    );

    // The same fields read as a user claim do not verify.
    let as_user_claim = Claim {
        claim_id: claim.claim_id.clone(),
        user_id: app.id.clone(),
        claim_type: claim.claim_type.clone(),
        claim_value: claim.claim_value.clone(),
        signatures: claim.signatures.clone(),
        attested_at: claim.attested_at,
        created_at: claim.attested_at,
        expires_at: Some(claim.expires_at),
        revoked_at: None,
    };
    assert!(liblinkkeys::claims::verify_claim(&as_user_claim, DOMAIN, &keys).is_err());

    // A user claim signed by the same domain keys does not verify as an
    // application claim.
    let key = &env.pool.list_active_domain_keys().unwrap()[0];
    let private =
        liblinkkeys::crypto::decrypt_private_key(&key.private_key_encrypted, b"test-passphrase")
            .unwrap();
    let user_claim = liblinkkeys::claims::sign_claim(
        &liblinkkeys::claims::ClaimSpec {
            claim_id: "user-claim",
            claim_type: "display_name",
            claim_value: b"Billing",
            user_id: &app.id,
            subject_domain: DOMAIN,
            expires_at: Some(claim.expires_at),
            attested_at: claim.attested_at,
        },
        &[liblinkkeys::claims::ClaimSigner {
            domain: DOMAIN,
            key_id: &key.id,
            algorithm: SigningAlgorithm::Ed25519,
            private_key_bytes: &private,
        }],
    )
    .unwrap();
    liblinkkeys::claims::verify_claim(&user_claim, DOMAIN, &keys).expect("a valid user claim");
    let as_application_claim = ApplicationClaim {
        claim_id: user_claim.claim_id.clone(),
        application: app_ref(&app.id, "billing"),
        claim_type: user_claim.claim_type.clone(),
        claim_value: user_claim.claim_value.clone(),
        signatures: user_claim.signatures.clone(),
        attested_at: user_claim.attested_at,
        expires_at: claim.expires_at,
    };
    assert!(ac::verify_application_claim(
        &as_application_claim,
        &app_ref(&app.id, "billing"),
        &keys,
        now()
    )
    .is_err());
}

#[test]
fn a_read_signs_a_new_copy_after_half_of_the_life() {
    let env = setup();
    let app = application_account(&env.pool, "billing");
    let t0 = now();
    let set = admin_set_at(&env, &app.id, "billing", "display_name", b"Billing", t0).unwrap();
    let stored = |pool: &DbPool| {
        pool.list_application_claims(&app.id, None).unwrap()[0]
            .signed_claim
            .clone()
    };
    let first_bytes = stored(&env.pool);

    // Before half of the life: the stored copy, no new signature.
    let half = svc::config().lifetime_seconds / 2;
    let early = admin_list(&env, &app.id, t0 + Duration::seconds(half - 10));
    assert_eq!(early, vec![set.clone()]);
    assert_eq!(stored(&env.pool), first_bytes);

    // After half of the life: a new copy with the same claim id.
    let later = t0 + Duration::seconds(half + 10);
    let renewed = admin_list(&env, &app.id, later);
    assert_eq!(renewed.len(), 1);
    let renewed = &renewed[0];
    assert_eq!(renewed.claim_id, set.claim_id);
    assert_eq!(renewed.attested_at, later);
    assert!(renewed.expires_at > set.expires_at);
    assert_ne!(stored(&env.pool), first_bytes, "the new copy is stored");
    ac::verify_application_claim(
        renewed,
        &app_ref(&app.id, "billing"),
        &domain_keys(&env.pool),
        later,
    )
    .unwrap();

    // The next read serves the stored new copy.
    assert_eq!(admin_list(&env, &app.id, later), vec![renewed.clone()]);

    // After the copy expired, a read still never serves an expired copy.
    let much_later = set.expires_at + Duration::seconds(svc::config().lifetime_seconds * 3);
    let served = admin_list(&env, &app.id, much_later);
    assert!(served[0].expires_at > much_later);
}

#[test]
fn removal_and_a_stricter_rule_stop_serving_a_claim() {
    let env = setup();
    let app = application_account(&env.pool, "billing");
    admin_set(&env, &app.id, "billing", "rank", b"1234").unwrap();
    admin_set(&env, &app.id, "billing", "display_name", b"Billing").unwrap();
    assert_eq!(admin_list(&env, &app.id, now()).len(), 2);

    // A smaller max_bytes makes the stored rank not valid: kept, not served.
    svc::set_claim_type(
        &env.pool,
        SetApplicationClaimTypeRequest {
            claim_type: "rank".to_string(),
            label: "Rank".to_string(),
            description: None,
            value_type: ClaimValueType::Int,
            max_bytes: 2,
            set_by: ApplicationClaimSetter::AccountOwner,
        },
    )
    .unwrap();
    let served = admin_list(&env, &app.id, now());
    assert_eq!(served.len(), 1);
    assert_eq!(served[0].claim_type, "display_name");
    assert_eq!(
        env.pool
            .list_application_claims(&app.id, None)
            .unwrap()
            .len(),
        2
    );

    let removed = svc::admin_remove_claim(
        &env.pool,
        &env.admin,
        RemoveApplicationClaimRequest {
            subject_user_id: app.id.clone(),
            application_id: "billing".to_string(),
            claim_type: "display_name".to_string(),
        },
    )
    .unwrap();
    assert!(removed.removed);
    assert!(admin_list(&env, &app.id, now()).is_empty());
}

#[test]
fn a_new_application_id_or_a_purge_stops_serving_old_claims() {
    let env = setup();
    let app = application_account(&env.pool, "billing");
    admin_set(&env, &app.id, "billing", "display_name", b"Billing").unwrap();

    linkkeys::services::applications::set_application_id(
        &env.pool,
        SetApplicationIdRequest {
            user_id: app.id.clone(),
            application_id: "invoicing".to_string(),
        },
    )
    .unwrap();
    let app = reload(&env.pool, &app);
    assert!(admin_list(&env, &app.id, now()).is_empty());
    // A read filters; it does not delete the claims of the old id.
    assert_eq!(
        env.pool
            .list_application_claims(&app.id, None)
            .unwrap()
            .len(),
        1
    );

    let (human, _) = human_with(&env.pool, "notes");
    admin_set(&env, &human.id, "notes", "display_name", b"Notes").unwrap();
    env.pool.purge_user_tombstone(&human.id, None).unwrap();
    let e = svc::admin_list_claims(
        &env.pool,
        ListApplicationClaimsRequest {
            subject_user_id: human.id.clone(),
            application_id: None,
        },
        now(),
    )
    .unwrap_err();
    assert_eq!(e.code, 400);
}

fn set_application_id(env: &Env, user: &User, application_id: &str) -> User {
    linkkeys::services::applications::set_application_id(
        &env.pool,
        SetApplicationIdRequest {
            user_id: user.id.clone(),
            application_id: application_id.to_string(),
        },
    )
    .unwrap();
    reload(&env.pool, user)
}

/// A read never deletes. An administrator changes the application id of an
/// account, each read path runs, and the administrator changes the id back:
/// the claims of the first id are served again.
#[test]
fn a_read_after_an_application_id_change_deletes_no_claims() {
    let env = setup();
    let app = application_account(&env.pool, "billing");
    let claim = admin_set(&env, &app.id, "billing", "display_name", b"Billing").unwrap();

    let app = set_application_id(&env, &app, "invoicing");
    assert!(admin_list(&env, &app.id, now()).is_empty());
    let mine = svc::list_my_claims(
        &env.pool,
        &app,
        ListMyApplicationClaimsRequest {
            application_id: None,
        },
        now(),
    )
    .unwrap();
    assert!(mine.claims.is_empty());
    // A set for the old id is refused and also deletes nothing.
    assert!(admin_set(&env, &app.id, "billing", "display_name", b"New").is_err());

    let app = set_application_id(&env, &app, "billing");
    let listed = admin_list(&env, &app.id, now());
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].claim_id, claim.claim_id);
    assert_eq!(listed[0].claim_value, b"Billing");
}

/// The claims of a former application id are not served, not even in the
/// administrator list, until an administrator removes them by the old id.
#[test]
fn an_admin_removes_a_claim_of_a_former_application_id() {
    let env = setup();
    let app = application_account(&env.pool, "billing");
    admin_set(&env, &app.id, "billing", "display_name", b"Billing").unwrap();
    let app = set_application_id(&env, &app, "invoicing");
    admin_set(&env, &app.id, "invoicing", "display_name", b"Invoicing").unwrap();

    let served = |app: &User| -> Vec<String> {
        let mut ids: Vec<String> = admin_list(&env, &app.id, now())
            .into_iter()
            .map(|c| c.application.application_id)
            .collect();
        ids.extend(
            svc::list_my_claims(
                &env.pool,
                app,
                ListMyApplicationClaimsRequest {
                    application_id: Some("billing".to_string()),
                },
                now(),
            )
            .unwrap()
            .claims
            .into_iter()
            .map(|c| c.application.application_id),
        );
        ids
    };
    assert_eq!(served(&app), vec!["invoicing".to_string()]);

    let removed = svc::admin_remove_claim(
        &env.pool,
        &env.admin,
        RemoveApplicationClaimRequest {
            subject_user_id: app.id.clone(),
            application_id: "billing".to_string(),
            claim_type: "display_name".to_string(),
        },
    )
    .unwrap();
    assert!(removed.removed);
    let stored = env.pool.list_application_claims(&app.id, None).unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].application_id, "invoicing");
    // Changing the id back serves nothing of the removed claim.
    let app = set_application_id(&env, &app, "billing");
    assert!(admin_list(&env, &app.id, now()).is_empty());
}

/// The web UI (`web-ui/src/ui-logic.ts`, `applicationClaimFailure`) finds
/// the "no such application" case by the lowercase text
/// `no such application` in the message, because its wire status is the
/// same as for other bad requests. Do not change that text without a
/// change to the web UI.
#[test]
fn the_no_such_application_message_keeps_the_text_the_web_ui_matches() {
    let env = setup();
    let (human, _) = human_with(&env.pool, "notes");
    for e in [
        admin_set(&env, &human.id, "never-enrolled", "publisher", b"x").unwrap_err(),
        admin_set(
            &env,
            &uuid::Uuid::now_v7().to_string(),
            "notes",
            "publisher",
            b"x",
        )
        .unwrap_err(),
        my_set(&env, &human, "never-enrolled", "rank", b"1").unwrap_err(),
    ] {
        assert!(
            e.message.contains("no such application"),
            "message must keep the text the web UI matches: {}",
            e.message
        );
    }
}

// ---------------------------------------------------------------------------
// ApplicationClaims/get-claims
// ---------------------------------------------------------------------------

struct InstanceKey {
    key_id: String,
    private_key: Vec<u8>,
}

fn add_signing_key(pool: &DbPool, instance_row_id: &str, key_id: &str) -> InstanceKey {
    let (vk, sk) = generate_ed25519_keypair();
    let public_key = vk.as_bytes().to_vec();
    let created = now() - Duration::days(1);
    pool.insert_application_key(
        instance_row_id,
        key_id,
        "sign",
        "ed25519",
        &public_key,
        &liblinkkeys::crypto::fingerprint(&public_key),
        created,
        created + Duration::days(90),
    )
    .unwrap();
    InstanceKey {
        key_id: key_id.to_string(),
        private_key: sk.to_bytes().to_vec(),
    }
}

fn claims_request(
    application: &ApplicationRef,
    instance_id: &str,
    key: &InstanceKey,
    requested_at: OffsetDateTime,
    nonce: [u8; 16],
) -> SignedApplicationClaimsRequest {
    ac::sign_application_claims_request(
        &ApplicationClaimsRequest {
            application: application.clone(),
            instance_id: instance_id.to_string(),
            requested_at,
            nonce: nonce.to_vec(),
        },
        &ApplicationSigner {
            key_id: &key.key_id,
            algorithm: SigningAlgorithm::Ed25519,
            private_key_bytes: &key.private_key,
        },
    )
    .unwrap()
}

/// Call get-claims through the dispatch. Returns the status and the claims.
fn get_claims(
    pool: &DbPool,
    request: &SignedApplicationClaimsRequest,
) -> (i32, Vec<ApplicationClaim>) {
    let payload =
        liblinkkeys::generated::encode_signed_application_claims_request(request).unwrap();
    let (status, body) =
        linkkeys::tcp::dispatch_for_test("ApplicationClaims", "get-claims", payload, pool, None);
    if status != 0 {
        return (status, Vec::new());
    }
    let claims = liblinkkeys::generated::decode_application_claims_response(&body)
        .unwrap()
        .claims;
    (0, claims)
}

#[test]
fn an_instance_gets_its_claims_with_a_signed_request() {
    let env = setup();
    let app = application_account(&env.pool, "billing");
    let instance = enroll(&env.pool, &app.id, "billing", "worker-1");
    let key = add_signing_key(&env.pool, &instance, "k1");
    let other_instance = enroll(&env.pool, &app.id, "billing", "worker-2");
    let other_key = add_signing_key(&env.pool, &other_instance, "k1");
    admin_set(&env, &app.id, "billing", "display_name", b"Billing").unwrap();
    let application = app_ref(&app.id, "billing");

    let request = claims_request(&application, "worker-1", &key, now(), [1; 16]);
    let (status, claims) = get_claims(&env.pool, &request);
    assert_eq!(status, 0);
    assert_eq!(claims.len(), 1);
    ac::verify_application_claim(&claims[0], &application, &domain_keys(&env.pool), now()).unwrap();

    // A replay of the same request is refused.
    let (replay, _) = get_claims(&env.pool, &request);
    assert_ne!(replay, 0);

    // Each refusal has the same status.
    let stranger = InstanceKey {
        key_id: "k1".to_string(),
        private_key: generate_ed25519_keypair().1.to_bytes().to_vec(),
    };
    let wrong_domain = ApplicationRef {
        subject_domain: "elsewhere.test".to_string(),
        ..application.clone()
    };
    let unknown_instance = claims_request(&application, "worker-9", &key, now(), [7; 16]);
    for refused in [
        // A key that the instance does not have.
        claims_request(&application, "worker-1", &stranger, now(), [2; 16]),
        // The key of another instance of the same application.
        claims_request(&application, "worker-1", &other_key, now(), [3; 16]),
        // A stale timestamp.
        claims_request(
            &application,
            "worker-1",
            &key,
            now() - Duration::hours(2),
            [4; 16],
        ),
        // Another domain.
        claims_request(&wrong_domain, "worker-1", &key, now(), [5; 16]),
        unknown_instance,
    ] {
        assert_eq!(get_claims(&env.pool, &refused).0, replay);
    }

    // The other instance reads the same claims with its own key.
    let (status, claims) = get_claims(
        &env.pool,
        &claims_request(&application, "worker-2", &other_key, now(), [6; 16]),
    );
    assert_eq!(status, 0);
    assert_eq!(claims.len(), 1);

    // An inactive account is refused.
    env.pool.deactivate_user(&app.id).unwrap();
    assert_eq!(
        get_claims(
            &env.pool,
            &claims_request(&application, "worker-1", &key, now(), [8; 16])
        )
        .0,
        replay
    );
}

#[test]
fn a_human_enrolled_instance_gets_only_its_application_claims() {
    let env = setup();
    let (human, instance) = human_with(&env.pool, "notes");
    enroll(&env.pool, &human.id, "calendar", "instance-1");
    let key = add_signing_key(&env.pool, &instance, "k1");
    my_set(&env, &human, "notes", "display_name", b"Notes").unwrap();
    my_set(&env, &human, "calendar", "display_name", b"Calendar").unwrap();

    let (status, claims) = get_claims(
        &env.pool,
        &claims_request(
            &app_ref(&human.id, "notes"),
            "instance-1",
            &key,
            now(),
            [9; 16],
        ),
    );
    assert_eq!(status, 0);
    assert_eq!(claims.len(), 1);
    assert_eq!(claims[0].claim_value, b"Notes");
}
