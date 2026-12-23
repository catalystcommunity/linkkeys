//! Saved approvals (consent grants): list and revoke for the account owner
//! and for administrators, and the effect of a revoke on the next browser
//! sign-in and the next device sign-in.
//!
//! Each test runs in its own rolled-back transaction (DataUtils pattern).

use crate::common;

use common::data_factory::{
    api_key_for, create_auth_credential, create_consent_grant, create_domain_key, create_user,
    rp_application, time_value, DataMap,
};
use csilgen_transport::rpc::{RpcRequest, RpcResponse};
use csilgen_transport::Status as RpcStatus;
use liblinkkeys::auth_request::{build_auth_request, sign_auth_request};
use liblinkkeys::crypto::{self, SigningAlgorithm};
use liblinkkeys::device as dev;
use liblinkkeys::generated::codec;
use liblinkkeys::generated::types::{
    ApplicationRef, BrowserAuthorizationCompleteRequest, BrowserAuthorizationInspectRequest,
    ClaimRequest, ClaimValueType, CreateDeviceEnrollmentTokenRequest, DeviceAuthorizeRefusalCode,
    DeviceAuthorizeRequest, DeviceEnrollmentRequest, DeviceKeyProtection, DeviceProof,
    EmptyRequest, EnrollDeviceRequest, KeyAlgorithm, ListSavedApprovalsResponse,
    ListUserSavedApprovalsRequest, RequestedClaim, RevokeSavedApprovalRequest,
    RevokeUserSavedApprovalRequest, SavedApproval, SessionPasswordLoginRequest,
    SignedDeviceEnrollment, SignedDeviceProof,
};
use linkkeys::db::models::{ConsentGrantRow, DomainKey, User};
use linkkeys::db::DbPool;
use linkkeys::services::device as device_svc;
use linkkeys::web::approval_renewal::{self, ApprovalKey, ReadApproval, Renewal, RenewalError};
use rocket::http::{ContentType, Header, Status};
use rocket::local::asynchronous::Client;
use serde_json::{json, Value};
use std::sync::{Mutex, MutexGuard};
use time::{Duration, OffsetDateTime};

const DOMAIN: &str = "approvals.test";
const PASSPHRASE: &[u8] = b"test-passphrase";
const PASSWORD: &str = "correct horse battery staple";

/// The transport status of a refusal (`Forbidden`).
const FORBIDDEN: i32 = 4;

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

/// The warm domain signer is a process-wide cache, not keyed by pool. Each
/// test has its own rolled-back transaction with its own domain key, so the
/// tests run one at a time and drop the cache first.
static SIGNING: Mutex<()> = Mutex::new(());

struct Env {
    pool: DbPool,
    domain_key: DomainKey,
    _guard: MutexGuard<'static, ()>,
}

fn setup() -> Env {
    let guard = SIGNING.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("DOMAIN_NAME", DOMAIN);
    std::env::set_var("DOMAIN_KEY_PASSPHRASE", "test-passphrase");
    std::env::set_var("ENABLE_PASSWORD_AUTH", "true");
    std::env::set_var("PUBLIC_READ_BURST", "1000000");
    std::env::set_var("PUBLIC_READ_RATE_PER_MINUTE", "1000000");
    linkkeys::services::warm_signer::invalidate();
    let pool = common::create_test_pool();
    let domain_key = create_domain_key(&pool);
    Env {
        pool,
        domain_key,
        _guard: guard,
    }
}

fn now() -> OffsetDateTime {
    liblinkkeys::timestamp::now_whole_seconds()
}

/// A saved approval for the application of [`rp_application`], live for 30
/// days.
fn save_app_approval(pool: &DbPool, user: &User) -> String {
    create_consent_grant(
        pool,
        &DataMap::from([
            ("user_id".into(), json!(user.id)),
            ("audience".into(), json!(DOMAIN)),
        ]),
    )
    .id
}

struct Reply {
    status: i32,
    variant: Option<String>,
    payload: Vec<u8>,
}

fn reply_of(bytes: &[u8]) -> Reply {
    let response = RpcResponse::decode(bytes).expect("response decodes");
    let status = response.status.code() as i32;
    let payload = match response.error {
        Some(message) if status != 0 => message.into_bytes(),
        _ => response.payload,
    };
    Reply {
        status,
        variant: response.variant,
        payload,
    }
}

fn envelope(service: &str, op: &str, payload: Vec<u8>, auth: Option<&str>) -> Vec<u8> {
    let mut request = RpcRequest::new(service, op, payload);
    if let Some(auth) = auth {
        request = request.with_auth(auth);
    }
    request.encode().unwrap()
}

/// Dispatch on the TCP carrier, with an API key.
fn call(service: &str, op: &str, payload: Vec<u8>, key: &str, pool: &DbPool) -> (i32, Vec<u8>) {
    let ready = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let reply = reply_of(&linkkeys::tcp::dispatch_envelope(
        &envelope(service, op, payload, Some(key)),
        &ready,
        pool,
        None,
    ));
    (reply.status, reply.payload)
}

fn error_text(body: &[u8]) -> String {
    String::from_utf8_lossy(body).to_string()
}

fn list_own(pool: &DbPool, key: &str) -> Vec<SavedApproval> {
    let (status, body) = call(
        "Account",
        "list-saved-approvals",
        codec::encode_empty_request(&EmptyRequest {}).unwrap(),
        key,
        pool,
    );
    assert_eq!(status, 0, "{}", error_text(&body));
    codec::decode_list_saved_approvals_response(&body)
        .unwrap()
        .approvals
}

fn revoke_own(pool: &DbPool, key: &str, approval_id: &str) -> (i32, Vec<u8>) {
    call(
        "Account",
        "revoke-saved-approval",
        codec::encode_revoke_saved_approval_request(&RevokeSavedApprovalRequest {
            approval_id: approval_id.to_string(),
        })
        .unwrap(),
        key,
        pool,
    )
}

fn revoked_at(body: &[u8]) -> OffsetDateTime {
    codec::decode_revoke_saved_approval_response(body)
        .unwrap()
        .revoked_at
}

fn ids(approvals: &[SavedApproval]) -> Vec<String> {
    let mut ids: Vec<String> = approvals.iter().map(|a| a.approval_id.clone()).collect();
    ids.sort();
    ids
}

// ---------------------------------------------------------------------------
// Account owner
// ---------------------------------------------------------------------------

#[test]
fn owner_lists_only_current_approvals_of_the_own_account() {
    let env = setup();
    let alice = create_user(&env.pool, &DataMap::new());
    let bob = create_user(&env.pool, &DataMap::new());
    let alice_key = api_key_for(&env.pool, &alice.id);
    let at = now();

    let app = create_consent_grant(
        &env.pool,
        &DataMap::from([
            ("user_id".into(), json!(&alice.id)),
            ("audience".into(), json!(DOMAIN)),
            ("claim_types".into(), json!(["email", "display_name"])),
            ("issued_at".into(), time_value(at)),
            ("expires_at".into(), time_value(at + Duration::days(30))),
        ]),
    )
    .id;
    let plain = create_consent_grant(
        &env.pool,
        &DataMap::from([
            ("user_id".into(), json!(&alice.id)),
            ("audience".into(), json!("other.example")),
            ("application".into(), Value::Null),
            ("issued_at".into(), time_value(at - Duration::seconds(5))),
            ("expires_at".into(), time_value(at + Duration::days(30))),
        ]),
    )
    .id;
    let expired = create_consent_grant(
        &env.pool,
        &DataMap::from([
            ("user_id".into(), json!(&alice.id)),
            ("audience".into(), json!("expired.example")),
            ("application".into(), Value::Null),
            ("issued_at".into(), time_value(at - Duration::days(40))),
            ("expires_at".into(), time_value(at - Duration::days(10))),
        ]),
    )
    .id;
    let revoked = create_consent_grant(
        &env.pool,
        &DataMap::from([
            ("user_id".into(), json!(&alice.id)),
            ("audience".into(), json!("revoked.example")),
            ("application".into(), Value::Null),
            ("issued_at".into(), time_value(at)),
            ("expires_at".into(), time_value(at + Duration::days(30))),
        ]),
    )
    .id;
    env.pool
        .revoke_consent_grant_for_user(&alice.id, &revoked, at)
        .unwrap()
        .expect("revoked");
    create_consent_grant(
        &env.pool,
        &DataMap::from([
            ("user_id".into(), json!(&bob.id)),
            ("audience".into(), json!(DOMAIN)),
            ("application".into(), Value::Null),
            ("issued_at".into(), time_value(at)),
            ("expires_at".into(), time_value(at + Duration::days(30))),
        ]),
    );

    let approvals = list_own(&env.pool, &alice_key);
    let mut expected = vec![app.clone(), plain.clone()];
    expected.sort();
    assert_eq!(
        ids(&approvals),
        expected,
        "not revoked, not expired, own account only"
    );
    assert!(!ids(&approvals).contains(&expired));
    // Newest first.
    assert_eq!(approvals[0].approval_id, app);
    let first = &approvals[0];
    assert_eq!(first.audience, DOMAIN);
    assert_eq!(first.application, Some(rp_application(DOMAIN).application));
    assert_eq!(
        first.claim_types,
        vec!["email".to_string(), "display_name".to_string()]
    );
    assert_eq!(first.issued_at, at);
    assert_eq!(first.expires_at, at + Duration::days(30));
    let second = &approvals[1];
    assert_eq!(second.audience, "other.example");
    assert_eq!(second.application, None);
    assert!(second.claim_types.is_empty());
}

#[test]
fn owner_revokes_only_own_approvals_and_revoke_is_idempotent() {
    let env = setup();
    let alice = create_user(&env.pool, &DataMap::new());
    let bob = create_user(&env.pool, &DataMap::new());
    let alice_key = api_key_for(&env.pool, &alice.id);
    let alice_approval = save_app_approval(&env.pool, &alice);
    let bob_approval = save_app_approval(&env.pool, &bob);

    // Bob's approval is not Alice's to revoke. The answer is the same as for
    // an id that does not exist, and for an id that is not a UUID.
    let foreign = revoke_own(&env.pool, &alice_key, &bob_approval);
    assert_ne!(foreign.0, 0);
    let unknown = revoke_own(&env.pool, &alice_key, &uuid::Uuid::now_v7().to_string());
    let garbage = revoke_own(&env.pool, &alice_key, "not-a-uuid");
    assert_eq!(
        (foreign.0, error_text(&foreign.1)),
        (unknown.0, error_text(&unknown.1))
    );
    assert_eq!(
        (foreign.0, error_text(&foreign.1)),
        (garbage.0, error_text(&garbage.1))
    );
    assert!(env
        .pool
        .find_active_consent_grant(&bob.id, DOMAIN, Some(&rp_application(DOMAIN).application))
        .unwrap()
        .is_some());

    // An empty id is a bad request.
    let (status, _) = revoke_own(&env.pool, &alice_key, "");
    assert_ne!(status, 0);

    let (status, body) = revoke_own(&env.pool, &alice_key, &alice_approval);
    assert_eq!(status, 0, "{}", error_text(&body));
    let first = revoked_at(&body);
    assert!(list_own(&env.pool, &alice_key).is_empty());
    assert!(env
        .pool
        .find_active_consent_grant(&alice.id, DOMAIN, Some(&rp_application(DOMAIN).application))
        .unwrap()
        .is_none());
    assert!(!env
        .pool
        .has_active_consent_grant_for_audience(&alice.id, DOMAIN)
        .unwrap());

    // A second revoke returns the first revocation time.
    let (status, body) = revoke_own(&env.pool, &alice_key, &alice_approval);
    assert_eq!(status, 0, "{}", error_text(&body));
    assert_eq!(revoked_at(&body), first);
}

#[test]
fn an_expired_approval_can_be_revoked() {
    let env = setup();
    let alice = create_user(&env.pool, &DataMap::new());
    let alice_key = api_key_for(&env.pool, &alice.id);
    let expired = create_consent_grant(
        &env.pool,
        &DataMap::from([
            ("user_id".into(), json!(&alice.id)),
            ("audience".into(), json!(DOMAIN)),
            ("application".into(), Value::Null),
            ("issued_at".into(), time_value(now() - Duration::days(40))),
            ("expires_at".into(), time_value(now() - Duration::days(10))),
        ]),
    )
    .id;
    let (status, body) = revoke_own(&env.pool, &alice_key, &expired);
    assert_eq!(status, 0, "{}", error_text(&body));
}

#[test]
fn a_new_consent_after_a_revoke_is_a_new_approval() {
    let env = setup();
    let alice = create_user(&env.pool, &DataMap::new());
    let alice_key = api_key_for(&env.pool, &alice.id);
    let old = save_app_approval(&env.pool, &alice);
    let (status, body) = revoke_own(&env.pool, &alice_key, &old);
    assert_eq!(status, 0, "{}", error_text(&body));

    let new = save_app_approval(&env.pool, &alice);
    assert_ne!(new, old);
    let approvals = list_own(&env.pool, &alice_key);
    assert_eq!(approvals.len(), 1);
    assert_eq!(approvals[0].approval_id, new);
    // The new consent replaced the revoked row, so the old id is gone.
    let (status, _) = revoke_own(&env.pool, &alice_key, &old);
    assert_ne!(status, 0);
}

/// The active saved approval of `user` for the application of
/// [`rp_application`], if any.
fn stored_app_approval(pool: &DbPool, user: &User) -> Option<ConsentGrantRow> {
    pool.find_active_consent_grant(&user.id, DOMAIN, Some(&rp_application(DOMAIN).application))
        .unwrap()
}

/// A sign-in that uses the saved approval renews it in place with
/// `renew_consent_grant`. A revocation made while that sign-in runs must
/// stay: the renewal must not write over it or bring it back.
#[test]
fn a_renewal_does_not_write_over_a_revoked_or_expired_approval() {
    let env = setup();
    let alice = create_user(&env.pool, &DataMap::new());
    let alice_key = api_key_for(&env.pool, &alice.id);
    // `read`: the signed grant that the sign-in read. Every row of this test
    // stores `b"grant"` until its renewal writes `b"renewed"`, so each call
    // gives the stored bytes and only the other guards can stop the write.
    let renew = |pool: &DbPool, user: &User, id: &str, read: &[u8]| {
        pool.renew_consent_grant(
            id,
            &user.id,
            &[],
            &[],
            b"renewed",
            None,
            now(),
            now() + Duration::days(60),
            read,
        )
        .unwrap()
    };

    // No approval: nothing to renew, and no approval appears.
    assert!(!renew(
        &env.pool,
        &alice,
        &uuid::Uuid::now_v7().to_string(),
        b"grant"
    ));
    assert!(!renew(&env.pool, &alice, "not-a-uuid", b"grant"));
    assert!(list_own(&env.pool, &alice_key).is_empty());

    // A valid approval is renewed in place: the same id, a new expiry and a
    // new signed grant.
    let first = save_app_approval(&env.pool, &alice);
    let before = stored_app_approval(&env.pool, &alice).unwrap();
    assert!(renew(&env.pool, &alice, &first, b"grant"));
    let after = stored_app_approval(&env.pool, &alice).unwrap();
    assert_eq!(after.id, first);
    assert!(after.expires_at > before.expires_at);
    assert_eq!(after.signed_grant, b"renewed".to_vec());

    // The id of another account does not renew it.
    let mallory = create_user(&env.pool, &DataMap::new());
    assert!(!renew(&env.pool, &mallory, &first, b"renewed"));

    // Revoked: the renewal changes nothing and the revocation stays.
    let (status, body) = revoke_own(&env.pool, &alice_key, &first);
    assert_eq!(status, 0, "{}", error_text(&body));
    let revoked = revoked_at(&body);
    assert!(!renew(&env.pool, &alice, &first, b"renewed"));
    assert!(list_own(&env.pool, &alice_key).is_empty());
    assert!(stored_app_approval(&env.pool, &alice).is_none());
    // The revoked row is still there: a second revoke gives the same time.
    let (status, body) = revoke_own(&env.pool, &alice_key, &first);
    assert_eq!(status, 0, "{}", error_text(&body));
    assert_eq!(revoked_at(&body), revoked);

    // Expired: the renewal does not bring it back.
    let bob = create_user(&env.pool, &DataMap::new());
    let expired = create_consent_grant(
        &env.pool,
        &DataMap::from([
            ("user_id".into(), json!(&bob.id)),
            ("audience".into(), json!(DOMAIN)),
            ("issued_at".into(), time_value(now() - Duration::days(40))),
            ("expires_at".into(), time_value(now() - Duration::days(1))),
        ]),
    )
    .id;
    assert!(!renew(&env.pool, &bob, &expired, b"grant"));
    assert!(stored_app_approval(&env.pool, &bob).is_none());
}

fn strings(claims: &[&str]) -> Vec<String> {
    claims.iter().map(|c| c.to_string()).collect()
}

/// The saved approval of `user` for the application of [`rp_application`].
fn app_key(user: &User) -> ApprovalKey<'_> {
    static APPLICATION: std::sync::LazyLock<ApplicationRef> =
        std::sync::LazyLock::new(|| rp_application(DOMAIN).application);
    ApprovalKey {
        user_id: &user.id,
        audience: DOMAIN,
        application: Some(&APPLICATION),
    }
}

/// The compare-and-swap database write: only the signature and the times,
/// and only when the stored signed grant is the one that was read.
#[test]
fn the_signature_renewal_is_a_compare_and_swap_that_keeps_the_lists() {
    let env = setup();
    let user = create_user(&env.pool, &DataMap::new());
    let id = create_consent_grant(
        &env.pool,
        &DataMap::from([
            ("user_id".into(), json!(&user.id)),
            ("audience".into(), json!(DOMAIN)),
            ("claim_types".into(), json!(["email"])),
        ]),
    )
    .id;
    let swap = |bytes: &[u8], expected: &[u8]| {
        env.pool
            .renew_consent_grant_signature(
                &id,
                &user.id,
                bytes,
                now(),
                now() + Duration::days(60),
                expected,
            )
            .unwrap()
    };
    // Other bytes than the stored ones: nothing changes.
    assert!(!swap(b"new", b"not-the-stored-bytes"));
    let stored = stored_app_approval(&env.pool, &user).unwrap();
    assert_eq!(stored.signed_grant, b"grant".to_vec());
    // The stored bytes: only the signature and the times change.
    assert!(swap(b"new", b"grant"));
    let stored = stored_app_approval(&env.pool, &user).unwrap();
    assert_eq!(stored.id, id);
    assert_eq!(stored.signed_grant, b"new".to_vec());
    assert_eq!(stored.claim_types, strings(&["email"]));
    assert_eq!(stored.requested_types, strings(&["email"]));
    assert!(stored.expires_at > now() + Duration::days(59));
}

/// A `KeepStored` renewal whose write misses because another renewal of the
/// same approval came between its read and its write. The test reads the
/// row, applies the other change, then gives the stale row to `renew_read`.
#[test]
fn a_keep_stored_renewal_after_another_renewal_of_the_same_approval() {
    let env = setup();
    let user = create_user(&env.pool, &DataMap::new());
    let key = app_key(&user);
    let both = strings(&["email", "nickname"]);
    let email = strings(&["email"]);
    let narrow_to_email = || {
        approval_renewal::renew(
            &env.pool,
            key,
            &stored_app_approval(&env.pool, &user).unwrap().id,
            Renewal::FromRequest {
                authorized: &email,
                requested: &email,
                offered: None,
                read: &ReadApproval::of(&stored_app_approval(&env.pool, &user).unwrap()),
            },
            &email,
        )
        .unwrap()
    };
    let fresh = |user: &User| {
        create_consent_grant(
            &env.pool,
            &DataMap::from([
                ("user_id".into(), json!(user.id)),
                ("audience".into(), json!(DOMAIN)),
                ("claim_types".into(), json!(["email", "nickname"])),
            ]),
        )
        .id
    };

    // (a) Another KeepStored renewal: success, no failure, lists stay.
    let id = fresh(&user);
    let stale = stored_app_approval(&env.pool, &user).unwrap();
    approval_renewal::renew(&env.pool, key, &id, Renewal::KeepStored, &both).unwrap();
    let extended = stored_app_approval(&env.pool, &user).unwrap();
    assert_ne!(extended.signed_grant, stale.signed_grant);
    // Move the times of the extended row back by less than the tolerance,
    // with its bytes kept. A second write would set them to now again, so
    // they prove that no write occurs.
    let tolerance = Duration::seconds(approval_renewal::EXPIRY_TOLERANCE_SECONDS);
    let (old_issued, old_expires) = (
        extended.issued_at - tolerance / 2,
        extended.expires_at - tolerance / 2,
    );
    assert!(env
        .pool
        .renew_consent_grant_signature(
            &id,
            &user.id,
            &extended.signed_grant,
            old_issued,
            old_expires,
            &extended.signed_grant,
        )
        .unwrap());
    assert_eq!(
        approval_renewal::renew_read(&env.pool, key, &stale, Renewal::KeepStored, &both),
        Ok(())
    );
    let stored = stored_app_approval(&env.pool, &user).unwrap();
    assert_eq!(stored.id, id);
    assert_eq!(stored.claim_types, both);
    assert_eq!(
        stored.signed_grant, extended.signed_grant,
        "no second write"
    );
    assert_eq!(
        (stored.issued_at, stored.expires_at),
        (old_issued, old_expires),
        "no second write"
    );

    // (b) A narrowing that drops a released claim: lost.
    let id = fresh(&user);
    let stale = stored_app_approval(&env.pool, &user).unwrap();
    narrow_to_email();
    assert_eq!(
        approval_renewal::renew_read(&env.pool, key, &stale, Renewal::KeepStored, &both),
        Err(RenewalError::Lost)
    );
    let stored = stored_app_approval(&env.pool, &user).unwrap();
    assert_eq!(stored.id, id);
    assert_eq!(stored.claim_types, email, "the narrowing stays");

    // (c) A narrowing that keeps every released claim: success, and the
    // lists stay narrowed (also `requested_types`, which only it changed).
    let id = fresh(&user);
    let stale = stored_app_approval(&env.pool, &user).unwrap();
    narrow_to_email();
    assert_eq!(
        approval_renewal::renew_read(&env.pool, key, &stale, Renewal::KeepStored, &email),
        Ok(())
    );
    let stored = stored_app_approval(&env.pool, &user).unwrap();
    assert_eq!(stored.id, id);
    assert_eq!(stored.claim_types, email);
    assert_eq!(stored.requested_types, email);

    // (d) Revoked in between: lost, and the revoke stays.
    let id = fresh(&user);
    let stale = stored_app_approval(&env.pool, &user).unwrap();
    env.pool
        .revoke_consent_grant_for_user(&user.id, &id, now())
        .unwrap()
        .expect("revoked");
    assert_eq!(
        approval_renewal::renew_read(&env.pool, key, &stale, Renewal::KeepStored, &both),
        Err(RenewalError::Lost)
    );
    assert!(stored_app_approval(&env.pool, &user).is_none());
}

/// A `KeepStored` renewal whose write misses because the startup re-sign
/// (`signature_upgrade`) wrote a new signature after the read. The re-sign
/// keeps the old expiry, so the renewal must try again and extend it.
#[test]
fn a_keep_stored_renewal_after_the_startup_re_sign_still_extends_the_expiry() {
    let env = setup();
    let user = create_user(&env.pool, &DataMap::new());
    let key = app_key(&user);
    let email = strings(&["email"]);
    let old_expires = now() + Duration::days(2);
    let id = create_consent_grant(
        &env.pool,
        &DataMap::from([
            ("user_id".into(), json!(user.id)),
            ("audience".into(), json!(DOMAIN)),
            ("claim_types".into(), json!(email)),
            ("issued_at".into(), time_value(now() - Duration::days(28))),
            ("expires_at".into(), time_value(old_expires)),
        ]),
    )
    .id;
    let stale = stored_app_approval(&env.pool, &user).unwrap();
    // The re-sign: new bytes, the times stay.
    assert!(env
        .pool
        .update_consent_grant_signature(&id, b"re-signed", &stale.signed_grant)
        .unwrap());

    assert_eq!(
        approval_renewal::renew_read(&env.pool, key, &stale, Renewal::KeepStored, &email),
        Ok(())
    );
    let stored = stored_app_approval(&env.pool, &user).unwrap();
    assert_eq!(stored.id, id);
    assert_eq!(stored.claim_types, email);
    assert_ne!(stored.signed_grant, b"re-signed".to_vec(), "signed again");
    assert!(
        stored.expires_at > now() + Duration::days(29),
        "the retry extended the expiry"
    );
}

/// A narrowing in place (the same id) during a silent browser sign-in that
/// asks for claims. The sign-in read the approval before the narrowing; its
/// renewal must not write the wider lists back. The sign-in fails, and the
/// narrowed approval stays as it is.
#[rocket::async_test]
async fn a_narrowing_in_place_during_a_silent_browser_sign_in_with_claims_ends_it() {
    let env = setup();
    let _ = common::data_factory::create_domain_encryption_key(&env.pool, &env.domain_key);
    let (net, rpc) = foreign_rp_net(&env);
    let (client, user) = signed_in_browser_with(&env, net).await;
    give_claims(&env.pool, &user, &["email", "nickname"]);
    let approval = save_foreign_approval(&env.pool, &user, &["email", "nickname"]);

    // While finalize fetches the keys of the relying party, a second silent
    // sign-in narrows the approval in place to `email`.
    let pool = env.pool.clone();
    let user_id = user.id.clone();
    let approval_id = approval.clone();
    let email = strings(&["email"]);
    let (issued, expires) = (now() - Duration::days(1), now() + Duration::days(20));
    // The first fetch is the request check, the second is finalize.
    rpc.arm(1, move || {
        assert!(pool
            .renew_consent_grant(
                &approval_id,
                &user_id,
                &email,
                &email,
                b"narrowed",
                None,
                issued,
                expires,
                b"grant",
            )
            .unwrap());
    });
    let request = signed_request_to(
        &env,
        FOREIGN_RP,
        "narrow-in-place-1",
        &["email", "nickname"],
    );
    let status = complete(&client, &request, true).await;
    assert!(rpc.hook_ran());

    assert_ne!(status, RpcStatus::Ok, "the sign-in fails");
    let stored = foreign_approval(&env.pool, &user).expect("the narrowed approval");
    assert_eq!(stored.id, approval);
    assert_eq!(stored.claim_types, strings(&["email"]));
    assert_eq!(stored.requested_types, strings(&["email"]));
    assert_eq!(stored.signed_grant, b"narrowed".to_vec(), "not written");
    assert_eq!((stored.issued_at, stored.expires_at), (issued, expires));
}

/// The check before the nonce burns. A narrowing in place during a silent
/// browser sign-in with claims makes finalize refuse before it records the
/// nonce, so the login request can be used again: after the approval is
/// restored, the same signed request signs in.
#[rocket::async_test]
async fn a_narrowing_during_a_silent_sign_in_leaves_the_login_request_usable() {
    let env = setup();
    let _ = common::data_factory::create_domain_encryption_key(&env.pool, &env.domain_key);
    let (net, rpc) = foreign_rp_net(&env);
    let (client, user) = signed_in_browser_with(&env, net).await;
    give_claims(&env.pool, &user, &["email", "nickname"]);
    let approval = save_foreign_approval(&env.pool, &user, &["email", "nickname"]);

    let pool = env.pool.clone();
    let user_id = user.id.clone();
    let approval_id = approval.clone();
    let email = strings(&["email"]);
    // The first fetch is the request check, the second is finalize.
    rpc.arm(1, move || {
        assert!(pool
            .renew_consent_grant(
                &approval_id,
                &user_id,
                &email,
                &email,
                b"narrowed",
                None,
                now(),
                now() + Duration::days(20),
                b"grant",
            )
            .unwrap());
    });
    let request = signed_request_to(&env, FOREIGN_RP, "narrow-reuse-1", &["email", "nickname"]);
    assert_ne!(complete(&client, &request, true).await, RpcStatus::Ok);
    assert!(rpc.hook_ran());
    assert_eq!(
        foreign_approval(&env.pool, &user).unwrap().signed_grant,
        b"narrowed".to_vec(),
        "not written"
    );

    // Restore the wider lists. The nonce did not burn, so the same request
    // signs in now.
    let both = strings(&["email", "nickname"]);
    assert!(env
        .pool
        .renew_consent_grant(
            &approval,
            &user.id,
            &both,
            &both,
            b"restored",
            None,
            now(),
            now() + Duration::days(20),
            b"narrowed",
        )
        .unwrap());
    assert_eq!(complete(&client, &request, true).await, RpcStatus::Ok);
    let stored = foreign_approval(&env.pool, &user).unwrap();
    assert_eq!(stored.id, approval);
    assert_eq!(stored.claim_types, both);
}

/// Overlapping silent sign-ins that use one approval with the same lists
/// all succeed: no `Lost`. Each sign-in reads the approval before any of
/// them renews it, then each runs the check and the renewal in turn. Every
/// write after the first misses its compare-and-swap, finds no narrowing,
/// and tries again. The test pool has one connection and the steps run
/// one after the other, so this proves the interleavings, not the locking
/// of the database.
#[test]
fn overlapping_same_list_renewals_all_succeed() {
    let env = setup();
    let user = create_user(&env.pool, &DataMap::new());
    let key = app_key(&user);
    let both = strings(&["email", "nickname"]);
    let fresh = || {
        create_consent_grant(
            &env.pool,
            &DataMap::from([
                ("user_id".into(), json!(user.id)),
                ("audience".into(), json!(DOMAIN)),
                ("claim_types".into(), json!(both)),
            ]),
        )
        .id
    };
    fn same_lists<'a>(both: &'a [String], read: &'a ReadApproval) -> Renewal<'a> {
        Renewal::FromRequest {
            authorized: both,
            requested: both,
            offered: None,
            read,
        }
    }
    let assert_lists = |id: &str| {
        let stored = stored_app_approval(&env.pool, &user).unwrap();
        assert_eq!(stored.id, id);
        assert_eq!(stored.claim_types, both);
        assert_eq!(stored.requested_types, both);
    };

    // 2 and 8 `FromRequest` sign-ins.
    for count in [2, 8] {
        let id = fresh();
        let reads: Vec<ReadApproval> = (0..count)
            .map(|_| ReadApproval::of(&stored_app_approval(&env.pool, &user).unwrap()))
            .collect();
        for (n, read) in reads.iter().enumerate() {
            let renewal = same_lists(&both, read);
            assert_eq!(
                approval_renewal::check(&env.pool, key, &id, renewal, &both),
                Ok(()),
                "check {n} of {count}"
            );
            assert_eq!(
                approval_renewal::renew(&env.pool, key, &id, renewal, &both),
                Ok(()),
                "renewal {n} of {count}"
            );
        }
        assert_lists(&id);
    }

    // `KeepStored` first, then `FromRequest`.
    let id = fresh();
    let stale = stored_app_approval(&env.pool, &user).unwrap();
    let read = ReadApproval::of(&stale);
    assert_eq!(
        approval_renewal::renew_read(&env.pool, key, &stale, Renewal::KeepStored, &both),
        Ok(())
    );
    assert_eq!(
        approval_renewal::check(&env.pool, key, &id, same_lists(&both, &read), &both),
        Ok(())
    );
    assert_eq!(
        approval_renewal::renew(&env.pool, key, &id, same_lists(&both, &read), &both),
        Ok(())
    );
    assert_lists(&id);

    // `FromRequest` first, then `KeepStored`.
    let id = fresh();
    let stale = stored_app_approval(&env.pool, &user).unwrap();
    let read = ReadApproval::of(&stale);
    assert_eq!(
        approval_renewal::renew(&env.pool, key, &id, same_lists(&both, &read), &both),
        Ok(())
    );
    assert_eq!(
        approval_renewal::check(&env.pool, key, &id, Renewal::KeepStored, &both),
        Ok(())
    );
    assert_eq!(
        approval_renewal::renew_read(&env.pool, key, &stale, Renewal::KeepStored, &both),
        Ok(())
    );
    assert_lists(&id);
}

/// A `FromRequest` renewal whose write misses because the approval changed
/// after the read, but still lists every authorized claim: the renewal
/// tries again against the bytes it reads now, and records the lists of
/// the request.
#[test]
fn a_from_request_renewal_retries_when_the_approval_still_covers() {
    let env = setup();
    let user = create_user(&env.pool, &DataMap::new());
    let key = app_key(&user);
    let email = strings(&["email"]);
    let id = create_consent_grant(
        &env.pool,
        &DataMap::from([
            ("user_id".into(), json!(user.id)),
            ("audience".into(), json!(DOMAIN)),
            ("claim_types".into(), json!(["email", "nickname"])),
        ]),
    )
    .id;
    let read = ReadApproval::of(&stored_app_approval(&env.pool, &user).unwrap());
    // Another renewal came first and kept the lists.
    assert!(env
        .pool
        .update_consent_grant_signature(&id, b"other-renewal", &read.signed_grant)
        .unwrap());

    assert_eq!(
        approval_renewal::renew(
            &env.pool,
            key,
            &id,
            Renewal::FromRequest {
                authorized: &email,
                requested: &email,
                offered: None,
                read: &read,
            },
            &email,
        ),
        Ok(())
    );
    let stored = stored_app_approval(&env.pool, &user).unwrap();
    assert_eq!(stored.id, id);
    assert_eq!(stored.claim_types, email);
    assert_eq!(stored.requested_types, email);
    assert_ne!(stored.signed_grant, b"other-renewal".to_vec());
}

/// A `FromRequest` renewal whose write misses because another sign-in
/// narrowed the approval in place after the read: lost, and the narrowed
/// approval stays as it is. The renewal does not write the wider lists back.
#[test]
fn a_from_request_renewal_does_not_undo_a_narrowing() {
    let env = setup();
    let user = create_user(&env.pool, &DataMap::new());
    let key = app_key(&user);
    let both = strings(&["email", "nickname"]);
    let email = strings(&["email"]);
    let id = create_consent_grant(
        &env.pool,
        &DataMap::from([
            ("user_id".into(), json!(user.id)),
            ("audience".into(), json!(DOMAIN)),
            ("claim_types".into(), json!(both)),
        ]),
    )
    .id;
    let read = ReadApproval::of(&stored_app_approval(&env.pool, &user).unwrap());
    // The second sign-in narrows the approval in place.
    approval_renewal::renew(
        &env.pool,
        key,
        &id,
        Renewal::FromRequest {
            authorized: &email,
            requested: &email,
            offered: None,
            read: &read,
        },
        &email,
    )
    .unwrap();
    let narrowed = stored_app_approval(&env.pool, &user).unwrap();

    assert_eq!(
        approval_renewal::renew(
            &env.pool,
            key,
            &id,
            Renewal::FromRequest {
                authorized: &both,
                requested: &both,
                offered: None,
                read: &read,
            },
            &both,
        ),
        Err(RenewalError::Lost)
    );
    let stored = stored_app_approval(&env.pool, &user).unwrap();
    assert_eq!(stored.id, id);
    assert_eq!(stored.claim_types, email, "the narrowing stays");
    assert_eq!(stored.signed_grant, narrowed.signed_grant);
    assert_eq!(stored.expires_at, narrowed.expires_at);
}

/// An approval of `claims` for the application of `user`, and the approval
/// as a sign-in read it. Then another renewal writes a new signature, so the
/// first write of a renewal that uses the read misses.
fn approval_read_then_changed(env: &Env, user: &User, claims: &[&str]) -> (String, ReadApproval) {
    let id = create_consent_grant(
        &env.pool,
        &DataMap::from([
            ("user_id".into(), json!(user.id)),
            ("audience".into(), json!(DOMAIN)),
            ("claim_types".into(), json!(claims)),
        ]),
    )
    .id;
    let read = ReadApproval::of(&stored_app_approval(&env.pool, user).unwrap());
    assert!(env
        .pool
        .update_consent_grant_signature(&id, b"other-renewal", &read.signed_grant)
        .unwrap());
    (id, read)
}

/// Write `bytes` as the signature of the approval of `user`, over the
/// signature that is stored now. The lists and times stay.
fn write_other_signature(env: &Env, user: &User, id: &str, bytes: &[u8]) {
    let stored = stored_app_approval(&env.pool, user).unwrap();
    assert!(env
        .pool
        .update_consent_grant_signature(id, bytes, &stored.signed_grant)
        .unwrap());
}

/// Three overlapping sign-ins with the same lists: a `FromRequest` renewal
/// misses, reads the approval again, and a different renewal writes before
/// the retry. Nothing narrowed the approval, so the renewal reads again and
/// writes.
#[test]
fn a_from_request_renewal_retries_after_a_write_between_its_read_and_its_retry() {
    let env = setup();
    let user = create_user(&env.pool, &DataMap::new());
    let email = strings(&["email"]);
    let (id, read) = approval_read_then_changed(&env, &user, &["email", "nickname"]);
    let current = stored_app_approval(&env.pool, &user).unwrap();
    let mut calls = 0;
    let result = approval_renewal::renew_read_with_retry_hook(
        &env.pool,
        app_key(&user),
        &current,
        Renewal::FromRequest {
            authorized: &email,
            requested: &email,
            offered: None,
            read: &read,
        },
        &email,
        &mut || {
            calls += 1;
            if calls == 1 {
                write_other_signature(&env, &user, &id, b"third-renewal");
            }
        },
    );
    assert_eq!(result, Ok(()));
    assert_eq!(calls, 2, "one retry missed, the next one wrote");
    let stored = stored_app_approval(&env.pool, &user).unwrap();
    assert_eq!(stored.id, id);
    assert_eq!(stored.claim_types, email);
    assert_eq!(stored.requested_types, email);
    assert_ne!(stored.signed_grant, b"third-renewal".to_vec());
}

/// A narrowing that lands between the read after a miss and the retry
/// write: the retry misses, the next read finds the narrowing, and the
/// renewal is lost. The narrowed approval stays as it is.
#[test]
fn a_narrowing_between_the_read_and_the_retry_still_ends_the_renewal() {
    let env = setup();
    let user = create_user(&env.pool, &DataMap::new());
    let key = app_key(&user);
    let both = strings(&["email", "nickname"]);
    let email = strings(&["email"]);
    let (id, read) = approval_read_then_changed(&env, &user, &["email", "nickname"]);
    let current = stored_app_approval(&env.pool, &user).unwrap();
    let mut narrowed = None;
    let result = approval_renewal::renew_read_with_retry_hook(
        &env.pool,
        key,
        &current,
        Renewal::FromRequest {
            authorized: &both,
            requested: &both,
            offered: None,
            read: &read,
        },
        &both,
        &mut || {
            if narrowed.is_some() {
                return;
            }
            // Another sign-in narrows the approval in place to `email`.
            let now_read = ReadApproval::of(&stored_app_approval(&env.pool, &user).unwrap());
            approval_renewal::renew(
                &env.pool,
                key,
                &id,
                Renewal::FromRequest {
                    authorized: &email,
                    requested: &email,
                    offered: None,
                    read: &now_read,
                },
                &email,
            )
            .unwrap();
            narrowed = stored_app_approval(&env.pool, &user);
        },
    );
    assert_eq!(result, Err(RenewalError::Lost));
    let narrowed = narrowed.expect("the hook ran");
    let stored = stored_app_approval(&env.pool, &user).unwrap();
    assert_eq!(stored.id, id);
    assert_eq!(stored.claim_types, email, "the narrowing stays");
    assert_eq!(stored.requested_types, email);
    assert_eq!(stored.signed_grant, narrowed.signed_grant, "not written");
    assert_eq!(stored.expires_at, narrowed.expires_at);
}

/// Writes that keep landing before each retry: the renewal stops after
/// [`approval_renewal::MAX_RENEWAL_ATTEMPTS`] writes and is lost. It does
/// not loop without end.
#[test]
fn a_from_request_renewal_stops_after_the_attempt_limit() {
    let env = setup();
    let user = create_user(&env.pool, &DataMap::new());
    let email = strings(&["email"]);
    let (id, read) = approval_read_then_changed(&env, &user, &["email"]);
    let current = stored_app_approval(&env.pool, &user).unwrap();
    let mut calls = 0;
    let result = approval_renewal::renew_read_with_retry_hook(
        &env.pool,
        app_key(&user),
        &current,
        Renewal::FromRequest {
            authorized: &email,
            requested: &email,
            offered: None,
            read: &read,
        },
        &email,
        &mut || {
            calls += 1;
            write_other_signature(&env, &user, &id, format!("renewal-{calls}").as_bytes());
        },
    );
    assert_eq!(
        approval_renewal::MAX_RENEWAL_ATTEMPTS,
        4,
        "docs/claim-policy-and-consent.md and docs/UPGRADING.md state 4 writes; \
         change them with the limit"
    );
    assert_eq!(result, Err(RenewalError::Lost));
    assert_eq!(calls, approval_renewal::MAX_RENEWAL_ATTEMPTS - 1);
    let stored = stored_app_approval(&env.pool, &user).unwrap();
    assert_eq!(stored.signed_grant, format!("renewal-{calls}").into_bytes());
}

/// A `KeepStored` renewal after two re-signs that keep the expiry (one
/// before its first write, one between its read and its retry): it reads
/// again, writes, and extends the expiry. With writes that keep landing, it
/// stops after [`approval_renewal::MAX_RENEWAL_ATTEMPTS`] writes.
#[test]
fn a_keep_stored_renewal_retries_within_the_attempt_limit() {
    let env = setup();
    let email = strings(&["email"]);
    for keep_landing in [false, true] {
        let user = create_user(&env.pool, &DataMap::new());
        let key = app_key(&user);
        let id = create_consent_grant(
            &env.pool,
            &DataMap::from([
                ("user_id".into(), json!(user.id)),
                ("audience".into(), json!(DOMAIN)),
                ("claim_types".into(), json!(email)),
                ("issued_at".into(), time_value(now() - Duration::days(28))),
                ("expires_at".into(), time_value(now() + Duration::days(2))),
            ]),
        )
        .id;
        let stale = stored_app_approval(&env.pool, &user).unwrap();
        assert_eq!(stale.id, id);
        write_other_signature(&env, &user, &id, b"re-signed");
        let mut calls = 0;
        let result = approval_renewal::renew_read_with_retry_hook(
            &env.pool,
            key,
            &stale,
            Renewal::KeepStored,
            &email,
            &mut || {
                calls += 1;
                if keep_landing || calls == 1 {
                    write_other_signature(&env, &user, &id, format!("re-sign-{calls}").as_bytes());
                }
            },
        );
        let stored = stored_app_approval(&env.pool, &user).unwrap();
        if keep_landing {
            assert_eq!(result, Err(RenewalError::Lost));
            assert_eq!(calls, approval_renewal::MAX_RENEWAL_ATTEMPTS - 1);
            assert!(stored.expires_at < now() + Duration::days(3));
        } else {
            assert_eq!(result, Ok(()));
            assert_eq!(calls, 2);
            assert!(
                stored.expires_at > now() + Duration::days(29),
                "the retry extended the expiry"
            );
        }
    }
}

/// A renewal changes only the approval it names. Two live approvals of one
/// account for other audiences, and one of another account, keep their
/// lists, signatures and times.
#[test]
fn a_renewal_changes_only_the_named_approval() {
    let env = setup();
    let alice = create_user(&env.pool, &DataMap::new());
    let bob = create_user(&env.pool, &DataMap::new());
    let make = |user: &User, audience: &str, signed: &str| {
        create_consent_grant(
            &env.pool,
            &DataMap::from([
                ("user_id".into(), json!(user.id)),
                ("audience".into(), json!(audience)),
                ("application".into(), Value::Null),
                ("claim_types".into(), json!(["email"])),
                ("signed_grant".into(), json!(signed)),
                ("issued_at".into(), time_value(now() - Duration::days(5))),
                ("expires_at".into(), time_value(now() + Duration::days(5))),
            ]),
        )
    };
    let snapshot = |row: &ConsentGrantRow| {
        let stored = env
            .pool
            .find_active_consent_grant(&row.user_id, &row.audience, None)
            .unwrap()
            .expect("still active");
        (
            stored.id,
            stored.claim_types,
            stored.requested_types,
            stored.signed_grant,
            stored.issued_at,
            stored.expires_at,
        )
    };

    // Every row stores the same signed-grant bytes, so the compare-and-swap
    // alone cannot keep the other rows apart: only the id filter can. Each
    // round makes the rows again (new ids, the same keys).
    let rows = || {
        (
            make(&alice, "one.example", "same"),
            [
                make(&alice, "two.example", "same"),
                make(&alice, "three.example", "same"),
                make(&bob, "one.example", "same"),
            ],
        )
    };

    let (target, others) = rows();
    let before: Vec<_> = others.iter().map(snapshot).collect();
    let both = strings(&["email", "nickname"]);
    assert!(env
        .pool
        .renew_consent_grant(
            &target.id,
            &alice.id,
            &both,
            &both,
            b"renewed",
            None,
            now(),
            now() + Duration::days(60),
            b"same",
        )
        .unwrap());
    assert_eq!(snapshot(&target).3, b"renewed".to_vec());
    let after: Vec<_> = others.iter().map(snapshot).collect();
    assert_eq!(
        after, before,
        "renew_consent_grant changed another approval"
    );

    let (target, others) = rows();
    let before: Vec<_> = others.iter().map(snapshot).collect();
    assert!(env
        .pool
        .renew_consent_grant_signature(
            &target.id,
            &alice.id,
            b"signature-renewed",
            now(),
            now() + Duration::days(60),
            b"same",
        )
        .unwrap());
    assert_eq!(snapshot(&target).3, b"signature-renewed".to_vec());
    let after: Vec<_> = others.iter().map(snapshot).collect();
    assert_eq!(
        after, before,
        "renew_consent_grant_signature changed another approval"
    );
}

/// A `KeepStored` renewal writes only the signature and the times: stored
/// `requested_types` that differ from the approved claims stay as they are.
#[test]
fn a_keep_stored_renewal_leaves_the_requested_claims_as_they_are() {
    let env = setup();
    let user = create_user(&env.pool, &DataMap::new());
    let id = create_consent_grant(
        &env.pool,
        &DataMap::from([
            ("user_id".into(), json!(user.id)),
            ("audience".into(), json!(DOMAIN)),
            ("claim_types".into(), json!(["email"])),
            ("requested_types".into(), json!(["email", "nickname"])),
            ("offered_claims".into(), json!("offered")),
        ]),
    )
    .id;
    approval_renewal::renew(
        &env.pool,
        app_key(&user),
        &id,
        Renewal::KeepStored,
        &strings(&["email"]),
    )
    .unwrap();
    let stored = stored_app_approval(&env.pool, &user).unwrap();
    assert_eq!(stored.id, id);
    assert_ne!(stored.signed_grant, b"grant".to_vec(), "signed again");
    assert_eq!(stored.claim_types, strings(&["email"]));
    assert_eq!(stored.requested_types, strings(&["email", "nickname"]));
    assert_eq!(stored.offered_claims, Some(b"offered".to_vec()));
    // A KeepStored renewal never releases a claim the approval does not list.
    assert_eq!(
        approval_renewal::renew(
            &env.pool,
            app_key(&user),
            &id,
            Renewal::KeepStored,
            &strings(&["email", "nickname"]),
        ),
        Err(RenewalError::Lost)
    );
}

// ---------------------------------------------------------------------------
// Audit records of revokes
// ---------------------------------------------------------------------------

/// The saved-approval revoke records with `subject`.
fn revoke_records(pool: &DbPool, subject: &str) -> Vec<linkkeys::db::models::AuditEntry> {
    pool.list_audit(1000)
        .unwrap()
        .into_iter()
        .filter(|e| {
            e.event == linkkeys::services::saved_approvals::AUDIT_SAVED_APPROVAL_REVOKED
                && e.subject.as_deref() == Some(subject)
        })
        .collect()
}

/// Assert that the one record of the revoke of `approval_id` names `actor`.
fn assert_revoke_record(
    records: &[linkkeys::db::models::AuditEntry],
    actor: &str,
    approval_id: &str,
) {
    let prefix = format!("approval_id={approval_id} ");
    let matching: Vec<_> = records
        .iter()
        .filter(|r| r.detail.as_deref().is_some_and(|d| d.starts_with(&prefix)))
        .collect();
    assert_eq!(matching.len(), 1, "one record for one revoke");
    let record = matching[0];
    assert_eq!(record.actor.as_deref(), Some(actor));
    assert_eq!(
        record.detail.as_deref(),
        Some(
            format!("approval_id={approval_id} audience={DOMAIN} application_id=test-app").as_str()
        )
    );
}

#[test]
fn each_revoke_that_changes_an_approval_writes_one_audit_record() {
    use linkkeys::services::saved_approvals as svc;
    let env = setup();
    let admin = env
        .pool
        .create_admin_account("audit-admin", "Admin", "fakehash")
        .unwrap();
    let admin_key = api_key_for(&env.pool, &admin.id);
    let user = create_user(&env.pool, &DataMap::new());
    let user_key = api_key_for(&env.pool, &user.id);
    let other = create_user(&env.pool, &DataMap::new());
    let other_key = api_key_for(&env.pool, &other.id);

    // A refused request writes nothing: an unknown id, and the approval of
    // another account.
    let approval = save_app_approval(&env.pool, &user);
    let (status, _) = revoke_own(&env.pool, &user_key, &uuid::Uuid::now_v7().to_string());
    assert_ne!(status, 0);
    let (status, _) = revoke_own(&env.pool, &other_key, &approval);
    assert_ne!(status, 0);
    assert!(revoke_records(&env.pool, &user.id).is_empty());
    assert!(revoke_records(&env.pool, &other.id).is_empty());

    // The account itself.
    let (status, body) = revoke_own(&env.pool, &user_key, &approval);
    assert_eq!(status, 0, "{}", error_text(&body));
    let records = revoke_records(&env.pool, &user.id);
    assert_eq!(records.len(), 1);
    assert_revoke_record(&records, &user.id, &approval);

    // An administrator.
    let approval = save_app_approval(&env.pool, &user);
    let (status, body) = call(
        "Admin",
        "revoke-user-saved-approval",
        codec::encode_revoke_user_saved_approval_request(&RevokeUserSavedApprovalRequest {
            user_id: user.id.clone(),
            approval_id: approval.clone(),
        })
        .unwrap(),
        &admin_key,
        &env.pool,
    );
    assert_eq!(status, 0, "{}", error_text(&body));
    let records = revoke_records(&env.pool, &user.id);
    assert_eq!(records.len(), 2);
    assert_revoke_record(&records, &admin.id, &approval);

    // The local command (`user revoke-approval-local` calls this function).
    let approval = save_app_approval(&env.pool, &user);
    svc::local_revoke_user_saved_approval(
        &env.pool,
        RevokeUserSavedApprovalRequest {
            user_id: user.id.clone(),
            approval_id: approval.clone(),
        },
        now(),
    )
    .unwrap();
    let records = revoke_records(&env.pool, &user.id);
    assert_eq!(records.len(), 3);
    assert_revoke_record(&records, "local-cli", &approval);

    // A repeat revoke changes nothing, so it writes nothing: the record does
    // not name a second caller for a change that it did not make.
    let first = env
        .pool
        .revoke_consent_grant_for_user(&user.id, &approval, now())
        .unwrap()
        .expect("revoked");
    assert!(!first.revoked_now);
    let (status, body) = revoke_own(&env.pool, &user_key, &approval);
    assert_eq!(status, 0, "{}", error_text(&body));
    assert_eq!(revoked_at(&body), first.revoked_at);
    assert!(svc::local_revoke_user_saved_approval(
        &env.pool,
        RevokeUserSavedApprovalRequest {
            user_id: user.id.clone(),
            approval_id: approval.clone(),
        },
        now(),
    )
    .is_ok());
    assert_eq!(revoke_records(&env.pool, &user.id).len(), 3);

    // A refused local request writes nothing.
    assert!(svc::local_revoke_user_saved_approval(
        &env.pool,
        RevokeUserSavedApprovalRequest {
            user_id: user.id.clone(),
            approval_id: uuid::Uuid::now_v7().to_string(),
        },
        now(),
    )
    .is_err());
    assert_eq!(revoke_records(&env.pool, &user.id).len(), 3);
}

#[test]
fn a_purge_deletes_every_approval_of_the_account() {
    let env = setup();
    let user = create_user(&env.pool, &DataMap::new());
    let other = create_user(&env.pool, &DataMap::new());
    save_app_approval(&env.pool, &user);
    let revoked = create_consent_grant(
        &env.pool,
        &DataMap::from([
            ("user_id".into(), json!(&user.id)),
            ("audience".into(), json!("revoked.example")),
            ("application".into(), Value::Null),
        ]),
    )
    .id;
    env.pool
        .revoke_consent_grant_for_user(&user.id, &revoked, now())
        .unwrap();
    save_app_approval(&env.pool, &other);

    let summary = env
        .pool
        .purge_user_tombstone(&user.id, Some("test"))
        .unwrap();
    assert_eq!(summary.consent_grants_deleted, 2, "revoked rows too");
    assert!(env
        .pool
        .list_active_consent_grants_for_user(&user.id, now())
        .unwrap()
        .is_empty());
    assert_eq!(
        env.pool
            .list_active_consent_grants_for_user(&other.id, now())
            .unwrap()
            .len(),
        1
    );
}

// ---------------------------------------------------------------------------
// Administrator
// ---------------------------------------------------------------------------

#[test]
fn administrator_lists_and_revokes_approvals_of_a_user() {
    let env = setup();
    let admin = env
        .pool
        .create_admin_account("approval-admin", "Admin", "fakehash")
        .unwrap();
    let admin_key = api_key_for(&env.pool, &admin.id);
    let plain = create_user(&env.pool, &DataMap::new());
    let plain_key = api_key_for(&env.pool, &plain.id);
    let user = create_user(&env.pool, &DataMap::new());
    let other = create_user(&env.pool, &DataMap::new());
    let approval = save_app_approval(&env.pool, &user);
    let other_approval = save_app_approval(&env.pool, &other);

    let list = |key: &str, user_id: &str| {
        call(
            "Admin",
            "list-user-saved-approvals",
            codec::encode_list_user_saved_approvals_request(&ListUserSavedApprovalsRequest {
                user_id: user_id.to_string(),
            })
            .unwrap(),
            key,
            &env.pool,
        )
    };
    let revoke = |key: &str, user_id: &str, approval_id: &str| {
        call(
            "Admin",
            "revoke-user-saved-approval",
            codec::encode_revoke_user_saved_approval_request(&RevokeUserSavedApprovalRequest {
                user_id: user_id.to_string(),
                approval_id: approval_id.to_string(),
            })
            .unwrap(),
            key,
            &env.pool,
        )
    };

    // A caller without the relation is refused for both operations.
    let (status, _) = list(&plain_key, &user.id);
    assert_eq!(status, FORBIDDEN, "list needs manage_users");
    let (status, _) = revoke(&plain_key, &user.id, &approval);
    assert_eq!(status, FORBIDDEN, "revoke needs admin");
    assert!(env
        .pool
        .find_active_consent_grant(&user.id, DOMAIN, Some(&rp_application(DOMAIN).application))
        .unwrap()
        .is_some());

    let (status, body) = list(&admin_key, &user.id);
    assert_eq!(status, 0, "{}", error_text(&body));
    let ListSavedApprovalsResponse { approvals } =
        codec::decode_list_saved_approvals_response(&body).unwrap();
    assert_eq!(approvals.len(), 1);
    assert_eq!(approvals[0].approval_id, approval);

    // An unknown user is refused.
    let (status, _) = list(&admin_key, &uuid::Uuid::now_v7().to_string());
    assert_ne!(status, 0);

    // The approval of another user is not found under this user.
    let (status, _) = revoke(&admin_key, &user.id, &other_approval);
    assert_ne!(status, 0);
    assert!(env
        .pool
        .find_active_consent_grant(&other.id, DOMAIN, Some(&rp_application(DOMAIN).application))
        .unwrap()
        .is_some());

    let (status, body) = revoke(&admin_key, &user.id, &approval);
    assert_eq!(status, 0, "{}", error_text(&body));
    let first = revoked_at(&body);
    let (status, body) = revoke(&admin_key, &user.id, &approval);
    assert_eq!(status, 0, "{}", error_text(&body));
    assert_eq!(revoked_at(&body), first);

    let (status, body) = list(&admin_key, &user.id);
    assert_eq!(status, 0, "{}", error_text(&body));
    assert!(codec::decode_list_saved_approvals_response(&body)
        .unwrap()
        .approvals
        .is_empty());
}

#[test]
fn the_service_functions_match_the_dispatch() {
    use linkkeys::services::saved_approvals as svc;
    let env = setup();
    let user = create_user(&env.pool, &DataMap::new());
    let approval = save_app_approval(&env.pool, &user);
    let at = liblinkkeys::timestamp::now_whole_milliseconds();

    let listed = svc::admin_list_user_saved_approvals(
        &env.pool,
        ListUserSavedApprovalsRequest {
            user_id: user.id.clone(),
        },
        at,
    )
    .unwrap();
    assert_eq!(
        listed,
        svc::list_saved_approvals(&env.pool, &user, at).unwrap()
    );
    assert_eq!(listed.approvals[0].approval_id, approval);

    let err = svc::revoke_saved_approval(&env.pool, &user, "", at).unwrap_err();
    assert_eq!(err.code, 400);
    let err = svc::revoke_saved_approval(&env.pool, &user, "nope", at).unwrap_err();
    assert_eq!(err.code, 404);

    let revoked = svc::admin_revoke_user_saved_approval(
        &env.pool,
        &user,
        RevokeUserSavedApprovalRequest {
            user_id: user.id.clone(),
            approval_id: approval.clone(),
        },
        at,
    )
    .unwrap();
    assert_eq!(revoked.revoked_at, at);
}

// ---------------------------------------------------------------------------
// Device sign-in after a revoke
// ---------------------------------------------------------------------------

struct Device {
    public_key: Vec<u8>,
    private_key: Vec<u8>,
}

impl Device {
    fn new() -> Self {
        let (public_key, private_key) = crypto::generate_keypair(SigningAlgorithm::MlDsa65);
        Self {
            public_key,
            private_key,
        }
    }

    fn key_id(&self) -> String {
        dev::device_key_id(KeyAlgorithm::MlDsa65, &self.public_key)
    }

    fn enroll_request(&self, token: &str, at: OffsetDateTime) -> EnrollDeviceRequest {
        let request = DeviceEnrollmentRequest {
            subject_domain: DOMAIN.to_string(),
            algorithm: KeyAlgorithm::MlDsa65,
            public_key: self.public_key.clone(),
            protection: DeviceKeyProtection::Software,
            token_digest: dev::token_digest(token).to_vec(),
            requested_at: at,
        };
        EnrollDeviceRequest {
            signed_request: dev::sign_enrollment_request(&request, &self.private_key).unwrap(),
            token: token.to_string(),
        }
    }

    fn proof(&self, enrollment: &SignedDeviceEnrollment, body: &[u8]) -> SignedDeviceProof {
        let record = codec::decode_device_enrollment(&enrollment.enrollment).unwrap();
        let at = now();
        let proof = DeviceProof {
            subject_user_id: record.subject_user_id,
            subject_domain: record.subject_domain,
            device_key_id: record.device_key_id,
            audience: DOMAIN.to_string(),
            challenge: dev::device_operation_challenge(device_svc::OP_AUTHORIZE, body).to_vec(),
            issued_at: at,
            expires_at: at + Duration::seconds(60),
        };
        dev::sign_device_proof(&proof, enrollment.clone(), &self.private_key).unwrap()
    }
}

fn enrolled(pool: &DbPool, user: &User) -> (Device, SignedDeviceEnrollment) {
    let at = now();
    let device = Device::new();
    let token = device_svc::create_enrollment_token(
        pool,
        user,
        CreateDeviceEnrollmentTokenRequest { label: None },
        at,
    )
    .expect("token issued")
    .token;
    let response =
        device_svc::enroll(pool, device.enroll_request(&token, at), at).expect("enrolled");
    (device, response.enrollment)
}

/// A login request of [`rp_application`] that asks for no claims.
fn signed_request(env: &Env, nonce: &str) -> String {
    signed_request_for(env, nonce, &[])
}

/// A login request of [`rp_application`] that requires `claims` (none: the
/// request has no claim request).
fn signed_request_for(env: &Env, nonce: &str, claims: &[&str]) -> String {
    signed_request_to(env, DOMAIN, nonce, claims)
}

/// A login request of the application of [`rp_application_of`] `rp`, signed
/// with the domain key of this domain (see [`HookedRpc`]).
fn signed_request_to(env: &Env, rp: &str, nonce: &str, claims: &[&str]) -> String {
    let sk =
        crypto::decrypt_private_key(&env.domain_key.private_key_encrypted, PASSPHRASE).unwrap();
    let claim_request = (!claims.is_empty()).then(|| ClaimRequest {
        required: claims
            .iter()
            .map(|claim_type| RequestedClaim {
                claim_type: claim_type.to_string(),
                datatype: ClaimValueType::Text,
                verified_by: None,
            })
            .collect(),
        optional: Vec::new(),
    });
    let mut request = build_auth_request(
        rp,
        &format!("https://{rp}/cb"),
        nonce,
        &env.domain_key.id,
        claim_request,
        None,
        rp_application(rp),
    );
    request.relying_party_claims = None;
    let signed =
        sign_auth_request(&request, &env.domain_key.id, SigningAlgorithm::MlDsa65, &sk).unwrap();
    liblinkkeys::encoding::signed_auth_request_to_url_param(&signed).unwrap()
}

fn device_authorize(
    env: &Env,
    device: &Device,
    enrollment: &SignedDeviceEnrollment,
    nonce: &str,
) -> Reply {
    device_authorize_request(env, device, enrollment, signed_request(env, nonce))
}

fn device_authorize_request(
    env: &Env,
    device: &Device,
    enrollment: &SignedDeviceEnrollment,
    signed_request: String,
) -> Reply {
    device_authorize_with_net(
        env,
        device,
        enrollment,
        signed_request,
        &common::net::offline_net(),
    )
}

fn device_authorize_with_net(
    env: &Env,
    device: &Device,
    enrollment: &SignedDeviceEnrollment,
    signed_request: String,
    net: &linkkeys::net::Net,
) -> Reply {
    let request = DeviceAuthorizeRequest {
        proof: device.proof(enrollment, signed_request.as_bytes()),
        signed_request,
    };
    let ready = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let outbound = linkkeys::tcp::OutboundCtx {
        net,
        rt: runtime.handle(),
    };
    reply_of(&linkkeys::tcp::dispatch_web_envelope(
        &envelope(
            "Device",
            "authorize",
            codec::encode_device_authorize_request(&request).unwrap(),
            None,
        ),
        &ready,
        &env.pool,
        None,
        "test-peer",
        &outbound,
    ))
}

fn assert_device_signed_in(reply: &Reply) {
    assert_eq!(reply.status, 0, "{}", error_text(&reply.payload));
    assert_eq!(
        reply.variant.as_deref(),
        Some("DeviceAuthorizeResponse"),
        "the device sign-in is refused: {:?}",
        codec::decode_device_authorize_refusal(&reply.payload).map(|r| (r.code, r.message))
    );
}

fn device_refusal_code(reply: &Reply) -> DeviceAuthorizeRefusalCode {
    assert_eq!(reply.status, 0, "{}", error_text(&reply.payload));
    assert_eq!(reply.variant.as_deref(), Some("DeviceAuthorizeRefusal"));
    codec::decode_device_authorize_refusal(&reply.payload)
        .unwrap()
        .code
}

#[test]
fn a_revoked_approval_makes_device_authorize_ask_for_consent() {
    let env = setup();
    let _ = common::data_factory::create_domain_encryption_key(&env.pool, &env.domain_key);
    let user = create_user(&env.pool, &DataMap::new());
    let key = api_key_for(&env.pool, &user.id);
    let (device, enrollment) = enrolled(&env.pool, &user);
    // A recent browser sign-in, so the device is in its renewal period.
    env.pool
        .record_user_authentication(&user.id, now() - Duration::hours(1), &["password"])
        .unwrap();
    let approval = save_app_approval(&env.pool, &user);

    // The list is read before the device sign-in renews the approval.
    let listed = list_own(&env.pool, &key);
    assert_eq!(ids(&listed), vec![approval.clone()]);
    let expiry_before = stored_app_approval(&env.pool, &user).unwrap().expires_at;

    assert_device_signed_in(&device_authorize(&env, &device, &enrollment, "dev-1"));

    // The renewal kept the id, so the id from the earlier list revokes it.
    let renewed = stored_app_approval(&env.pool, &user).unwrap();
    assert_eq!(renewed.id, approval);
    assert!(renewed.expires_at > expiry_before, "the sign-in renewed it");
    let (status, body) = revoke_own(&env.pool, &key, &listed[0].approval_id);
    assert_eq!(status, 0, "{}", error_text(&body));

    assert_eq!(
        device_refusal_code(&device_authorize(&env, &device, &enrollment, "dev-2")),
        DeviceAuthorizeRefusalCode::ConsentRequired
    );
    // The refusal does not make an approval, and the device stays enrolled.
    assert!(list_own(&env.pool, &key).is_empty());
    assert_eq!(
        env.pool
            .find_device_enrollment(&device.key_id())
            .unwrap()
            .expect("enrollment row")
            .revoked_at,
        None
    );

    // A new consent (a browser sign-in) makes the device work again.
    save_app_approval(&env.pool, &user);
    assert_device_signed_in(&device_authorize(&env, &device, &enrollment, "dev-3"));
}

// ---------------------------------------------------------------------------
// Browser sign-in after a revoke (same-origin `/csil/v1/rpc`)
// ---------------------------------------------------------------------------

async fn rpc(client: &Client, service: &str, op: &str, payload: Vec<u8>) -> RpcResponse {
    let response = client
        .post("/csil/v1/rpc")
        .header(ContentType::new("application", "cbor"))
        .header(Header::new("Host", DOMAIN))
        .header(Header::new("Origin", format!("https://{DOMAIN}")))
        .body(envelope(service, op, payload, None))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    RpcResponse::decode(&response.into_bytes().await.expect("RPC response body"))
        .expect("decode RPC response")
}

async fn inspect_already_consented(client: &Client, signed_request: &str) -> Option<bool> {
    let response = rpc(
        client,
        "BrowserAuthorization",
        "inspect",
        liblinkkeys::generated::encode_browser_authorization_inspect_request(
            &BrowserAuthorizationInspectRequest {
                signed_request: signed_request.to_string(),
            },
        )
        .unwrap(),
    )
    .await;
    assert_eq!(response.status, RpcStatus::Ok, "{:?}", response.error);
    liblinkkeys::generated::decode_browser_authorization_inspect_response(&response.payload)
        .unwrap()
        .already_consented
}

async fn complete(client: &Client, signed_request: &str, use_standing_grant: bool) -> RpcStatus {
    rpc(
        client,
        "BrowserAuthorization",
        "complete",
        liblinkkeys::generated::encode_browser_authorization_complete_request(
            &BrowserAuthorizationCompleteRequest {
                signed_request: signed_request.to_string(),
                authorized_claims: Vec::new(),
                claim_types_to_set: Vec::new(),
                claim_values_to_set: Vec::new(),
                use_standing_grant: use_standing_grant.then_some(true),
            },
        )
        .unwrap(),
    )
    .await
    .status
}

async fn browser_list(client: &Client) -> Vec<SavedApproval> {
    let response = rpc(
        client,
        "Account",
        "list-saved-approvals",
        codec::encode_empty_request(&EmptyRequest {}).unwrap(),
    )
    .await;
    assert_eq!(response.status, RpcStatus::Ok, "{:?}", response.error);
    codec::decode_list_saved_approvals_response(&response.payload)
        .unwrap()
        .approvals
}

/// A web server on the test pool and a browser client that signed in to it
/// with a password, as the user `approver`.
async fn signed_in_browser(env: &Env) -> (Client, User) {
    signed_in_browser_with(env, common::net::offline_net()).await
}

/// [`signed_in_browser`] with the network seam `net`.
async fn signed_in_browser_with(env: &Env, net: linkkeys::net::Net) -> (Client, User) {
    env.pool.seed_default_policies().expect("seed policies");
    let _ = common::data_factory::create_domain_encryption_key(&env.pool, &env.domain_key);
    let mut overrides = DataMap::new();
    overrides.insert("username".to_string(), serde_json::json!("approver"));
    let user = create_user(&env.pool, &overrides);
    let hash = linkkeys::services::password::hash_for_storage(PASSWORD).unwrap();
    create_auth_credential(&env.pool, &user.id, "password", &hash);

    let config = rocket::Config {
        secret_key: rocket::config::SecretKey::derive_from(&[9u8; 64]),
        ..rocket::Config::debug_default()
    };
    let rocket = linkkeys::web::build_rocket(
        env.pool.clone(),
        std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true)),
        net,
        config,
    );
    let client = Client::tracked(rocket).await.expect("rocket client");

    let login = rpc(
        &client,
        "Session",
        "login-password",
        liblinkkeys::generated::encode_session_password_login_request(
            &SessionPasswordLoginRequest {
                username: format!("approver@{DOMAIN}"),
                password: PASSWORD.to_string(),
            },
        )
        .unwrap(),
    )
    .await;
    assert_eq!(login.status, RpcStatus::Ok, "{:?}", login.error);
    (client, user)
}

#[rocket::async_test]
async fn a_revoked_approval_makes_the_browser_show_consent_again() {
    let env = setup();
    let (client, _user) = signed_in_browser(&env).await;

    // First sign-in: the consent page shows. The answer is saved.
    let first = signed_request(&env, "browser-1");
    assert_eq!(inspect_already_consented(&client, &first).await, None);
    assert_eq!(complete(&client, &first, false).await, RpcStatus::Ok);
    let approvals = browser_list(&client).await;
    assert_eq!(approvals.len(), 1);
    let old_id = approvals[0].approval_id.clone();
    assert_eq!(
        approvals[0].application,
        Some(rp_application(DOMAIN).application)
    );

    // Next sign-in is silent.
    let second = signed_request(&env, "browser-2");
    assert_eq!(
        inspect_already_consented(&client, &second).await,
        Some(true)
    );

    // Revoke through the browser carrier.
    let response = rpc(
        &client,
        "Account",
        "revoke-saved-approval",
        codec::encode_revoke_saved_approval_request(&RevokeSavedApprovalRequest {
            approval_id: old_id.clone(),
        })
        .unwrap(),
    )
    .await;
    assert_eq!(response.status, RpcStatus::Ok, "{:?}", response.error);
    assert!(browser_list(&client).await.is_empty());

    // The consent page shows again, and the saved approval cannot be used.
    assert_eq!(inspect_already_consented(&client, &second).await, None);
    assert_ne!(complete(&client, &second, true).await, RpcStatus::Ok);

    // The browser session still works (a revoke does not end sessions), and
    // a new consent saves a new approval.
    let third = signed_request(&env, "browser-3");
    assert_eq!(complete(&client, &third, false).await, RpcStatus::Ok);
    let approvals = browser_list(&client).await;
    assert_eq!(approvals.len(), 1);
    assert_ne!(approvals[0].approval_id, old_id);
    let fourth = signed_request(&env, "browser-4");
    assert_eq!(
        inspect_already_consented(&client, &fourth).await,
        Some(true)
    );
}

// ---------------------------------------------------------------------------
// A sign-in from the saved approval keeps the approved claims and the id
// ---------------------------------------------------------------------------

/// Give `user` an active value for each claim type in `claim_types`.
fn give_claims(pool: &DbPool, user: &User, claim_types: &[&str]) {
    for claim_type in claim_types {
        pool.create_claim(
            &uuid::Uuid::now_v7().to_string(),
            &user.id,
            claim_type,
            b"a value",
            &[],
            None,
            liblinkkeys::timestamp::now_whole_milliseconds(),
        )
        .unwrap();
    }
}

/// Assert that the saved approval of `user` for the application is active,
/// has the id `id`, and has `claims` as its approved and requested claims.
fn assert_approval_unchanged(pool: &DbPool, user: &User, id: &str, claims: &[&str]) {
    let stored = stored_app_approval(pool, user).expect("an active saved approval");
    let claims: Vec<String> = claims.iter().map(|c| c.to_string()).collect();
    assert_eq!(stored.id, id, "a renewal keeps the id");
    assert_eq!(
        stored.claim_types, claims,
        "a renewal keeps the approved claims"
    );
    assert_eq!(
        stored.requested_types, claims,
        "a renewal keeps the requested claims"
    );
}

#[test]
fn a_device_sign_in_from_the_saved_approval_keeps_the_approved_claims() {
    let env = setup();
    let _ = common::data_factory::create_domain_encryption_key(&env.pool, &env.domain_key);
    let user = create_user(&env.pool, &DataMap::new());
    give_claims(&env.pool, &user, &["email", "nickname"]);
    let (device, enrollment) = enrolled(&env.pool, &user);
    // A recent browser sign-in, so each device sign-in renews the approval.
    env.pool
        .record_user_authentication(&user.id, now() - Duration::hours(1), &["password"])
        .unwrap();
    let approved = ["email", "nickname"];
    let approval = create_consent_grant(
        &env.pool,
        &DataMap::from([
            ("user_id".into(), json!(&user.id)),
            ("audience".into(), json!(DOMAIN)),
            ("claim_types".into(), json!(approved)),
        ]),
    )
    .id;
    let expiry = stored_app_approval(&env.pool, &user).unwrap().expires_at;

    // A sign-in that asks for no claims, then one that asks for a subset.
    for (nonce, claims) in [("keep-1", &[][..]), ("keep-2", &["email"][..])] {
        let reply = device_authorize_request(
            &env,
            &device,
            &enrollment,
            signed_request_for(&env, nonce, claims),
        );
        assert_device_signed_in(&reply);
        assert_approval_unchanged(&env.pool, &user, &approval, &approved);
    }
    assert!(stored_app_approval(&env.pool, &user).unwrap().expires_at > expiry);

    // A sign-in that asks for every approved claim needs no new consent.
    let reply = device_authorize_request(
        &env,
        &device,
        &enrollment,
        signed_request_for(&env, "keep-3", &approved),
    );
    assert_device_signed_in(&reply);
    assert_approval_unchanged(&env.pool, &user, &approval, &approved);
}

/// A browser sign-in from the saved approval keeps the id. With no claims
/// it keeps the approved claims; with claims it records the smaller set of
/// the request, so a dropped claim that comes back is new again.
#[rocket::async_test]
async fn a_browser_sign_in_from_the_saved_approval_keeps_the_id() {
    let env = setup();
    let (client, user) = signed_in_browser(&env).await;
    give_claims(&env.pool, &user, &["email", "nickname"]);
    let approved = ["email", "nickname"];
    let approval = create_consent_grant(
        &env.pool,
        &DataMap::from([
            ("user_id".into(), json!(&user.id)),
            ("audience".into(), json!(DOMAIN)),
            ("claim_types".into(), json!(approved)),
        ]),
    )
    .id;
    // The list is read before the sign-ins renew the approval.
    let listed = browser_list(&client).await;
    assert_eq!(ids(&listed), vec![approval.clone()]);
    let expiry = stored_app_approval(&env.pool, &user).unwrap().expires_at;

    // No claims: the approved claims stay.
    let request = signed_request_for(&env, "browser-keep-1", &[]);
    assert_eq!(complete(&client, &request, true).await, RpcStatus::Ok);
    assert_approval_unchanged(&env.pool, &user, &approval, &approved);
    assert!(stored_app_approval(&env.pool, &user).unwrap().expires_at > expiry);

    // All approved claims: silent, and nothing changes.
    let request = signed_request_for(&env, "browser-keep-2", &approved);
    assert_eq!(
        inspect_already_consented(&client, &request).await,
        Some(true)
    );
    assert_eq!(complete(&client, &request, true).await, RpcStatus::Ok);
    assert_approval_unchanged(&env.pool, &user, &approval, &approved);

    // A subset: the approval narrows to it, with the same id.
    let request = signed_request_for(&env, "browser-keep-3", &["email"]);
    assert_eq!(complete(&client, &request, true).await, RpcStatus::Ok);
    assert_approval_unchanged(&env.pool, &user, &approval, &["email"]);
    let narrowed = stored_app_approval(&env.pool, &user).unwrap();
    let signed = liblinkkeys::generated::decode_signed_consent_grant(&narrowed.signed_grant)
        .expect("a signed grant");
    let grant = liblinkkeys::generated::decode_consent_grant(&signed.grant).unwrap();
    assert_eq!(grant.grant_id, approval, "signed over the same id");
    assert_eq!(
        grant.claim_types,
        vec!["email".to_string()],
        "and the stored claims"
    );

    // The dropped claim is new again: the consent page shows.
    let request = signed_request_for(&env, "browser-keep-4", &approved);
    assert_eq!(inspect_already_consented(&client, &request).await, None);

    // The id from the list read before the renewals still revokes it.
    let response = rpc(
        &client,
        "Account",
        "revoke-saved-approval",
        codec::encode_revoke_saved_approval_request(&RevokeSavedApprovalRequest {
            approval_id: listed[0].approval_id.clone(),
        })
        .unwrap(),
    )
    .await;
    assert_eq!(response.status, RpcStatus::Ok, "{:?}", response.error);
    assert!(stored_app_approval(&env.pool, &user).is_none());
    let request = signed_request_for(&env, "browser-keep-5", &[]);
    assert_ne!(complete(&client, &request, true).await, RpcStatus::Ok);
}

#[rocket::async_test]
async fn a_consent_page_decision_over_an_active_approval_makes_a_new_id() {
    let env = setup();
    let (client, user) = signed_in_browser(&env).await;
    let old = save_app_approval(&env.pool, &user);

    let request = signed_request(&env, "decision-1");
    assert_eq!(complete(&client, &request, false).await, RpcStatus::Ok);
    let approvals = browser_list(&client).await;
    assert_eq!(approvals.len(), 1);
    assert_ne!(
        approvals[0].approval_id, old,
        "a decision makes a new approval"
    );
    assert_eq!(
        stored_app_approval(&env.pool, &user).unwrap().id,
        approvals[0].approval_id
    );
}

// ---------------------------------------------------------------------------
// Changes made while finalize waits for the keys of the relying party
// ---------------------------------------------------------------------------

/// A relying party in another domain, so finalize fetches its keys through
/// the network seam. It serves the keys of this domain (the same signing key
/// signs its login requests), so the trust checks pass.
const FOREIGN_RP: &str = "foreign-rp.test";

type Hook = Box<dyn FnOnce() + Send>;

/// A CSIL-RPC fake that serves `DomainKeys/get-domain-keys` of
/// [`FOREIGN_RP`]. After [`HookedRpc::arm`], it lets `skip` calls through and
/// runs the hook in the next call, before it answers. Finalize fetches the
/// keys before any database write, so the hook changes the database at the
/// moment a slow relying party would give.
struct HookedRpc {
    keys: Vec<u8>,
    armed: Mutex<Option<(usize, Hook)>>,
}

impl std::fmt::Debug for HookedRpc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HookedRpc")
    }
}

impl HookedRpc {
    fn arm(&self, skip: usize, hook: impl FnOnce() + Send + 'static) {
        *self.armed.lock().unwrap() = Some((skip, Box::new(hook)));
    }

    fn hook_ran(&self) -> bool {
        self.armed.lock().unwrap().is_none()
    }
}

#[rocket::async_trait]
impl linkkeys::net::DomainRpc for HookedRpc {
    async fn call(
        &self,
        _addr: &str,
        hostname: &str,
        _fingerprints: Vec<String>,
        _client_cert: Option<linkkeys_rpc_client::DomainIdentity>,
        service: &str,
        op: &str,
        _payload: Vec<u8>,
        _auth: Option<String>,
    ) -> Result<Vec<u8>, linkkeys::net::NetError> {
        if (hostname, service, op) != (FOREIGN_RP, "DomainKeys", "get-domain-keys") {
            return Err(linkkeys::net::NetError(format!(
                "unexpected call {hostname} {service}/{op}"
            )));
        }
        let hook = {
            let mut armed = self.armed.lock().unwrap();
            match armed.take() {
                Some((0, hook)) => Some(hook),
                Some((skip, hook)) => {
                    *armed = Some((skip - 1, hook));
                    None
                }
                None => None,
            }
        };
        if let Some(hook) = hook {
            hook();
        }
        Ok(self.keys.clone())
    }
}

/// A network seam for [`FOREIGN_RP`]. Call after the encryption key of this
/// domain exists.
fn foreign_rp_net(env: &Env) -> (linkkeys::net::Net, std::sync::Arc<HookedRpc>) {
    use liblinkkeys::generated::types::{DomainPublicKey, GetDomainKeysResponse};
    let keys: Vec<DomainPublicKey> = env
        .pool
        .list_active_domain_keys()
        .unwrap()
        .iter()
        .map(Into::into)
        .collect();
    let fingerprint = DomainPublicKey::from(&env.domain_key).fingerprint;
    let dns = common::net::StaticDns::new()
        .with(
            &liblinkkeys::dns::linkkeys_dns_name(FOREIGN_RP),
            &[&format!("v=lk1 fp={fingerprint}")],
        )
        .with(
            &liblinkkeys::dns::linkkeys_apis_dns_name(FOREIGN_RP),
            &[&format!("v=lk1 tcp={FOREIGN_RP}")],
        );
    let rpc = std::sync::Arc::new(HookedRpc {
        keys: liblinkkeys::generated::encode_get_domain_keys_response(&GetDomainKeysResponse {
            domain: FOREIGN_RP.to_string(),
            keys,
            recent_revocations_available: None,
            successions: None,
        })
        .unwrap(),
        armed: Mutex::new(None),
    });
    let net = linkkeys::net::Net {
        dns: std::sync::Arc::new(dns),
        http: std::sync::Arc::new(common::net::CannedHttp::new()),
        rpc: rpc.clone(),
    };
    (net, rpc)
}

/// The active saved approval of `user` for the application of
/// [`FOREIGN_RP`], if any.
fn foreign_approval(pool: &DbPool, user: &User) -> Option<ConsentGrantRow> {
    pool.find_active_consent_grant(
        &user.id,
        FOREIGN_RP,
        Some(&rp_application(FOREIGN_RP).application),
    )
    .unwrap()
}

/// Save an approval of `claims` for the application of [`FOREIGN_RP`].
fn save_foreign_approval(pool: &DbPool, user: &User, claims: &[&str]) -> String {
    create_consent_grant(
        pool,
        &DataMap::from([
            ("user_id".into(), json!(user.id)),
            ("audience".into(), json!(FOREIGN_RP)),
            ("claim_types".into(), json!(claims)),
        ]),
    )
    .id
}

#[rocket::async_test]
async fn a_narrower_decision_during_a_silent_browser_sign_in_ends_it() {
    let env = setup();
    let _ = common::data_factory::create_domain_encryption_key(&env.pool, &env.domain_key);
    let (net, rpc) = foreign_rp_net(&env);
    let (client, user) = signed_in_browser_with(&env, net).await;
    give_claims(&env.pool, &user, &["email", "nickname"]);
    save_foreign_approval(&env.pool, &user, &["email", "nickname"]);

    // While finalize fetches the keys of the relying party, the user makes a
    // narrower decision in another tab: no `nickname`.
    let pool = env.pool.clone();
    let user_for_hook = user.clone();
    let narrower = std::sync::Arc::new(Mutex::new(String::new()));
    let narrower_id = narrower.clone();
    // The first fetch is the request check, the second is finalize.
    rpc.arm(1, move || {
        *narrower_id.lock().unwrap() = save_foreign_approval(&pool, &user_for_hook, &["email"]);
    });
    let request = signed_request_to(&env, FOREIGN_RP, "narrower-1", &["email", "nickname"]);
    let status = complete(&client, &request, true).await;
    assert!(rpc.hook_ran());

    // The sign-in fails, so no assertion is issued. The new decision stays
    // as the user made it.
    assert_ne!(status, RpcStatus::Ok);
    let narrower = narrower.lock().unwrap().clone();
    let stored = foreign_approval(&env.pool, &user).expect("the new decision");
    assert_eq!(stored.id, narrower);
    assert_eq!(stored.claim_types, vec!["email".to_string()]);
    assert_eq!(stored.requested_types, vec!["email".to_string()]);
    assert_eq!(stored.signed_grant, b"grant".to_vec(), "not signed again");
}

/// A human account with a recent browser sign-in, an enrolled device, and
/// an approval with no claims for the application of [`FOREIGN_RP`].
fn device_user_for_foreign_rp(env: &Env) -> (User, Device, SignedDeviceEnrollment, String) {
    let user = create_user(&env.pool, &DataMap::new());
    let (device, enrollment) = enrolled(&env.pool, &user);
    env.pool
        .record_user_authentication(&user.id, now() - Duration::hours(1), &["password"])
        .unwrap();
    let approval = save_foreign_approval(&env.pool, &user, &[]);
    (user, device, enrollment, approval)
}

#[test]
fn a_revoke_during_a_device_sign_in_gives_consent_required() {
    let env = setup();
    let _ = common::data_factory::create_domain_encryption_key(&env.pool, &env.domain_key);
    let (net, rpc) = foreign_rp_net(&env);
    let (user, device, enrollment, approval) = device_user_for_foreign_rp(&env);

    let pool = env.pool.clone();
    let user_id = user.id.clone();
    let approval_id = approval.clone();
    rpc.arm(1, move || {
        pool.revoke_consent_grant_for_user(&user_id, &approval_id, now())
            .unwrap()
            .expect("revoked");
    });
    let reply = device_authorize_with_net(
        &env,
        &device,
        &enrollment,
        signed_request_to(&env, FOREIGN_RP, "revoke-mid-1", &[]),
        &net,
    );
    assert!(rpc.hook_ran());
    assert_eq!(
        device_refusal_code(&reply),
        DeviceAuthorizeRefusalCode::ConsentRequired
    );
    assert!(
        foreign_approval(&env.pool, &user).is_none(),
        "the revoke stays"
    );
}

/// The approval is narrowed in place (same id) during a device sign-in, so
/// it no longer lists a claim that the sign-in releases.
#[test]
fn a_narrowing_in_place_during_a_device_sign_in_gives_consent_required() {
    let env = setup();
    let _ = common::data_factory::create_domain_encryption_key(&env.pool, &env.domain_key);
    let (net, rpc) = foreign_rp_net(&env);
    let user = create_user(&env.pool, &DataMap::new());
    let (device, enrollment) = enrolled(&env.pool, &user);
    env.pool
        .record_user_authentication(&user.id, now() - Duration::hours(1), &["password"])
        .unwrap();
    give_claims(&env.pool, &user, &["email", "nickname"]);
    let approval = save_foreign_approval(&env.pool, &user, &["email", "nickname"]);

    let pool = env.pool.clone();
    let user_id = user.id.clone();
    let approval_id = approval.clone();
    let email = strings(&["email"]);
    let (issued, expires) = (now() - Duration::days(1), now() + Duration::days(20));
    rpc.arm(1, move || {
        assert!(pool
            .renew_consent_grant(
                &approval_id,
                &user_id,
                &email,
                &email,
                b"narrowed",
                None,
                issued,
                expires,
                b"grant",
            )
            .unwrap());
    });
    let reply = device_authorize_with_net(
        &env,
        &device,
        &enrollment,
        signed_request_to(&env, FOREIGN_RP, "narrow-mid-1", &["email", "nickname"]),
        &net,
    );
    assert!(rpc.hook_ran());
    assert_eq!(
        device_refusal_code(&reply),
        DeviceAuthorizeRefusalCode::ConsentRequired
    );
    let stored = foreign_approval(&env.pool, &user).expect("the narrowed approval");
    assert_eq!(stored.id, approval);
    assert_eq!(stored.claim_types, strings(&["email"]));
    assert_eq!(stored.requested_types, strings(&["email"]));
    assert_eq!(stored.signed_grant, b"narrowed".to_vec(), "not renewed");
    assert_eq!((stored.issued_at, stored.expires_at), (issued, expires));
}

#[test]
fn a_device_revoked_during_its_sign_in_is_refused() {
    let env = setup();
    let _ = common::data_factory::create_domain_encryption_key(&env.pool, &env.domain_key);
    let (net, rpc) = foreign_rp_net(&env);
    let (user, device, enrollment, approval) = device_user_for_foreign_rp(&env);
    let expiry = foreign_approval(&env.pool, &user).unwrap().expires_at;

    let pool = env.pool.clone();
    let hook_user = user.clone();
    let key_id = device.key_id();
    rpc.arm(1, move || {
        device_svc::revoke_device(
            &pool,
            &hook_user,
            &liblinkkeys::generated::types::RevokeDeviceRequest {
                device_key_id: key_id,
                compromised_since: None,
            },
            now(),
        )
        .expect("device revoked");
    });
    let reply = device_authorize_with_net(
        &env,
        &device,
        &enrollment,
        signed_request_to(&env, FOREIGN_RP, "device-mid-1", &[]),
        &net,
    );
    assert!(rpc.hook_ran());
    // The answer of a device that is not enrolled, not a typed refusal.
    assert_eq!(reply.status, FORBIDDEN, "{}", error_text(&reply.payload));
    assert_ne!(reply.variant.as_deref(), Some("DeviceAuthorizeResponse"));
    assert_ne!(reply.variant.as_deref(), Some("DeviceAuthorizeRefusal"));
    // Nothing was renewed.
    let stored = foreign_approval(&env.pool, &user).unwrap();
    assert_eq!(stored.id, approval);
    assert_eq!(stored.expires_at, expiry);
}

#[test]
fn a_device_sign_in_to_a_foreign_relying_party_works_without_a_change() {
    // The control for the two tests above: the same set-up signs in.
    let env = setup();
    let _ = common::data_factory::create_domain_encryption_key(&env.pool, &env.domain_key);
    let (net, _rpc) = foreign_rp_net(&env);
    let (user, device, enrollment, approval) = device_user_for_foreign_rp(&env);
    let reply = device_authorize_with_net(
        &env,
        &device,
        &enrollment,
        signed_request_to(&env, FOREIGN_RP, "control-1", &[]),
        &net,
    );
    assert_device_signed_in(&reply);
    assert_eq!(foreign_approval(&env.pool, &user).unwrap().id, approval);
}

#[test]
fn a_consent_page_decision_during_a_device_sign_in_gives_consent_required() {
    let env = setup();
    let _ = common::data_factory::create_domain_encryption_key(&env.pool, &env.domain_key);
    let (net, rpc) = foreign_rp_net(&env);
    let (user, device, enrollment, approval) = device_user_for_foreign_rp(&env);

    // While finalize fetches the keys, the person makes a new decision in a
    // browser: a new approval with a new id.
    let pool = env.pool.clone();
    let hook_user = user.clone();
    let decided = std::sync::Arc::new(Mutex::new(String::new()));
    let decided_id = decided.clone();
    rpc.arm(1, move || {
        *decided_id.lock().unwrap() = save_foreign_approval(&pool, &hook_user, &[]);
    });
    let reply = device_authorize_with_net(
        &env,
        &device,
        &enrollment,
        signed_request_to(&env, FOREIGN_RP, "decision-mid-1", &[]),
        &net,
    );
    assert!(rpc.hook_ran());
    assert_eq!(
        device_refusal_code(&reply),
        DeviceAuthorizeRefusalCode::ConsentRequired
    );
    let decided = decided.lock().unwrap().clone();
    assert_ne!(decided, approval);
    let stored = foreign_approval(&env.pool, &user).expect("the new decision");
    assert_eq!(stored.id, decided);
    assert_eq!(stored.signed_grant, b"grant".to_vec(), "not renewed");
}
