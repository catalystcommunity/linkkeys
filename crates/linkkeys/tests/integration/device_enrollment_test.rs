//! Device enrollment and device sign-in, server side: tokens, enrollment,
//! device-proof authentication, unenroll, the signed status, list and revoke
//! for the account and for administrators, and `Device/authorize`.
//!
//! The pure rules are tested in `liblinkkeys::device`. These tests check what
//! the server adds: stored state, single use, the live enrollment table,
//! account rules, replay refusal, and the dispatch surface. Each test runs in
//! its own rolled-back transaction (DataUtils pattern).

use crate::common;

use common::data_factory::{
    api_key_for, create_app_access_policy, create_consent_grant, create_domain_key, create_user,
    time_value, DataMap,
};
use common::device_factory::{create_device_enrollment, create_device_enrollment_token, rfc3339};
use liblinkkeys::auth_request::{build_auth_request, sign_auth_request};
use liblinkkeys::claims::DomainKeySet;
use liblinkkeys::crypto::{self, SigningAlgorithm};
use liblinkkeys::device as dev;
use liblinkkeys::generated::codec;
use liblinkkeys::generated::types::{
    AuthenticationRequirements, ClaimRequest, CreateDeviceEnrollmentTokenRequest,
    DeviceAuthorizeRequest, DeviceCreateEnrollmentTokenRequest, DeviceEnrollmentRequest,
    DeviceEnrollmentState, DeviceKeyProtection, DeviceProof, DeviceUnenrollRequest,
    DomainPublicKey, EnrollDeviceRequest, GetDeviceEnrollmentStatusRequest, KeyAlgorithm,
    ListUserDevicesRequest, RequestedClaim, RevokeDeviceRequest, RevokeUserDeviceRequest,
    SignedDeviceEnrollment, SignedDeviceProof,
};
use linkkeys::db::models::{DomainKey, User};
use linkkeys::db::DbPool;
use linkkeys::services::auth;
use linkkeys::services::device as svc;
use serde_json::json;
use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};
use time::{Duration, OffsetDateTime};

const DOMAIN: &str = "devices.test";
const PASSPHRASE: &[u8] = b"test-passphrase";

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

/// The warm domain signer is a process-wide cache, not keyed by pool. Each
/// test has its own rolled-back transaction with its own domain key, so the
/// tests that sign run one at a time and drop the cache first.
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
    // Many anonymous `Device` calls come from one test source.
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

fn home_keys(env: &Env) -> DomainKeySet {
    DomainKeySet {
        domain: DOMAIN.to_string(),
        keys: vec![DomainPublicKey::from(&env.domain_key)],
    }
}

/// A device key pair.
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

    fn proof(
        &self,
        enrollment: &SignedDeviceEnrollment,
        op: &str,
        body: &[u8],
        at: OffsetDateTime,
    ) -> SignedDeviceProof {
        let record = codec::decode_device_enrollment(&enrollment.enrollment).unwrap();
        let proof = DeviceProof {
            subject_user_id: record.subject_user_id,
            subject_domain: record.subject_domain,
            device_key_id: record.device_key_id,
            audience: DOMAIN.to_string(),
            challenge: dev::device_operation_challenge(op, body).to_vec(),
            issued_at: at,
            expires_at: at + Duration::seconds(60),
        };
        dev::sign_device_proof(&proof, enrollment.clone(), &self.private_key).unwrap()
    }
}

fn token_for(pool: &DbPool, user: &User, label: Option<&str>, at: OffsetDateTime) -> String {
    svc::create_enrollment_token(
        pool,
        user,
        CreateDeviceEnrollmentTokenRequest {
            label: label.map(str::to_string),
        },
        at,
    )
    .expect("token issued")
    .token
}

/// Enroll a new device for `user` through the service.
fn enrolled(pool: &DbPool, user: &User) -> (Device, SignedDeviceEnrollment) {
    let at = now();
    let device = Device::new();
    let token = token_for(pool, user, Some("laptop"), at);
    let response = svc::enroll(pool, device.enroll_request(&token, at), at).expect("enrolled");
    (device, response.enrollment)
}

/// `Account/revoke-device` through the service, with no
/// `compromised_since`: only the one device.
fn revoke_plain(
    pool: &DbPool,
    user: &User,
    device_key_id: &str,
    at: OffsetDateTime,
) -> Result<
    liblinkkeys::generated::types::RevokeDeviceResponse,
    liblinkkeys::generated::services::ServiceError,
> {
    svc::revoke_device(
        pool,
        user,
        &RevokeDeviceRequest {
            device_key_id: device_key_id.to_string(),
            compromised_since: None,
        },
        at,
    )
}

/// The transport status for a refusal (`Forbidden`).
const FORBIDDEN: i32 = 4;

/// A reply: the transport status, and the payload, or the error text when
/// the status is not 0.
struct Reply {
    status: i32,
    /// The output arm of a reply with more than one arm.
    variant: Option<String>,
    payload: Vec<u8>,
}

/// The typed refusal of `Device/authorize`, when the reply is one.
fn refusal_of(reply: &Reply) -> Option<liblinkkeys::generated::types::DeviceAuthorizeRefusal> {
    (reply.status == 0 && reply.variant.as_deref() == Some("DeviceAuthorizeRefusal"))
        .then(|| codec::decode_device_authorize_refusal(&reply.payload).unwrap())
}

/// The redirect URL of a `Device/authorize` reply that signed in.
fn signed_in(reply: &Reply) -> String {
    assert_eq!(reply.status, 0, "{}", error_text(&reply.payload));
    assert_eq!(
        reply.variant.as_deref(),
        Some("DeviceAuthorizeResponse"),
        "refused: {:?}",
        refusal_of(reply).map(|r| r.message)
    );
    codec::decode_device_authorize_response(&reply.payload)
        .unwrap()
        .redirect_url
}

fn reply_of(bytes: &[u8]) -> Reply {
    let response = csilgen_transport::rpc::RpcResponse::decode(bytes).expect("response decodes");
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
    let mut request = csilgen_transport::rpc::RpcRequest::new(service, op, payload);
    if let Some(auth) = auth {
        request = request.with_auth(auth);
    }
    request.encode().unwrap()
}

/// Dispatch with no outbound context, as the plain test carrier does.
fn call_authed(
    service: &str,
    op: &str,
    payload: Vec<u8>,
    auth: Option<&str>,
    pool: &DbPool,
    client_domain: Option<&str>,
) -> (i32, Vec<u8>) {
    let ready = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let reply = reply_of(&linkkeys::tcp::dispatch_envelope(
        &envelope(service, op, payload, auth),
        &ready,
        pool,
        client_domain,
    ));
    (reply.status, reply.payload)
}

/// Dispatch through the HTTPS carrier with an outbound context on `net`.
fn call_with_net(
    service: &str,
    op: &str,
    payload: Vec<u8>,
    auth: Option<&str>,
    pool: &DbPool,
    net: &linkkeys::net::Net,
) -> Reply {
    let ready = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let outbound = linkkeys::tcp::OutboundCtx {
        net,
        rt: runtime.handle(),
    };
    reply_of(&linkkeys::tcp::dispatch_web_envelope(
        &envelope(service, op, payload, auth),
        &ready,
        pool,
        None,
        "test-peer",
        &outbound,
    ))
}

fn device_call(pool: &DbPool, op: &str, payload: Vec<u8>) -> (i32, Vec<u8>) {
    call_authed("Device", op, payload, None, pool, None)
}

fn error_text(body: &[u8]) -> String {
    String::from_utf8_lossy(body).to_string()
}

// ---------------------------------------------------------------------------
// Tokens
// ---------------------------------------------------------------------------

#[test]
fn token_is_stored_as_digest_with_label_and_expiry() {
    let env = setup();
    let user = create_user(&env.pool, &DataMap::new());
    let at = now();
    let response = svc::create_enrollment_token(
        &env.pool,
        &user,
        CreateDeviceEnrollmentTokenRequest {
            label: Some("  Work laptop\u{202e}  ".to_string()),
        },
        at,
    )
    .unwrap();
    assert!(response.token.len() >= 43, "the token has 256 bits");
    assert_eq!(
        response.expires_at,
        at + Duration::seconds(svc::config().token_ttl_seconds)
    );
    let stored = env
        .pool
        .find_device_enrollment_token_by_hash(&dev::token_digest(&response.token))
        .unwrap()
        .expect("stored by digest");
    assert_eq!(stored.user_id, user.id);
    assert_eq!(stored.label.as_deref(), Some("Work laptop"));
    assert_eq!(stored.created_by_device_key_id, None);
    assert_ne!(stored.token_hash, response.token.as_bytes());
}

#[test]
fn token_label_is_bounded() {
    let env = setup();
    let user = create_user(&env.pool, &DataMap::new());
    let err = svc::create_enrollment_token(
        &env.pool,
        &user,
        CreateDeviceEnrollmentTokenRequest {
            label: Some("x".repeat(svc::MAX_LABEL_CHARS + 1)),
        },
        now(),
    )
    .unwrap_err();
    assert_eq!(err.code, 400);
}

#[test]
fn unused_tokens_are_limited_and_expired_ones_do_not_count() {
    let env = setup();
    let user = create_user(&env.pool, &DataMap::new());
    let past = now() - Duration::hours(1);
    // Expired tokens: made an hour ago with a short life.
    for _ in 0..svc::MAX_UNUSED_TOKENS_PER_ACCOUNT {
        token_for(&env.pool, &user, None, past);
    }
    let at = now();
    let mut tokens = Vec::new();
    for _ in 0..svc::MAX_UNUSED_TOKENS_PER_ACCOUNT {
        tokens.push(token_for(&env.pool, &user, None, at));
    }
    let err = svc::create_enrollment_token(
        &env.pool,
        &user,
        CreateDeviceEnrollmentTokenRequest { label: None },
        at,
    )
    .unwrap_err();
    assert_eq!(err.code, 429, "{}", err.message);

    // The expired tokens were removed, not only skipped.
    let old = env.pool.delete_stale_device_enrollment_tokens(at).unwrap();
    assert_eq!(old, 0, "issuing a token already removed the expired ones");

    // Another account has its own limit.
    let other = create_user(&env.pool, &DataMap::new());
    token_for(&env.pool, &other, None, at);

    // A used token frees a place.
    let device = Device::new();
    svc::enroll(&env.pool, device.enroll_request(&tokens[0], at), at).unwrap();
    token_for(&env.pool, &user, None, at);
}

#[test]
fn admin_and_application_accounts_cannot_make_tokens() {
    let env = setup();
    let admin = env
        .pool
        .create_admin_account("root-admin", "Root", "fakehash")
        .unwrap();
    let app = env
        .pool
        .create_account("app-account", "App", Some("the-app"))
        .unwrap();
    for user in [&admin, &app] {
        let err = svc::create_enrollment_token(
            &env.pool,
            user,
            CreateDeviceEnrollmentTokenRequest { label: None },
            now(),
        )
        .unwrap_err();
        assert_eq!(err.code, 403, "{}", err.message);
    }
}

// ---------------------------------------------------------------------------
// Enrollment
// ---------------------------------------------------------------------------

#[test]
fn enroll_happy_path_verifies_against_the_domain_keys_and_is_stored_verbatim() {
    let env = setup();
    let user = create_user(&env.pool, &DataMap::new());
    let at = now();
    let device = Device::new();
    let token = token_for(&env.pool, &user, Some("phone"), at);

    let payload = codec::encode_enroll_device_request(&device.enroll_request(&token, at)).unwrap();
    let (status, body) = device_call(&env.pool, "enroll", payload);
    assert_eq!(status, 0, "{}", error_text(&body));
    let response = codec::decode_enroll_device_response(&body).unwrap();

    let verified = dev::verify_device_enrollment(&response.enrollment, &home_keys(&env))
        .expect("the record verifies against the domain keys");
    assert_eq!(verified.subject_user_id(), user.id);
    assert_eq!(verified.subject_domain(), DOMAIN);
    assert_eq!(verified.device_key_id(), device.key_id());
    assert_eq!(verified.public_key(), device.public_key);
    assert!(!verified.evidence_verified());

    let row = env
        .pool
        .find_device_enrollment(&device.key_id())
        .unwrap()
        .expect("stored");
    assert_eq!(row.user_id, user.id);
    assert_eq!(row.label.as_deref(), Some("phone"));
    assert_eq!(row.algorithm, "ml_dsa_65");
    assert_eq!(row.public_key.len(), 1952, "an ML-DSA-65 public key");
    assert_eq!(row.public_key, device.public_key);
    assert_eq!(row.protection, "software");
    assert_eq!(
        row.signed_enrollment,
        codec::encode_signed_device_enrollment(&response.enrollment).unwrap()
    );
    // The label is shown to the account only. It is not in the signed record.
    let record = codec::decode_device_enrollment(&response.enrollment.enrollment).unwrap();
    assert!(!format!("{record:?}").contains("phone"));
}

#[test]
fn wrong_expired_and_used_tokens_get_one_answer() {
    let env = setup();
    let user = create_user(&env.pool, &DataMap::new());
    let at = now();

    let wrong = svc::enroll(
        &env.pool,
        Device::new().enroll_request("not-a-token", at),
        at,
    )
    .unwrap_err();

    let expired_token = token_for(&env.pool, &user, None, at - Duration::hours(1));
    let expired = svc::enroll(
        &env.pool,
        Device::new().enroll_request(&expired_token, at),
        at,
    )
    .unwrap_err();

    let used_token = token_for(&env.pool, &user, None, at);
    svc::enroll(&env.pool, Device::new().enroll_request(&used_token, at), at).unwrap();
    let used =
        svc::enroll(&env.pool, Device::new().enroll_request(&used_token, at), at).unwrap_err();

    let shape = |e: &liblinkkeys::generated::services::ServiceError| (e.code, e.message.clone());
    assert_eq!(wrong.code, 403);
    assert_eq!(shape(&wrong), shape(&expired));
    assert_eq!(shape(&wrong), shape(&used));
}

#[test]
fn a_token_is_single_use_under_concurrent_calls() {
    let env = setup();
    let user = create_user(&env.pool, &DataMap::new());
    let at = now();
    let token = token_for(&env.pool, &user, None, at);
    let requests: Vec<_> = (0..4)
        .map(|_| Device::new().enroll_request(&token, at))
        .collect();
    let results: Vec<_> = std::thread::scope(|scope| {
        let handles: Vec<_> = requests
            .into_iter()
            .map(|request| {
                let pool = env.pool.clone();
                scope.spawn(move || svc::enroll(&pool, request, at))
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert_eq!(
        env.pool
            .list_device_enrollments_for_user(&user.id)
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn a_device_key_enrolls_only_once_and_the_token_stays_usable() {
    let env = setup();
    let user = create_user(&env.pool, &DataMap::new());
    let at = now();
    let device = Device::new();
    let first = token_for(&env.pool, &user, None, at);
    svc::enroll(&env.pool, device.enroll_request(&first, at), at).unwrap();

    let second = token_for(&env.pool, &user, None, at);
    let err = svc::enroll(&env.pool, device.enroll_request(&second, at), at).unwrap_err();
    assert_eq!(err.code, 409, "{}", err.message);
    // The refused enrollment rolled back: the token is not used.
    let stored = env
        .pool
        .find_device_enrollment_token_by_hash(&dev::token_digest(&second))
        .unwrap()
        .unwrap();
    assert_eq!(stored.used_at, None);
    svc::enroll(&env.pool, Device::new().enroll_request(&second, at), at).unwrap();
}

#[test]
fn enroll_refuses_a_request_for_another_domain_or_token() {
    let env = setup();
    let user = create_user(&env.pool, &DataMap::new());
    let at = now();
    let token = token_for(&env.pool, &user, None, at);
    let device = Device::new();
    let mut request = device.enroll_request("some-other-token", at);
    request.token = token.clone();
    let err = svc::enroll(&env.pool, request, at).unwrap_err();
    assert_eq!(err.code, 400, "{}", err.message);

    let stale = device.enroll_request(&token, at - Duration::hours(2));
    let err = svc::enroll(&env.pool, stale, at).unwrap_err();
    assert_eq!(err.code, 400, "{}", err.message);
}

#[test]
fn a_deactivated_account_cannot_enroll_with_an_old_token() {
    let env = setup();
    let user = create_user(&env.pool, &DataMap::new());
    let at = now();
    let token = token_for(&env.pool, &user, None, at);
    env.pool.deactivate_user(&user.id).unwrap();
    let err = svc::enroll(&env.pool, Device::new().enroll_request(&token, at), at).unwrap_err();
    assert_eq!(err.code, 403);
}

// ---------------------------------------------------------------------------
// Device-proof authentication
// ---------------------------------------------------------------------------

#[test]
fn proof_auth_happy_path_sets_last_used() {
    let env = setup();
    let user = create_user(&env.pool, &DataMap::new());
    let (device, enrollment) = enrolled(&env.pool, &user);
    let at = now();
    let proof = device.proof(&enrollment, svc::OP_UNENROLL, &[], at);
    let auth = svc::authenticate_device(&env.pool, &proof, svc::OP_UNENROLL, &[], at).unwrap();
    assert_eq!(auth.user().id, user.id);
    assert_eq!(auth.device_key_id(), device.key_id());
    let row = env
        .pool
        .find_device_enrollment(&device.key_id())
        .unwrap()
        .unwrap();
    assert_eq!(row.last_used_at, Some(at));
}

#[test]
fn a_replayed_proof_is_refused() {
    let env = setup();
    let user = create_user(&env.pool, &DataMap::new());
    let (device, enrollment) = enrolled(&env.pool, &user);
    let at = now();
    let proof = device.proof(&enrollment, svc::OP_UNENROLL, &[], at);
    svc::authenticate_device(&env.pool, &proof, svc::OP_UNENROLL, &[], at).unwrap();
    let err = svc::authenticate_device(&env.pool, &proof, svc::OP_UNENROLL, &[], at).unwrap_err();
    assert_eq!(err.code, 403);
    assert!(err.message.contains("already used"), "{}", err.message);
}

#[test]
fn a_proof_for_another_operation_or_body_is_refused() {
    let env = setup();
    let user = create_user(&env.pool, &DataMap::new());
    let (device, enrollment) = enrolled(&env.pool, &user);
    let at = now();
    let proof = device.proof(&enrollment, svc::OP_UNENROLL, &[], at);
    let err = svc::authenticate_device(&env.pool, &proof, svc::OP_CREATE_ENROLLMENT_TOKEN, &[], at)
        .unwrap_err();
    assert_eq!(err.code, 403);
    assert!(err.message.contains("challenge"), "{}", err.message);

    let proof = device.proof(&enrollment, svc::OP_CREATE_ENROLLMENT_TOKEN, b"a", at);
    let err =
        svc::authenticate_device(&env.pool, &proof, svc::OP_CREATE_ENROLLMENT_TOKEN, b"b", at)
            .unwrap_err();
    assert!(err.message.contains("challenge"), "{}", err.message);
}

#[test]
fn a_revoked_device_is_refused() {
    let env = setup();
    let user = create_user(&env.pool, &DataMap::new());
    let (device, enrollment) = enrolled(&env.pool, &user);
    let at = now();
    revoke_plain(&env.pool, &user, &device.key_id(), at).unwrap();
    let proof = device.proof(&enrollment, svc::OP_UNENROLL, &[], at);
    let err = svc::authenticate_device(&env.pool, &proof, svc::OP_UNENROLL, &[], at).unwrap_err();
    assert_eq!(err.code, 403);
    assert!(err.message.contains("not enrolled"), "{}", err.message);
}

#[test]
fn a_deactivated_account_is_refused() {
    let env = setup();
    let user = create_user(&env.pool, &DataMap::new());
    let (device, enrollment) = enrolled(&env.pool, &user);
    env.pool.deactivate_user(&user.id).unwrap();
    let at = now();
    let proof = device.proof(&enrollment, svc::OP_UNENROLL, &[], at);
    let err = svc::authenticate_device(&env.pool, &proof, svc::OP_UNENROLL, &[], at).unwrap_err();
    assert_eq!(err.code, 403);
}

#[test]
fn a_key_that_is_not_enrolled_is_refused() {
    let env = setup();
    let user = create_user(&env.pool, &DataMap::new());
    let (_device, enrollment) = enrolled(&env.pool, &user);
    let at = now();

    // A key that holds a record the domain signed, but whose own row is gone:
    // a record of another key, with a proof by that other key, fails in the
    // library; a valid record for a key with no row fails at the table.
    let stranger = Device::new();
    let mut record = codec::decode_device_enrollment(&enrollment.enrollment).unwrap();
    record.device_key_id = stranger.key_id();
    record.public_key = stranger.public_key.clone();
    let forged = SignedDeviceEnrollment {
        enrollment: codec::encode_device_enrollment(&record).unwrap(),
        signatures: enrollment.signatures.clone(),
    };
    let proof = stranger.proof(&forged, svc::OP_UNENROLL, &[], at);
    let err = svc::authenticate_device(&env.pool, &proof, svc::OP_UNENROLL, &[], at).unwrap_err();
    assert_eq!(
        err.code, 403,
        "a record the domain did not sign: {}",
        err.message
    );

    // A record that the domain really signed for this key, with no row: sign
    // it with the domain key the way enrollment does, but store nothing.
    let verified = dev::verify_enrollment_request(
        &stranger.enroll_request("t", at).signed_request,
        DOMAIN,
        "t",
        at,
        300,
    )
    .unwrap();
    let sk =
        crypto::decrypt_private_key(&env.domain_key.private_key_encrypted, PASSPHRASE).unwrap();
    let signed = dev::sign_device_enrollment(
        &verified,
        &user.id,
        DOMAIN,
        at,
        &[liblinkkeys::claims::ClaimSigner {
            domain: DOMAIN,
            key_id: &env.domain_key.id,
            algorithm: SigningAlgorithm::MlDsa65,
            private_key_bytes: &sk,
        }],
    )
    .unwrap();
    let proof = stranger.proof(&signed, svc::OP_UNENROLL, &[], at);
    let err = svc::authenticate_device(&env.pool, &proof, svc::OP_UNENROLL, &[], at).unwrap_err();
    assert_eq!(err.code, 403);
    assert!(err.message.contains("not enrolled"), "{}", err.message);
}

// ---------------------------------------------------------------------------
// Device operations through dispatch
// ---------------------------------------------------------------------------

#[test]
fn device_makes_a_token_for_a_new_device_and_unenrolls_itself() {
    let env = setup();
    // A device makes tokens only in the renewal period.
    let user = signed_in_person(&env);
    let (device, enrollment) = enrolled(&env.pool, &user);

    let label = "tablet";
    let request = DeviceCreateEnrollmentTokenRequest {
        proof: device.proof(
            &enrollment,
            svc::OP_CREATE_ENROLLMENT_TOKEN,
            label.as_bytes(),
            now(),
        ),
        label: Some(label.to_string()),
    };
    let (status, body) = device_call(
        &env.pool,
        "create-enrollment-token",
        codec::encode_device_create_enrollment_token_request(&request).unwrap(),
    );
    assert_eq!(status, 0, "{}", error_text(&body));
    let token = codec::decode_create_device_enrollment_token_response(&body)
        .unwrap()
        .token;
    let stored = env
        .pool
        .find_device_enrollment_token_by_hash(&dev::token_digest(&token))
        .unwrap()
        .unwrap();
    assert_eq!(stored.created_by_device_key_id, Some(device.key_id()));
    assert_eq!(stored.user_id, user.id);

    let at = now();
    let second = Device::new();
    let payload = codec::encode_enroll_device_request(&second.enroll_request(&token, at)).unwrap();
    let (status, body) = device_call(&env.pool, "enroll", payload);
    assert_eq!(status, 0, "{}", error_text(&body));

    let request = DeviceUnenrollRequest {
        proof: device.proof(&enrollment, svc::OP_UNENROLL, &[], now()),
    };
    let (status, body) = device_call(
        &env.pool,
        "unenroll",
        codec::encode_device_unenroll_request(&request).unwrap(),
    );
    assert_eq!(status, 0, "{}", error_text(&body));
    let revoked_at = codec::decode_device_unenroll_response(&body)
        .unwrap()
        .revoked_at;
    let row = env
        .pool
        .find_device_enrollment(&device.key_id())
        .unwrap()
        .unwrap();
    assert_eq!(row.revoked_at, Some(revoked_at));
    // Unenroll has no cascade: the device that it enrolled stays enrolled.
    let second_row = env
        .pool
        .find_device_enrollment(&second.key_id())
        .unwrap()
        .unwrap();
    assert_eq!(second_row.enrolled_by_device_key_id, Some(device.key_id()));
    assert_eq!(second_row.revoked_at, None);
    // The unenroll has its own audit event.
    assert!(env.pool.list_audit(50).unwrap().iter().any(|e| {
        e.event == svc::AUDIT_DEVICE_UNENROLLED
            && e.actor.as_deref() == Some("device")
            && e.subject.as_deref() == Some(user.id.as_str())
            && e.detail.as_deref() == Some(format!("device_key_id={}", device.key_id()).as_str())
    }));

    // The device cannot act after it unenrolled.
    let request = DeviceUnenrollRequest {
        proof: device.proof(&enrollment, svc::OP_UNENROLL, &[], now()),
    };
    let (status, _) = device_call(
        &env.pool,
        "unenroll",
        codec::encode_device_unenroll_request(&request).unwrap(),
    );
    assert_ne!(status, 0);
}

#[test]
fn authorize_needs_the_outbound_context() {
    let env = setup();
    let user = create_user(&env.pool, &DataMap::new());
    let (device, enrollment) = enrolled(&env.pool, &user);
    let request = DeviceAuthorizeRequest {
        signed_request: "x".to_string(),
        proof: device.proof(&enrollment, svc::OP_AUTHORIZE, b"x", now()),
    };
    let (status, body) = device_call(
        &env.pool,
        "authorize",
        codec::encode_device_authorize_request(&request).unwrap(),
    );
    assert_ne!(status, 0);
    assert!(error_text(&body).contains("unavailable"));
}

// ---------------------------------------------------------------------------
// Enrollment status
// ---------------------------------------------------------------------------

fn status_of(
    env: &Env,
    subject_user_id: &str,
    device_key_id: &str,
) -> (Vec<u8>, DeviceEnrollmentState) {
    let request = GetDeviceEnrollmentStatusRequest {
        subject_user_id: subject_user_id.to_string(),
        device_key_id: device_key_id.to_string(),
    };
    let (status, body) = device_call(
        &env.pool,
        "get-enrollment-status",
        codec::encode_get_device_enrollment_status_request(&request).unwrap(),
    );
    assert_eq!(status, 0, "{}", error_text(&body));
    let signed = codec::decode_signed_device_enrollment_status(&body).unwrap();
    let verified =
        dev::verify_enrollment_status(&signed, &home_keys(env), subject_user_id, device_key_id)
            .expect("the status verifies against the domain keys");
    (signed.status, verified.state())
}

#[test]
fn status_for_enrolled_revoked_and_unknown() {
    let env = setup();
    let alice = create_user(&env.pool, &DataMap::new());
    let bob = create_user(&env.pool, &DataMap::new());
    let (device, _) = enrolled(&env.pool, &alice);

    let (_, state) = status_of(&env, &alice.id, &device.key_id());
    assert_eq!(state, DeviceEnrollmentState::Enrolled);

    // The three unknown cases.
    let unknown_device = status_of(&env, &alice.id, &Device::new().key_id());
    let other_account = status_of(&env, &bob.id, &device.key_id());
    let unknown_account = status_of(&env, &uuid::Uuid::now_v7().to_string(), &device.key_id());
    let shape = |bytes: &[u8]| {
        let mut status = codec::decode_device_enrollment_status(bytes).unwrap();
        status.subject_user_id = String::new();
        status.device_key_id = String::new();
        status.checked_at = OffsetDateTime::UNIX_EPOCH;
        status
    };
    for (bytes, state) in [&unknown_device, &other_account, &unknown_account] {
        assert_eq!(*state, DeviceEnrollmentState::Unknown);
        assert_eq!(shape(bytes), shape(&unknown_device.0));
    }

    let revoked_at = revoke_plain(&env.pool, &alice, &device.key_id(), now())
        .unwrap()
        .revoked_at;
    let (bytes, state) = status_of(&env, &alice.id, &device.key_id());
    assert_eq!(state, DeviceEnrollmentState::Revoked);
    assert_eq!(
        codec::decode_device_enrollment_status(&bytes)
            .unwrap()
            .revoked_at,
        Some(revoked_at)
    );
}

/// The anonymous status answer must not tell the state of the account. A
/// device of an account that is not active or is purged gets exactly the
/// answer of a device that was never enrolled: `unknown`, no revocation
/// time. This is also true for a device that was revoked before, and for the
/// devices that the purge revoked.
#[test]
fn status_is_unknown_for_an_inactive_or_purged_account() {
    let env = setup();
    let shape = |bytes: &[u8]| {
        let mut status = codec::decode_device_enrollment_status(bytes).unwrap();
        status.subject_user_id = String::new();
        status.device_key_id = String::new();
        status.checked_at = OffsetDateTime::UNIX_EPOCH;
        status
    };
    let never_enrolled = create_user(&env.pool, &DataMap::new());
    let (reference, _) = status_of(&env, &never_enrolled.id, &Device::new().key_id());
    let reference = shape(&reference);
    assert_eq!(reference.state, DeviceEnrollmentState::Unknown);
    assert_eq!(reference.revoked_at, None);

    // Inactive account: an enrolled device and a revoked device.
    let inactive = create_user(&env.pool, &DataMap::new());
    let (inactive_enrolled, _) = enrolled(&env.pool, &inactive);
    let (inactive_revoked, _) = enrolled(&env.pool, &inactive);
    revoke_plain(&env.pool, &inactive, &inactive_revoked.key_id(), now()).unwrap();
    env.pool.deactivate_user(&inactive.id).unwrap();

    // Purged account: the purge revokes the device.
    let purged = create_user(&env.pool, &DataMap::new());
    let (purged_device, _) = enrolled(&env.pool, &purged);
    env.pool
        .purge_user_tombstone(&purged.id, Some("test"))
        .expect("purged");
    assert!(env
        .pool
        .find_device_enrollment(&purged_device.key_id())
        .unwrap()
        .expect("the row stays")
        .revoked_at
        .is_some());

    for (user_id, device_key_id) in [
        (&inactive.id, inactive_enrolled.key_id()),
        (&inactive.id, inactive_revoked.key_id()),
        (&purged.id, purged_device.key_id()),
    ] {
        let (bytes, state) = status_of(&env, user_id, &device_key_id);
        assert_eq!(state, DeviceEnrollmentState::Unknown);
        assert_eq!(shape(&bytes), reference);
    }
}

// ---------------------------------------------------------------------------
// List and revoke: account and administrator
// ---------------------------------------------------------------------------

#[test]
fn account_lists_and_revokes_only_its_own_devices() {
    let env = setup();
    let alice = create_user(&env.pool, &DataMap::new());
    let bob = create_user(&env.pool, &DataMap::new());
    let alice_key = api_key_for(&env.pool, &alice.id);
    let (alice_device, _) = enrolled(&env.pool, &alice);
    let (bob_device, _) = enrolled(&env.pool, &bob);

    // Token through the Account service.
    let (status, body) = call_authed(
        "Account",
        "create-device-enrollment-token",
        codec::encode_create_device_enrollment_token_request(&CreateDeviceEnrollmentTokenRequest {
            label: None,
        })
        .unwrap(),
        Some(&alice_key),
        &env.pool,
        None,
    );
    assert_eq!(status, 0, "{}", error_text(&body));
    assert!(
        !codec::decode_create_device_enrollment_token_response(&body)
            .unwrap()
            .token
            .is_empty()
    );

    let (status, body) = call_authed(
        "Account",
        "list-devices",
        codec::encode_empty_request(&liblinkkeys::generated::types::EmptyRequest {}).unwrap(),
        Some(&alice_key),
        &env.pool,
        None,
    );
    assert_eq!(status, 0, "{}", error_text(&body));
    let devices = codec::decode_list_devices_response(&body).unwrap().devices;
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].device_key_id, alice_device.key_id());
    assert_eq!(devices[0].label.as_deref(), Some("laptop"));

    let revoke = |device_key_id: String| {
        call_authed(
            "Account",
            "revoke-device",
            codec::encode_revoke_device_request(&RevokeDeviceRequest {
                device_key_id,
                compromised_since: None,
            })
            .unwrap(),
            Some(&alice_key),
            &env.pool,
            None,
        )
    };
    // Bob's device is not Alice's to revoke, and the answer is "no such
    // device", the same as for a key that does not exist.
    let (status, body) = revoke(bob_device.key_id());
    assert_ne!(status, 0);
    let (status2, body2) = revoke(Device::new().key_id());
    assert_eq!((status, error_text(&body)), (status2, error_text(&body2)));
    assert_eq!(
        env.pool
            .find_device_enrollment(&bob_device.key_id())
            .unwrap()
            .unwrap()
            .revoked_at,
        None
    );

    // Revocation is permanent and idempotent.
    let (status, body) = revoke(alice_device.key_id());
    assert_eq!(status, 0, "{}", error_text(&body));
    let first = codec::decode_revoke_device_response(&body)
        .unwrap()
        .revoked_at;
    let (status, body) = revoke(alice_device.key_id());
    assert_eq!(status, 0);
    assert_eq!(
        codec::decode_revoke_device_response(&body)
            .unwrap()
            .revoked_at,
        first
    );
}

#[test]
fn administrator_lists_and_revokes_devices_of_a_user() {
    let env = setup();
    let admin = env
        .pool
        .create_admin_account("device-admin", "Admin", "fakehash")
        .unwrap();
    let admin_key = api_key_for(&env.pool, &admin.id);
    let plain = create_user(&env.pool, &DataMap::new());
    let plain_key = api_key_for(&env.pool, &plain.id);
    let user = create_user(&env.pool, &DataMap::new());
    let (device, _) = enrolled(&env.pool, &user);

    let list = |key: &str| {
        call_authed(
            "Admin",
            "list-user-devices",
            codec::encode_list_user_devices_request(&ListUserDevicesRequest {
                user_id: user.id.clone(),
            })
            .unwrap(),
            Some(key),
            &env.pool,
            None,
        )
    };
    let (status, _) = list(&plain_key);
    assert_eq!(
        status, FORBIDDEN,
        "a caller without manage_users is refused"
    );
    let (status, body) = list(&admin_key);
    assert_eq!(status, 0, "{}", error_text(&body));
    let devices = codec::decode_list_devices_response(&body).unwrap().devices;
    assert_eq!(devices.len(), 1);
    assert_eq!(devices[0].device_key_id, device.key_id());

    let revoke = || {
        call_authed(
            "Admin",
            "revoke-user-device",
            codec::encode_revoke_user_device_request(&RevokeUserDeviceRequest {
                user_id: user.id.clone(),
                device_key_id: device.key_id(),
                compromised_since: None,
            })
            .unwrap(),
            Some(&admin_key),
            &env.pool,
            None,
        )
    };
    let (status, body) = revoke();
    assert_eq!(status, 0, "{}", error_text(&body));
    let first = codec::decode_revoke_device_response(&body)
        .unwrap()
        .revoked_at;
    let (_, body) = revoke();
    assert_eq!(
        codec::decode_revoke_device_response(&body)
            .unwrap()
            .revoked_at,
        first
    );
}

// ---------------------------------------------------------------------------
// Device/authorize
// ---------------------------------------------------------------------------

/// The application of the relying party. This domain is its own relying
/// party, so its keys are local and the test needs no network.
fn rp_application() -> liblinkkeys::generated::types::RelyingPartyApplication {
    liblinkkeys::generated::types::RelyingPartyApplication {
        application: liblinkkeys::generated::types::ApplicationRef {
            subject_user_id: "00000000-0000-0000-0000-0000000000cd".to_string(),
            subject_domain: DOMAIN.to_string(),
            application_id: "device-app".to_string(),
        },
        display_name: "Device App".to_string(),
    }
}

struct Rp {
    encryption_private: Vec<u8>,
}

/// A vouched encryption key, so finalize can seal the assertion for this
/// domain as relying party.
fn rp_keys(env: &Env) -> Rp {
    let (_public, encryption_private) =
        common::data_factory::create_domain_encryption_key(&env.pool, &env.domain_key);
    Rp { encryption_private }
}

fn signed_request(env: &Env, nonce: &str, claims: bool, factors: Option<i64>) -> String {
    let sk =
        crypto::decrypt_private_key(&env.domain_key.private_key_encrypted, PASSPHRASE).unwrap();
    let claim_request = claims.then(|| ClaimRequest {
        required: vec![RequestedClaim {
            claim_type: "email".to_string(),
            datatype: liblinkkeys::claim_policy::ValueType::Email,
            verified_by: None,
        }],
        optional: Vec::new(),
    });
    let mut request = build_auth_request(
        DOMAIN,
        &format!("https://{DOMAIN}/cb"),
        nonce,
        &env.domain_key.id,
        claim_request,
        None,
        rp_application(),
    );
    request.relying_party_claims = None;
    request.authentication_requirements =
        factors.map(|minimum_factor_count| AuthenticationRequirements {
            minimum_factor_count,
        });
    let signed =
        sign_auth_request(&request, &env.domain_key.id, SigningAlgorithm::MlDsa65, &sk).unwrap();
    liblinkkeys::encoding::signed_auth_request_to_url_param(&signed).unwrap()
}

fn authorize(
    env: &Env,
    device: &Device,
    enrollment: &SignedDeviceEnrollment,
    signed_request: &str,
) -> Reply {
    let request = DeviceAuthorizeRequest {
        signed_request: signed_request.to_string(),
        proof: device.proof(
            enrollment,
            svc::OP_AUTHORIZE,
            signed_request.as_bytes(),
            now(),
        ),
    };
    call_with_net(
        "Device",
        "authorize",
        codec::encode_device_authorize_request(&request).unwrap(),
        None,
        &env.pool,
        &common::net::offline_net(),
    )
}

/// Record a browser sign-in of `user` to the home domain at `at`: an
/// interactive authentication, which starts a renewal period.
fn browser_sign_in(env: &Env, user: &User, at: OffsetDateTime) {
    env.pool
        .record_user_authentication(&user.id, at, &[auth::METHOD_TYPE_PASSWORD])
        .unwrap();
}

/// A human account that signed in to the home domain in a browser now.
fn signed_in_person(env: &Env) -> User {
    let user = create_user(&env.pool, &DataMap::new());
    browser_sign_in(env, &user, now());
    user
}

/// A human account (recent browser sign-in) with an `email` value and a
/// saved approval of `email` for the application.
fn user_with_standing_grant(env: &Env) -> User {
    let user = signed_in_person(env);
    env.pool
        .create_claim(
            &uuid::Uuid::now_v7().to_string(),
            &user.id,
            "email",
            b"device@example.com",
            &[],
            None,
            liblinkkeys::timestamp::now_whole_milliseconds(),
        )
        .unwrap();
    save_approval(env, &user, &["email".to_string()], now());
    user
}

/// The saved approval a browser sign-in stores: `claims` for the
/// application, made at `issued_at`, with a life of 30 days.
fn save_approval(env: &Env, user: &User, claims: &[String], issued_at: OffsetDateTime) {
    let application = rp_application().application;
    create_consent_grant(
        &env.pool,
        &HashMap::from([
            ("user_id".to_string(), json!(user.id)),
            ("subject_domain".to_string(), json!(DOMAIN)),
            ("audience".to_string(), json!(DOMAIN)),
            (
                "application".to_string(),
                json!({
                    "subject_user_id": application.subject_user_id,
                    "application_id": application.application_id,
                }),
            ),
            ("claim_types".to_string(), json!(claims)),
            ("issued_at".to_string(), time_value(issued_at)),
        ]),
    );
}

fn approval_expiry(env: &Env, user: &User) -> OffsetDateTime {
    env.pool
        .find_active_consent_grant(&user.id, DOMAIN, Some(&rp_application().application))
        .unwrap()
        .expect("saved approval")
        .expires_at
}

#[test]
fn authorize_with_a_standing_grant_signs_in_end_to_end() {
    let env = setup();
    let rp = rp_keys(&env);
    let user = user_with_standing_grant(&env);
    let (device, enrollment) = enrolled(&env.pool, &user);
    let nonce = "device-nonce-1";

    let reply = authorize(
        &env,
        &device,
        &enrollment,
        &signed_request(&env, nonce, true, None),
    );
    let redirect_url = signed_in(&reply);
    let prefix = format!("https://{DOMAIN}/cb?encrypted_token=");
    assert!(redirect_url.starts_with(&prefix), "{redirect_url}");

    // Open the token the way the relying party does and verify the assertion.
    let token =
        liblinkkeys::encoding::encrypted_token_from_url_param(&redirect_url[prefix.len()..])
            .unwrap();
    let suite = crypto::resolve_aead_suite(token.suite.as_ref());
    let plaintext = crypto::sealed_box_decrypt(
        &token.kem,
        &token.kem_ciphertext,
        &token.nonce,
        &token.ciphertext,
        &rp.encryption_private,
        &suite,
    )
    .unwrap();
    let assertion = liblinkkeys::generated::decode_signed_identity_assertion(&plaintext).unwrap();
    let verified = liblinkkeys::assertions::verify_assertion(
        &assertion,
        &[DomainPublicKey::from(&env.domain_key)],
    )
    .unwrap();
    assert_eq!(verified.user_id, user.id);
    assert_eq!(verified.domain, DOMAIN);
    assert_eq!(verified.nonce, nonce);

    // The approval was not widened.
    let grant = env
        .pool
        .find_active_consent_grant(&user.id, DOMAIN, Some(&rp_application().application))
        .unwrap()
        .unwrap();
    assert_eq!(grant.claim_types, vec!["email".to_string()]);

    // The sign-in is recorded as an authentication of the account, after
    // the browser sign-in of `user_with_standing_grant`.
    let activity = env
        .pool
        .find_user_authentication_activity(&user.id)
        .unwrap()
        .expect("activity recorded");
    assert_eq!(activity.successful_authentication_count, 2);

    // The login request is single use.
    let reply = authorize(
        &env,
        &device,
        &enrollment,
        &signed_request(&env, nonce, true, None),
    );
    assert_ne!(reply.status, 0);
}

#[test]
fn authorize_without_claims_needs_a_saved_approval_too() {
    use liblinkkeys::generated::types::DeviceAuthorizeRefusalCode;
    let env = setup();
    let _rp = rp_keys(&env);
    let user = signed_in_person(&env);
    let (device, enrollment) = enrolled(&env.pool, &user);

    // The user never said yes to this application.
    let reply = authorize(
        &env,
        &device,
        &enrollment,
        &signed_request(&env, "device-nonce-plain", false, None),
    );
    let refusal = refusal_of(&reply).expect("a typed refusal");
    assert_eq!(refusal.code, DeviceAuthorizeRefusalCode::ConsentRequired);
    // A refusal makes no approval.
    assert!(env
        .pool
        .find_active_consent_grant(&user.id, DOMAIN, Some(&rp_application().application))
        .unwrap()
        .is_none());

    // A browser sign-in with no claims stores an approval with no claims.
    save_approval(&env, &user, &[], now());
    let reply = authorize(
        &env,
        &device,
        &enrollment,
        &signed_request(&env, "device-nonce-plain-2", false, None),
    );
    signed_in(&reply);
}

/// The renewal period of the test server: the default, 30 days.
fn renewal_period() -> Duration {
    Duration::seconds(svc::config().approval_renewal_seconds)
}

#[test]
fn the_test_server_uses_the_default_renewal_period() {
    assert_eq!(renewal_period(), Duration::days(30));
}

#[test]
fn a_device_sign_in_in_the_renewal_period_renews_the_approval() {
    let env = setup();
    let _rp = rp_keys(&env);
    let user = create_user(&env.pool, &DataMap::new());
    let (device, enrollment) = enrolled(&env.pool, &user);
    let made = now() - Duration::days(10);
    save_approval(&env, &user, &[], made);
    let original_expiry = approval_expiry(&env, &user);

    // A browser sign-in one minute inside the end of the period.
    browser_sign_in(&env, &user, now() - renewal_period() + Duration::minutes(1));
    let before = env
        .pool
        .find_user_authentication_activity(&user.id)
        .unwrap()
        .unwrap()
        .last_interactive_authenticated_at;
    let reply = authorize(
        &env,
        &device,
        &enrollment,
        &signed_request(&env, "renew-nonce-1", false, None),
    );
    signed_in(&reply);
    assert!(approval_expiry(&env, &user) > original_expiry);

    // A device sign-in is not a person sign-in: the interactive time stays.
    let activity = env
        .pool
        .find_user_authentication_activity(&user.id)
        .unwrap()
        .unwrap();
    assert_eq!(activity.last_interactive_authenticated_at, before);
    assert_eq!(activity.successful_authentication_count, 2);
}

/// Assert that `reply` is the `sign_in_required` refusal and that the
/// refused sign-in left no trace: no new approval expiry, no new
/// authentication record.
fn assert_sign_in_required(
    env: &Env,
    user: &User,
    reply: &Reply,
    expiry_before: OffsetDateTime,
    count_before: i64,
) {
    use liblinkkeys::generated::types::DeviceAuthorizeRefusalCode;
    let refusal = refusal_of(reply).expect("a typed refusal");
    assert_eq!(refusal.code, DeviceAuthorizeRefusalCode::SignInRequired);
    assert!(refusal.message.contains(DOMAIN), "{}", refusal.message);
    assert_eq!(approval_expiry(env, user), expiry_before);
    let count = env
        .pool
        .find_user_authentication_activity(&user.id)
        .unwrap()
        .map_or(0, |a| a.successful_authentication_count);
    assert_eq!(count, count_before, "a refused sign-in is not recorded");
}

#[test]
fn a_device_sign_in_outside_the_renewal_period_is_refused_until_a_browser_sign_in() {
    let env = setup();
    let _rp = rp_keys(&env);
    let user = create_user(&env.pool, &DataMap::new());
    let (device, enrollment) = enrolled(&env.pool, &user);
    save_approval(&env, &user, &[], now() - Duration::days(10));
    let expiry = approval_expiry(&env, &user);

    // No interactive authentication on record: refused. The saved approval
    // is valid, but it is not enough.
    let reply = authorize(
        &env,
        &device,
        &enrollment,
        &signed_request(&env, "period-nonce-1", false, None),
    );
    assert_sign_in_required(&env, &user, &reply, expiry, 0);

    // A browser sign-in one minute older than the period: still refused.
    browser_sign_in(&env, &user, now() - renewal_period() - Duration::minutes(1));
    let reply = authorize(
        &env,
        &device,
        &enrollment,
        &signed_request(&env, "period-nonce-2", false, None),
    );
    assert_sign_in_required(&env, &user, &reply, expiry, 1);

    // The refusal did not burn the login nonce, issued no assertion, and did
    // not start a period. A browser sign-in now allows the device again, with
    // the same request.
    browser_sign_in(&env, &user, now());
    let reply = authorize(
        &env,
        &device,
        &enrollment,
        &signed_request(&env, "period-nonce-2", false, None),
    );
    signed_in(&reply);
    assert!(approval_expiry(&env, &user) > expiry);
}

#[test]
fn sign_in_required_comes_before_consent_required() {
    let env = setup();
    let _rp = rp_keys(&env);
    let user = create_user(&env.pool, &DataMap::new());
    let (device, enrollment) = enrolled(&env.pool, &user);

    // No approval and no browser sign-in: the period refusal tells nothing
    // about the approvals of the account.
    let refusal = refusal_of(&authorize(
        &env,
        &device,
        &enrollment,
        &signed_request(&env, "order-nonce-1", false, None),
    ))
    .expect("a typed refusal");
    assert_eq!(
        refusal.code,
        liblinkkeys::generated::types::DeviceAuthorizeRefusalCode::SignInRequired
    );
}

#[test]
fn a_revoked_device_gets_no_period_refusal() {
    let env = setup();
    let _rp = rp_keys(&env);
    let user = create_user(&env.pool, &DataMap::new());
    let (device, enrollment) = enrolled(&env.pool, &user);
    revoke_plain(&env.pool, &user, &device.key_id(), now()).unwrap();

    // Outside the period too, but the device is not enrolled: a plain
    // refusal, no typed code.
    let reply = authorize(
        &env,
        &device,
        &enrollment,
        &signed_request(&env, "revoked-nonce-1", false, None),
    );
    assert_eq!(reply.status, FORBIDDEN, "{}", error_text(&reply.payload));
    assert!(refusal_of(&reply).is_none());
    assert!(error_text(&reply.payload).contains("not enrolled"));
}

#[test]
fn the_renewal_rule_by_account_kind_period_and_boundary() {
    use svc::DeviceSignInStanding::{KeepExpiry, Renew, SignInRequired};
    let env = setup();
    let person = create_user(&env.pool, &DataMap::new());
    let app = env
        .pool
        .create_account("app-account", "App", Some("the-app"))
        .unwrap();
    assert!(app.is_application());
    let at = now();
    let day = 86_400;
    let period = 30 * day;
    let standing = |user: &User, seconds: i64, last: Option<OffsetDateTime>| {
        svc::device_sign_in_standing(user, seconds, last, at)
    };

    // The boundary is in the period. One second later it is not.
    let edge = Some(at - Duration::seconds(period));
    let past = Some(at - Duration::seconds(period + 1));
    assert_eq!(standing(&person, period, edge), Renew);
    assert_eq!(standing(&person, period, past), SignInRequired);
    assert_eq!(standing(&person, period, None), SignInRequired);
    assert_eq!(standing(&person, period, Some(at)), Renew);

    // An application account is never refused. Outside the period its
    // approval keeps its expiry; inside, a device sign-in renews it.
    assert_eq!(standing(&app, period, past), KeepExpiry);
    assert_eq!(standing(&app, period, None), KeepExpiry);
    assert_eq!(standing(&app, period, edge), Renew);

    // 0: the check is off. No refusal and no renewal, for each account.
    for user in [&person, &app] {
        assert_eq!(standing(user, 0, None), KeepExpiry);
        assert_eq!(standing(user, 0, past), KeepExpiry);
        assert_eq!(standing(user, 0, Some(at)), KeepExpiry);
    }

    // The service function reads the stored interactive time.
    assert_eq!(
        svc::sign_in_standing(&env.pool, &person, at).unwrap(),
        SignInRequired
    );
    browser_sign_in(&env, &person, at - Duration::days(1));
    assert_eq!(
        svc::sign_in_standing(&env.pool, &person, at).unwrap(),
        Renew
    );
    assert_eq!(
        svc::sign_in_standing(&env.pool, &app, at).unwrap(),
        KeepExpiry
    );
}

#[test]
fn authorize_without_a_standing_grant_is_refused_when_claims_are_requested() {
    let env = setup();
    let _rp = rp_keys(&env);
    let user = signed_in_person(&env);
    env.pool
        .create_claim(
            &uuid::Uuid::now_v7().to_string(),
            &user.id,
            "email",
            b"device@example.com",
            &[],
            None,
            liblinkkeys::timestamp::now_whole_milliseconds(),
        )
        .unwrap();
    // Even a forced release does not replace the first approval.
    env.pool
        .upsert_release_policy(DOMAIN, "email", "forced_allow")
        .unwrap();
    let (device, enrollment) = enrolled(&env.pool, &user);
    let reply = authorize(
        &env,
        &device,
        &enrollment,
        &signed_request(&env, "device-nonce-2", true, None),
    );
    let refusal = refusal_of(&reply).expect("a typed refusal");
    assert_eq!(
        refusal.code,
        liblinkkeys::generated::types::DeviceAuthorizeRefusalCode::ConsentRequired
    );
    assert!(env
        .pool
        .find_active_consent_grant(&user.id, DOMAIN, Some(&rp_application().application))
        .unwrap()
        .is_none());
}

#[test]
fn authorize_is_refused_when_an_app_access_policy_blocks() {
    let env = setup();
    let _rp = rp_keys(&env);
    let user = user_with_standing_grant(&env);
    create_app_access_policy(
        &env.pool,
        &DataMap::from([("patterns".to_string(), json!([DOMAIN]))]),
    );
    let (device, enrollment) = enrolled(&env.pool, &user);
    let reply = authorize(
        &env,
        &device,
        &enrollment,
        &signed_request(&env, "device-nonce-3", true, None),
    );
    assert_eq!(reply.status, FORBIDDEN, "{}", error_text(&reply.payload));
    assert!(error_text(&reply.payload).contains("cannot sign in"));
}

#[test]
fn authorize_is_refused_when_more_than_one_factor_is_required() {
    let env = setup();
    let _rp = rp_keys(&env);
    let user = user_with_standing_grant(&env);
    let (device, enrollment) = enrolled(&env.pool, &user);
    let reply = authorize(
        &env,
        &device,
        &enrollment,
        &signed_request(&env, "device-nonce-4", true, Some(2)),
    );
    let refusal = refusal_of(&reply).expect("a typed refusal");
    assert_eq!(
        refusal.code,
        liblinkkeys::generated::types::DeviceAuthorizeRefusalCode::MoreFactorsRequired
    );
    assert!(
        refusal.message.contains("one factor"),
        "{}",
        refusal.message
    );

    // One factor is enough.
    let reply = authorize(
        &env,
        &device,
        &enrollment,
        &signed_request(&env, "device-nonce-5", true, Some(1)),
    );
    signed_in(&reply);
}

#[test]
fn authorize_proof_is_bound_to_the_signed_request() {
    let env = setup();
    let _rp = rp_keys(&env);
    let user = user_with_standing_grant(&env);
    let (device, enrollment) = enrolled(&env.pool, &user);
    let request = DeviceAuthorizeRequest {
        signed_request: signed_request(&env, "device-nonce-6", true, None),
        proof: device.proof(&enrollment, svc::OP_AUTHORIZE, b"another request", now()),
    };
    let reply = call_with_net(
        "Device",
        "authorize",
        codec::encode_device_authorize_request(&request).unwrap(),
        None,
        &env.pool,
        &common::net::offline_net(),
    );
    assert_eq!(reply.status, FORBIDDEN);
    assert!(error_text(&reply.payload).contains("challenge"));
}

// ---------------------------------------------------------------------------
// Domain key rotation and purge
// ---------------------------------------------------------------------------

/// An enrollment record has no expiry. It must still verify after the domain
/// key that signed it is revoked and a new key takes its place.
#[test]
fn an_enrolled_device_still_works_after_the_domain_key_is_rotated() {
    let env = setup();
    let user = create_user(&env.pool, &DataMap::new());
    // Enroll a few seconds in the past, so the revocation below is after the
    // signed `enrolled_at` whatever the clock does in this second.
    let enrolled_at = now() - Duration::seconds(5);
    let device = Device::new();
    let token = token_for(&env.pool, &user, None, enrolled_at);
    let enrollment = svc::enroll(
        &env.pool,
        device.enroll_request(&token, enrolled_at),
        enrolled_at,
    )
    .expect("enrolled")
    .enrollment;

    env.pool
        .revoke_domain_key(&env.domain_key.id)
        .expect("old key revoked");
    create_domain_key(&env.pool);
    linkkeys::services::warm_signer::invalidate();

    let at = now();
    let proof = device.proof(&enrollment, svc::OP_UNENROLL, &[], at);
    let auth = svc::authenticate_device(&env.pool, &proof, svc::OP_UNENROLL, &[], at)
        .expect("the proof is accepted after the rotation");
    assert_eq!(auth.device_key_id(), device.key_id());
}

/// A purge keeps the `users` row. It must still end the devices of the
/// account and remove the label, which is a name the person chose.
#[test]
fn a_purge_revokes_devices_and_removes_tokens_and_labels() {
    let env = setup();
    let user = create_user(&env.pool, &DataMap::new());
    let (device, enrollment) = enrolled(&env.pool, &user);
    let at = now();
    let unused = token_for(&env.pool, &user, Some("spare"), at);

    env.pool
        .purge_user_tombstone(&user.id, Some("test"))
        .expect("purged");

    let row = env
        .pool
        .find_device_enrollment(&device.key_id())
        .unwrap()
        .expect("the row stays");
    assert!(row.revoked_at.is_some());
    assert_eq!(row.label, None);
    assert!(env
        .pool
        .find_device_enrollment_token_by_hash(&dev::token_digest(&unused))
        .unwrap()
        .is_none());

    let proof = device.proof(&enrollment, svc::OP_UNENROLL, &[], at);
    assert!(svc::authenticate_device(&env.pool, &proof, svc::OP_UNENROLL, &[], at).is_err());
}

/// A stolen device key must not keep access through tokens it made before
/// the owner revoked it. A token the account made itself stays.
#[test]
fn revoking_a_device_ends_the_unused_tokens_it_made() {
    let env = setup();
    // A device makes tokens only in the renewal period.
    let user = signed_in_person(&env);
    let (device, enrollment) = enrolled(&env.pool, &user);
    let at = now();

    let proof = device.proof(&enrollment, svc::OP_CREATE_ENROLLMENT_TOKEN, &[], at);
    let auth =
        svc::authenticate_device(&env.pool, &proof, svc::OP_CREATE_ENROLLMENT_TOKEN, &[], at)
            .unwrap();
    let from_device = svc::device_create_enrollment_token(&env.pool, &auth, None, at)
        .unwrap()
        .token;
    let from_account = token_for(&env.pool, &user, None, at);

    revoke_plain(&env.pool, &user, &device.key_id(), at).unwrap();

    // The revoke itself deletes the token row of the device. `enroll` also
    // refuses a token of a revoked maker, so the check of the row is the one
    // that shows the delete.
    assert!(
        !token_exists(&env, &from_device),
        "the token of the revoked device is deleted"
    );
    assert!(
        token_exists(&env, &from_account),
        "the token of the account stays"
    );

    let attacker = Device::new();
    assert!(svc::enroll(&env.pool, attacker.enroll_request(&from_device, at), at).is_err());
    assert!(env
        .pool
        .find_device_enrollment(&attacker.key_id())
        .unwrap()
        .is_none());

    let owner = Device::new();
    svc::enroll(&env.pool, owner.enroll_request(&from_account, at), at)
        .expect("the token of the account still works");
}

// ---------------------------------------------------------------------------
// Revoke with "compromised since", the enrolled-by field, and the token rules
// ---------------------------------------------------------------------------

/// A token that `device` makes at `at` (`Device/create-enrollment-token`).
fn device_token(
    env: &Env,
    device: &Device,
    enrollment: &SignedDeviceEnrollment,
    at: OffsetDateTime,
) -> String {
    // A proof is used one time, and two proofs with the same fields are the
    // same proof (the hedged ML-DSA signature differs, the proof does not).
    // Each call gets its own millisecond after `at`, from a counter
    // of this process, so no two proofs are the same. The home domain accepts
    // an issue time up to `DEVICE_CLOCK_SKEW_SECONDS` (300 s) after now, so
    // this works for 300000 calls in one test process.
    static PROOFS: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);
    let issued =
        at + Duration::milliseconds(PROOFS.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
    let proof = device.proof(enrollment, svc::OP_CREATE_ENROLLMENT_TOKEN, &[], issued);
    let auth =
        svc::authenticate_device(&env.pool, &proof, svc::OP_CREATE_ENROLLMENT_TOKEN, &[], at)
            .expect("device authenticated");
    svc::device_create_enrollment_token(&env.pool, &auth, None, at)
        .expect("token made by the device")
        .token
}

/// Enroll a new device with `token` at `at`.
fn enroll_at(env: &Env, token: &str, at: OffsetDateTime) -> (Device, SignedDeviceEnrollment) {
    let device = Device::new();
    let response = svc::enroll(&env.pool, device.enroll_request(token, at), at).expect("enrolled");
    (device, response.enrollment)
}

fn is_revoked(env: &Env, device: &Device) -> bool {
    key_is_revoked(env, &device.key_id())
}

fn key_is_revoked(env: &Env, device_key_id: &str) -> bool {
    env.pool
        .find_device_enrollment(device_key_id)
        .unwrap()
        .unwrap()
        .revoked_at
        .is_some()
}

fn token_exists(env: &Env, token: &str) -> bool {
    env.pool
        .find_device_enrollment_token_by_hash(&dev::token_digest(token))
        .unwrap()
        .is_some()
}

/// A device A (token of the account). A enrolled B at `base - 200s` and C at
/// `base`. C enrolled D at `base`. C and B each have one unused token.
struct Family {
    user: User,
    a: Device,
    b: Device,
    c: Device,
    d: Device,
    base: OffsetDateTime,
    unused_of_b: String,
    unused_of_c: String,
}

fn family(env: &Env) -> Family {
    let user = signed_in_person(env);
    let base = now();
    let early = base - Duration::seconds(200);
    let (a, a_enr) = enroll_at(env, &token_for(&env.pool, &user, None, early), early);
    let (b, b_enr) = enroll_at(env, &device_token(env, &a, &a_enr, early), early);
    let (c, c_enr) = enroll_at(env, &device_token(env, &a, &a_enr, base), base);
    let (d, _) = enroll_at(env, &device_token(env, &c, &c_enr, base), base);
    let unused_of_b = device_token(env, &b, &b_enr, base);
    let unused_of_c = device_token(env, &c, &c_enr, base);
    Family {
        user,
        a,
        b,
        c,
        d,
        base,
        unused_of_b,
        unused_of_c,
    }
}

fn revoke_since(
    env: &Env,
    user: &User,
    device: &Device,
    since: Option<OffsetDateTime>,
) -> Result<
    liblinkkeys::generated::types::RevokeDeviceResponse,
    liblinkkeys::generated::services::ServiceError,
> {
    svc::revoke_device(
        &env.pool,
        user,
        &RevokeDeviceRequest {
            device_key_id: device.key_id(),
            compromised_since: since,
        },
        now(),
    )
}

fn key_set(keys: &[String]) -> std::collections::BTreeSet<String> {
    keys.iter().cloned().collect()
}

#[test]
fn a_compromised_revoke_also_revokes_the_devices_enrolled_since_then() {
    let env = setup();
    let f = family(&env);

    let resp = revoke_since(&env, &f.user, &f.a, Some(f.base - Duration::seconds(100))).unwrap();

    assert_eq!(
        key_set(&resp.also_revoked),
        key_set(&[f.c.key_id(), f.d.key_id()]),
        "C (enrolled after the time) and D (enrolled by C), not B"
    );
    assert_eq!(resp.also_revoked.len(), 2);
    assert!(is_revoked(&env, &f.a));
    assert!(is_revoked(&env, &f.c));
    assert!(is_revoked(&env, &f.d));
    assert!(!is_revoked(&env, &f.b), "B was enrolled before the time");
    // Each revoked device loses its unused tokens. B keeps its token.
    assert!(!token_exists(&env, &f.unused_of_c));
    assert!(token_exists(&env, &f.unused_of_b));
}

#[test]
fn a_revoke_without_a_time_revokes_only_that_device() {
    let env = setup();
    let f = family(&env);

    let resp = revoke_since(&env, &f.user, &f.a, None).unwrap();

    assert!(resp.also_revoked.is_empty());
    assert!(is_revoked(&env, &f.a));
    for device in [&f.b, &f.c, &f.d] {
        assert!(!is_revoked(&env, device));
    }
    assert!(token_exists(&env, &f.unused_of_c));
}

#[test]
fn a_device_enrolled_exactly_at_the_time_is_revoked() {
    let env = setup();
    let f = family(&env);

    // C is enrolled at `base` (whole seconds).
    let resp = revoke_since(&env, &f.user, &f.a, Some(f.base)).unwrap();

    assert_eq!(
        key_set(&resp.also_revoked),
        key_set(&[f.c.key_id(), f.d.key_id()])
    );
    assert!(!is_revoked(&env, &f.b));
}

#[test]
fn compromised_since_cannot_be_in_the_future() {
    let env = setup();
    let f = family(&env);

    let err = revoke_since(&env, &f.user, &f.a, Some(now() + Duration::hours(1))).unwrap_err();
    assert_eq!(err.code, 400, "{}", err.message);
    assert!(!is_revoked(&env, &f.a), "a refused request changes nothing");

    // A small clock difference is accepted.
    let resp = revoke_since(&env, &f.user, &f.a, Some(now() + Duration::minutes(1))).unwrap();
    assert!(resp.also_revoked.is_empty(), "no device is that new");
    assert!(is_revoked(&env, &f.a));
}

#[test]
fn a_second_revoke_with_a_time_runs_the_cascade_and_keeps_the_first_time() {
    let env = setup();
    let f = family(&env);

    let first = revoke_since(&env, &f.user, &f.a, None).unwrap();
    assert!(first.also_revoked.is_empty());
    assert!(!is_revoked(&env, &f.c));

    let second = revoke_since(&env, &f.user, &f.a, Some(f.base - Duration::seconds(100))).unwrap();
    assert_eq!(second.revoked_at, first.revoked_at);
    assert_eq!(
        key_set(&second.also_revoked),
        key_set(&[f.c.key_id(), f.d.key_id()])
    );

    // A third call revokes nothing new, so `also_revoked` is empty.
    let third = revoke_since(&env, &f.user, &f.a, Some(f.base - Duration::seconds(100))).unwrap();
    assert!(third.also_revoked.is_empty());
}

#[test]
fn the_cascade_goes_through_a_device_that_is_already_revoked() {
    let env = setup();
    let f = family(&env);
    revoke_since(&env, &f.user, &f.c, None).unwrap();

    let resp = revoke_since(&env, &f.user, &f.a, Some(f.base - Duration::seconds(100))).unwrap();

    // C was revoked before, so only D is new.
    assert_eq!(resp.also_revoked, vec![f.d.key_id()]);
    assert!(is_revoked(&env, &f.d));
}

#[test]
fn the_administrator_cascade_stays_in_the_account() {
    let env = setup();
    let admin = env
        .pool
        .create_admin_account("cascade-admin", "Admin", "fakehash")
        .unwrap();
    let admin_key = api_key_for(&env.pool, &admin.id);
    let f = family(&env);
    let other = create_user(&env.pool, &DataMap::new());
    // A row of another account that names A as its maker. No service makes
    // this, but the cascade must not follow it.
    let other_device = create_device_enrollment(
        &env.pool,
        &DataMap::from([
            ("user_id".to_string(), json!(other.id)),
            ("enrolled_by_device_key_id".to_string(), json!(f.a.key_id())),
            ("enrolled_at".to_string(), rfc3339(f.base)),
        ]),
    );

    let revoke = |since: Option<OffsetDateTime>| {
        call_authed(
            "Admin",
            "revoke-user-device",
            codec::encode_revoke_user_device_request(&RevokeUserDeviceRequest {
                user_id: f.user.id.clone(),
                device_key_id: f.a.key_id(),
                compromised_since: since,
            })
            .unwrap(),
            Some(&admin_key),
            &env.pool,
            None,
        )
    };
    // A time in the future is refused (a request error on the wire).
    let (status, body) = revoke(Some(now() + Duration::days(1)));
    assert_eq!(status, 1, "{}", error_text(&body));
    assert!(!is_revoked(&env, &f.a));

    let (status, body) = revoke(Some(f.base - Duration::days(1)));
    assert_eq!(status, 0, "{}", error_text(&body));
    let resp = codec::decode_revoke_device_response(&body).unwrap();
    assert_eq!(
        key_set(&resp.also_revoked),
        key_set(&[f.b.key_id(), f.c.key_id(), f.d.key_id()])
    );
    assert!(
        !key_is_revoked(&env, &other_device.device_key_id),
        "the device of the other account stays"
    );
}

#[test]
fn the_device_list_shows_which_device_enrolled_each_device() {
    let env = setup();
    let f = family(&env);
    let api_key = api_key_for(&env.pool, &f.user.id);

    let (status, body) = call_authed(
        "Account",
        "list-devices",
        codec::encode_empty_request(&liblinkkeys::generated::types::EmptyRequest {}).unwrap(),
        Some(&api_key),
        &env.pool,
        None,
    );
    assert_eq!(status, 0, "{}", error_text(&body));
    let devices = codec::decode_list_devices_response(&body).unwrap().devices;
    let by = |device: &Device| {
        devices
            .iter()
            .find(|d| d.device_key_id == device.key_id())
            .expect("listed")
            .enrolled_by_device_key_id
            .clone()
    };
    assert_eq!(by(&f.a), None, "A enrolled with a token of the account");
    assert_eq!(by(&f.b), Some(f.a.key_id()));
    assert_eq!(by(&f.c), Some(f.a.key_id()));
    assert_eq!(by(&f.d), Some(f.c.key_id()));
}

/// The revoke deletes the unused tokens of the device. A token that was
/// stored while the revoke ran is still refused at enrollment.
#[test]
fn a_token_of_a_revoked_device_cannot_enroll() {
    let env = setup();
    let user = create_user(&env.pool, &DataMap::new());
    let at = now();
    // The revoke committed after the token insert and did not see the token:
    // a revoked maker with an unused token.
    let maker = create_device_enrollment(
        &env.pool,
        &DataMap::from([
            ("user_id".to_string(), json!(user.id)),
            ("revoked_at".to_string(), rfc3339(at)),
        ]),
    );
    let (token, _) = create_device_enrollment_token(
        &env.pool,
        &DataMap::from([
            ("user_id".to_string(), json!(user.id)),
            (
                "created_by_device_key_id".to_string(),
                json!(maker.device_key_id),
            ),
        ]),
    );

    let attacker = Device::new();
    let err = svc::enroll(&env.pool, attacker.enroll_request(&token, at), at).unwrap_err();
    let invalid =
        svc::enroll(&env.pool, attacker.enroll_request("no-such-token", at), at).unwrap_err();
    assert_eq!(
        (err.code, err.message),
        (invalid.code, invalid.message),
        "the same answer as a token that is not valid"
    );
    assert!(env
        .pool
        .find_device_enrollment(&attacker.key_id())
        .unwrap()
        .is_none());
}

/// A device proof checked before the revoke does not let the device store a
/// token after it.
#[test]
fn a_device_revoked_after_its_proof_was_checked_cannot_make_a_token() {
    let env = setup();
    let user = signed_in_person(&env);
    let (device, enrollment) = enrolled(&env.pool, &user);
    let at = now();
    let proof = device.proof(&enrollment, svc::OP_CREATE_ENROLLMENT_TOKEN, &[], at);
    let auth =
        svc::authenticate_device(&env.pool, &proof, svc::OP_CREATE_ENROLLMENT_TOKEN, &[], at)
            .unwrap();
    revoke_plain(&env.pool, &user, &device.key_id(), at).unwrap();

    let err = svc::device_create_enrollment_token(&env.pool, &auth, None, at).unwrap_err();
    assert_eq!(err.code, 403, "{}", err.message);
    assert!(err.message.contains("not enrolled"), "{}", err.message);
}

#[test]
fn a_device_needs_a_recent_browser_sign_in_to_make_a_token() {
    let env = setup();
    let user = create_user(&env.pool, &DataMap::new());
    let (device, enrollment) = enrolled(&env.pool, &user);
    let make = |at: OffsetDateTime| {
        let request = DeviceCreateEnrollmentTokenRequest {
            proof: device.proof(&enrollment, svc::OP_CREATE_ENROLLMENT_TOKEN, &[], at),
            label: None,
        };
        device_call(
            &env.pool,
            "create-enrollment-token",
            codec::encode_device_create_enrollment_token_request(&request).unwrap(),
        )
    };

    // No browser sign-in on record: the standing is `SignInRequired`.
    let (status, body) = make(now());
    assert_eq!(status, FORBIDDEN, "{}", error_text(&body));
    assert!(
        error_text(&body).contains(&format!("Sign in to {DOMAIN}")),
        "{}",
        error_text(&body)
    );

    // A browser sign-in older than the renewal period: still refused.
    browser_sign_in(&env, &user, now() - renewal_period() - Duration::minutes(1));
    let (status, _) = make(now() + Duration::milliseconds(1));
    assert_eq!(status, FORBIDDEN);

    // A browser sign-in in the period (standing `Renew`): allowed.
    browser_sign_in(&env, &user, now());
    let (status, body) = make(now() + Duration::milliseconds(2));
    assert_eq!(status, 0, "{}", error_text(&body));
}

/// A valid token of an account that is not active now: refused with the
/// wire status of an invalid token (`Forbidden`), and the token stays unused.
/// The message differs. Only a holder of a valid token sees it, and the
/// account gave that token to the holder.
#[test]
fn enroll_through_dispatch_with_a_token_of_an_inactive_account_is_refused() {
    let env = setup();
    let user = create_user(&env.pool, &DataMap::new());
    let at = now();
    let token = token_for(&env.pool, &user, None, at);
    env.pool.deactivate_user(&user.id).unwrap();

    let device = Device::new();
    let enroll = |token: &str| {
        device_call(
            &env.pool,
            "enroll",
            codec::encode_enroll_device_request(&device.enroll_request(token, at)).unwrap(),
        )
    };
    let (status, body) = enroll(&token);
    let (invalid_status, invalid_body) = enroll("no-such-token");
    assert_eq!(status, FORBIDDEN, "{}", error_text(&body));
    assert_eq!(invalid_status, FORBIDDEN, "{}", error_text(&invalid_body));
    assert!(
        error_text(&body).contains("cannot use devices"),
        "{}",
        error_text(&body)
    );
    assert!(env
        .pool
        .find_device_enrollment(&device.key_id())
        .unwrap()
        .is_none());
    let stored = env
        .pool
        .find_device_enrollment_token_by_hash(&dev::token_digest(&token))
        .unwrap()
        .unwrap();
    assert_eq!(stored.used_at, None);
}

/// The audit records of `event` for the account `subject`.
fn audit_records(env: &Env, event: &str, subject: &str) -> Vec<linkkeys::db::models::AuditEntry> {
    env.pool
        .list_audit(500)
        .unwrap()
        .into_iter()
        .filter(|e| e.event == event && e.subject.as_deref() == Some(subject))
        .collect()
}

#[test]
fn an_account_revoke_from_a_browser_session_writes_an_audit_record() {
    let env = setup();
    let f = family(&env);
    let ready = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let request = codec::encode_revoke_device_request(&RevokeDeviceRequest {
        device_key_id: f.b.key_id(),
        compromised_since: None,
    })
    .unwrap();
    let reply = reply_of(&linkkeys::tcp::dispatch_envelope_with_browser(
        &envelope("Account", "revoke-device", request, None),
        &ready,
        &env.pool,
        Some(&f.user),
        "audit-test-peer",
    ));
    assert_eq!(reply.status, 0, "{}", error_text(&reply.payload));

    let records = audit_records(&env, svc::AUDIT_DEVICE_REVOKED, &f.user.id);
    assert_eq!(records.len(), 1, "one record for one request");
    assert_eq!(records[0].actor.as_deref(), Some(f.user.id.as_str()));
    assert_eq!(
        records[0].detail.as_deref(),
        Some(format!("device_key_id={}", f.b.key_id()).as_str())
    );
}

#[test]
fn an_account_revoke_with_a_time_records_the_cascade() {
    let env = setup();
    let f = family(&env);
    let api_key = api_key_for(&env.pool, &f.user.id);
    let since = f.base - Duration::seconds(100);

    let (status, body) = call_authed(
        "Account",
        "revoke-device",
        codec::encode_revoke_device_request(&RevokeDeviceRequest {
            device_key_id: f.a.key_id(),
            compromised_since: Some(since),
        })
        .unwrap(),
        Some(&api_key),
        &env.pool,
        None,
    );
    assert_eq!(status, 0, "{}", error_text(&body));
    let also = codec::decode_revoke_device_response(&body)
        .unwrap()
        .also_revoked;

    let records = audit_records(&env, svc::AUDIT_DEVICE_REVOKED, &f.user.id);
    assert_eq!(records.len(), 1, "one record for one request");
    assert_eq!(records[0].actor.as_deref(), Some(f.user.id.as_str()));
    use liblinkkeys::timestamp::Rfc3339 as _;
    assert_eq!(
        records[0].detail.as_deref(),
        Some(
            format!(
                "device_key_id={} compromised_since={} also_revoked=[{}]",
                f.a.key_id(),
                since.to_rfc3339_secs_z(),
                also.join(",")
            )
            .as_str()
        )
    );
    assert_eq!(key_set(&also), key_set(&[f.c.key_id(), f.d.key_id()]));
}

#[test]
fn an_administrator_revoke_with_a_time_is_recorded_with_the_administrator() {
    let env = setup();
    let admin = env
        .pool
        .create_admin_account("audit-admin", "Admin", "fakehash")
        .unwrap();
    let admin_key = api_key_for(&env.pool, &admin.id);
    let f = family(&env);
    let since = f.base - Duration::days(1);

    let (status, body) = call_authed(
        "Admin",
        "revoke-user-device",
        codec::encode_revoke_user_device_request(&RevokeUserDeviceRequest {
            user_id: f.user.id.clone(),
            device_key_id: f.a.key_id(),
            compromised_since: Some(since),
        })
        .unwrap(),
        Some(&admin_key),
        &env.pool,
        None,
    );
    assert_eq!(status, 0, "{}", error_text(&body));

    let records = audit_records(&env, svc::AUDIT_DEVICE_REVOKED, &f.user.id);
    assert_eq!(records.len(), 1, "one record for one request");
    assert_eq!(records[0].actor.as_deref(), Some(admin.id.as_str()));
    let detail = records[0].detail.as_deref().unwrap();
    use liblinkkeys::timestamp::Rfc3339 as _;
    assert!(
        detail.starts_with(&format!(
            "device_key_id={} compromised_since={} also_revoked=[",
            f.a.key_id(),
            since.to_rfc3339_secs_z()
        )),
        "{detail}"
    );
    for device in [&f.b, &f.c, &f.d] {
        assert!(detail.contains(&device.key_id()), "{detail}");
    }

    // A refused request (a time in the future) writes no record.
    let (status, _) = call_authed(
        "Admin",
        "revoke-user-device",
        codec::encode_revoke_user_device_request(&RevokeUserDeviceRequest {
            user_id: f.user.id.clone(),
            device_key_id: f.b.key_id(),
            compromised_since: Some(now() + Duration::days(1)),
        })
        .unwrap(),
        Some(&admin_key),
        &env.pool,
        None,
    );
    assert_ne!(status, 0);
    assert_eq!(
        audit_records(&env, svc::AUDIT_DEVICE_REVOKED, &f.user.id).len(),
        1
    );
}

/// A repeat revoke writes a record only when it changes something: a repeat
/// plain revoke writes none, a repeat with a time that revokes other devices
/// writes one, and the same repeat again writes none.
#[test]
fn a_repeat_revoke_writes_a_record_only_when_it_changes_a_device() {
    let env = setup();
    let f = family(&env);
    let count = || audit_records(&env, svc::AUDIT_DEVICE_REVOKED, &f.user.id).len();

    let first = revoke_plain(&env.pool, &f.user, &f.a.key_id(), now()).unwrap();
    assert_eq!(count(), 1);
    let again = revoke_plain(&env.pool, &f.user, &f.a.key_id(), now()).unwrap();
    assert_eq!(again.revoked_at, first.revoked_at);
    assert_eq!(count(), 1, "a repeat plain revoke changes nothing");

    let since = f.base - Duration::seconds(100);
    let cascade = revoke_since(&env, &f.user, &f.a, Some(since)).unwrap();
    assert_eq!(cascade.revoked_at, first.revoked_at);
    assert!(!cascade.also_revoked.is_empty());
    assert_eq!(count(), 2, "the cascade revoked other devices");

    let repeat = revoke_since(&env, &f.user, &f.a, Some(since)).unwrap();
    assert!(repeat.also_revoked.is_empty());
    assert_eq!(count(), 2, "the same cascade again changes nothing");
}

/// A token insert refused because its maker device is revoked stores
/// nothing. On SQLite the insert runs first and is rolled back.
#[test]
fn a_token_insert_for_a_revoked_maker_leaves_no_token_row() {
    let env = setup();
    let user = signed_in_person(&env);
    let (device, _) = enrolled(&env.pool, &user);
    let at = now();
    revoke_plain(&env.pool, &user, &device.key_id(), at).unwrap();

    let digest = dev::token_digest("token-of-a-revoked-device");
    let outcome = env
        .pool
        .insert_device_enrollment_token_within_limits(
            &user.id,
            &digest,
            None,
            Some(&device.key_id()),
            at,
            at + Duration::minutes(10),
            linkkeys::db::devices::TokenLimits {
                max_unused_tokens: svc::MAX_UNUSED_TOKENS_PER_ACCOUNT,
                max_live_devices: 50,
            },
        )
        .unwrap();
    assert_eq!(
        outcome,
        linkkeys::db::devices::TokenInsertOutcome::CreatorNotEnrolled
    );
    assert!(env
        .pool
        .find_device_enrollment_token_by_hash(&digest)
        .unwrap()
        .is_none());
}

// ---------------------------------------------------------------------------
// Whole seconds in `compromised_since`, the device limit, and the token prune
// ---------------------------------------------------------------------------

/// `enrolled_at` is stored in whole seconds. A time later in the same second
/// (here half a second after the enrollment of C) still finds C, and the
/// audit record has the time rounded down.
#[test]
fn a_compromised_since_time_with_a_fraction_finds_a_device_of_that_second() {
    let env = setup();
    let f = family(&env);
    let since = f.base + Duration::milliseconds(500);

    let resp = revoke_since(&env, &f.user, &f.a, Some(since)).unwrap();

    assert_eq!(
        key_set(&resp.also_revoked),
        key_set(&[f.c.key_id(), f.d.key_id()]),
        "C was enrolled in the second of the time"
    );
    assert!(!is_revoked(&env, &f.b));
    let records = audit_records(&env, svc::AUDIT_DEVICE_REVOKED, &f.user.id);
    assert_eq!(records.len(), 1);
    use liblinkkeys::timestamp::Rfc3339 as _;
    let detail = records[0].detail.as_deref().unwrap();
    assert!(
        detail.contains(&format!("compromised_since={}", f.base.to_rfc3339_secs_z())),
        "{detail}"
    );
}

/// The number of live devices of `user`.
fn live_devices(env: &Env, user: &User) -> usize {
    env.pool
        .list_device_enrollments_for_user(&user.id)
        .unwrap()
        .iter()
        .filter(|d| d.revoked_at.is_none())
        .count()
}

/// One place below the limit, four overlapping enrollments: one enrolls.
/// Then the account cannot make a token and cannot enroll, until a revoke
/// frees a place. Revoked devices do not count.
///
/// This proves the limit, and that a refused enrollment leaves its token
/// unused. It does not prove the database lock under real concurrency: the
/// test pool has one connection inside a test transaction, so the four
/// threads run one after another.
#[test]
fn the_device_limit_holds_for_overlapping_enrollments() {
    let env = setup();
    let user = create_user(&env.pool, &DataMap::new());
    let max = svc::config().max_devices_per_account;
    let at = now();
    let mut fillers = Vec::new();
    for _ in 0..max - 1 {
        fillers.push(create_device_enrollment(
            &env.pool,
            &DataMap::from([("user_id".to_string(), json!(user.id))]),
        ));
    }
    for _ in 0..3 {
        create_device_enrollment(
            &env.pool,
            &DataMap::from([
                ("user_id".to_string(), json!(user.id)),
                ("revoked_at".to_string(), rfc3339(at)),
            ]),
        );
    }
    let tokens: Vec<String> = (0..4)
        .map(|_| token_for(&env.pool, &user, None, at))
        .collect();

    let requests: Vec<_> = tokens
        .iter()
        .map(|t| Device::new().enroll_request(t, at))
        .collect();
    let results: Vec<_> = std::thread::scope(|scope| {
        let handles: Vec<_> = requests
            .into_iter()
            .map(|request| {
                let pool = env.pool.clone();
                scope.spawn(move || svc::enroll(&pool, request, at))
            })
            .collect();
        handles.into_iter().map(|h| h.join().unwrap()).collect()
    });
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    for err in results.iter().filter_map(|r| r.as_ref().err()) {
        assert_eq!(err.code, 403, "{}", err.message);
        assert!(err.message.contains("most devices"), "{}", err.message);
    }
    assert_eq!(live_devices(&env, &user), max as usize);

    // At the limit: no new token, through the dispatcher too.
    let err = svc::create_enrollment_token(
        &env.pool,
        &user,
        CreateDeviceEnrollmentTokenRequest { label: None },
        at,
    )
    .unwrap_err();
    assert_eq!(err.code, 403, "{}", err.message);
    assert!(err.message.contains(&format!("({max})")), "{}", err.message);
    let api_key = api_key_for(&env.pool, &user.id);
    let (status, body) = call_authed(
        "Account",
        "create-device-enrollment-token",
        codec::encode_create_device_enrollment_token_request(&CreateDeviceEnrollmentTokenRequest {
            label: None,
        })
        .unwrap(),
        Some(&api_key),
        &env.pool,
        None,
    );
    assert_eq!(status, FORBIDDEN, "{}", error_text(&body));

    // The refused enrollments rolled back: their tokens are unused. A revoke
    // frees a place, and one of them enrolls.
    let unused: Vec<&String> = tokens
        .iter()
        .filter(|t| {
            env.pool
                .find_device_enrollment_token_by_hash(&dev::token_digest(t))
                .unwrap()
                .is_some_and(|row| row.used_at.is_none())
        })
        .collect();
    assert_eq!(unused.len(), 3);
    revoke_plain(&env.pool, &user, &fillers[0].device_key_id, at).unwrap();
    svc::enroll(&env.pool, Device::new().enroll_request(unused[0], at), at)
        .expect("a revoke frees a place");
    assert_eq!(live_devices(&env, &user), max as usize);
    assert!(svc::enroll(&env.pool, Device::new().enroll_request(unused[1], at), at).is_err());
}

/// The storage functions check the limit in their own transaction. A refused
/// token insert leaves no row (on SQLite the insert runs first and is rolled
/// back), and a refused enrollment leaves the token unused.
#[test]
fn the_storage_refuses_at_the_device_limit_and_changes_nothing() {
    let env = setup();
    let user = create_user(&env.pool, &DataMap::new());
    let at = now();
    let limits = |max_live_devices| linkkeys::db::devices::TokenLimits {
        max_unused_tokens: 5,
        max_live_devices,
    };
    let insert = |digest: &[u8], max_live_devices| {
        env.pool
            .insert_device_enrollment_token_within_limits(
                &user.id,
                digest,
                None,
                None,
                at,
                at + Duration::minutes(10),
                limits(max_live_devices),
            )
            .unwrap()
    };
    let first = dev::token_digest("limit-first");
    let stored = match insert(&first, 1) {
        linkkeys::db::devices::TokenInsertOutcome::Stored(token) => token,
        other => panic!("not stored: {other:?}"),
    };
    create_device_enrollment(
        &env.pool,
        &DataMap::from([("user_id".to_string(), json!(user.id))]),
    );

    let second = dev::token_digest("limit-second");
    assert_eq!(
        insert(&second, 1),
        linkkeys::db::devices::TokenInsertOutcome::AtDeviceLimit
    );
    assert!(env
        .pool
        .find_device_enrollment_token_by_hash(&second)
        .unwrap()
        .is_none());

    let key = format!("dk-{}", uuid::Uuid::now_v7());
    let new = linkkeys::db::devices::NewDeviceEnrollment {
        device_key_id: &key,
        algorithm: "ml_dsa_65",
        public_key: key.as_bytes(),
        protection: "software",
        evidence_verified: false,
        signed_enrollment: b"placeholder",
        enrolled_at: at,
    };
    assert_eq!(
        env.pool
            .complete_device_enrollment(&stored.id, at, &new, 1)
            .unwrap(),
        linkkeys::db::devices::EnrollmentOutcome::AtDeviceLimit
    );
    assert!(env.pool.find_device_enrollment(&key).unwrap().is_none());
    assert_eq!(
        env.pool
            .find_device_enrollment_token_by_hash(&first)
            .unwrap()
            .unwrap()
            .used_at,
        None,
        "the token stays unused"
    );
    assert!(matches!(
        env.pool
            .complete_device_enrollment(&stored.id, at, &new, 2)
            .unwrap(),
        linkkeys::db::devices::EnrollmentOutcome::Enrolled(_)
    ));
}

/// The value of the setting `name` in `config`.
fn setting_of(config: &svc::DeviceConfig, name: &str) -> i64 {
    match name {
        "DEVICE_ENROLLMENT_TOKEN_TTL_SECONDS" => config.token_ttl_seconds,
        "DEVICE_CLOCK_SKEW_SECONDS" => config.clock_skew_seconds,
        "DEVICE_PROOF_MAX_LIFETIME_SECONDS" => config.proof_max_lifetime_seconds,
        "DEVICE_APPROVAL_RENEWAL_SECONDS" => config.approval_renewal_seconds,
        "DEVICE_MAX_PER_ACCOUNT" => config.max_devices_per_account,
        other => panic!("unknown setting {other}"),
    }
}

/// A configuration from explicit values (no environment change): `name` is
/// `raw`, and each other setting has its default.
fn config_with(name: &str, raw: &str) -> Result<svc::DeviceConfig, String> {
    svc::DeviceConfig::from_values(|n| (n == name).then_some(raw))
}

/// Each setting: each bound, just inside and just outside.
#[test]
fn each_device_setting_is_checked_at_its_bounds() {
    let defaults = svc::DeviceConfig::from_values(|_| None).expect("the defaults are valid");
    assert_eq!(defaults.token_ttl_seconds, 600);
    assert_eq!(defaults.clock_skew_seconds, 300);
    assert_eq!(defaults.approval_renewal_seconds, 30 * 86_400);
    assert_eq!(defaults.max_devices_per_account, 50);
    assert!(svc::DeviceConfig::default().validate().is_ok());

    let renewal_max = 366 * 86_400;
    // (setting, lowest valid, highest valid). A lowest valid value of 0 has
    // no value below it that parses.
    let table: [(&str, i64, i64); 5] = [
        ("DEVICE_ENROLLMENT_TOKEN_TTL_SECONDS", 1, 86_400),
        ("DEVICE_PROOF_MAX_LIFETIME_SECONDS", 1, 3_600),
        ("DEVICE_CLOCK_SKEW_SECONDS", 0, 3_600),
        ("DEVICE_APPROVAL_RENEWAL_SECONDS", 0, renewal_max),
        ("DEVICE_MAX_PER_ACCOUNT", 1, 1_000),
    ];
    assert_eq!(
        table
            .map(|(name, _, _)| name)
            .iter()
            .collect::<std::collections::BTreeSet<_>>(),
        svc::SETTING_NAMES.iter().collect(),
        "the table covers every setting"
    );
    for (name, low, high) in table {
        let mut cases = vec![(low, true), (low + 1, true), (high - 1, true), (high, true)];
        cases.push((high + 1, false));
        if low > 0 {
            cases.push((low - 1, false));
        }
        for (value, ok) in cases {
            let result = config_with(name, &value.to_string());
            match result {
                Ok(config) => {
                    assert!(ok, "{name}={value} must be refused");
                    assert_eq!(setting_of(&config, name), value, "{name}");
                    assert!(config.validate().is_ok(), "{name}={value}");
                }
                Err(message) => {
                    assert!(!ok, "{name}={value} must be accepted: {message}");
                    assert!(message.contains(name), "{name}={value}: {message}");
                }
            }
        }
    }
}

/// Text that is not an integer of zero or more is refused for each setting,
/// with the name of the setting in the message.
#[test]
fn each_device_setting_refuses_text_that_is_not_a_number() {
    for name in svc::SETTING_NAMES {
        for raw in [
            "",
            "ten",
            "-1",
            "1.5",
            "1e3",
            " 5",
            "5s",
            "99999999999999999999",
        ] {
            let message = config_with(name, raw).expect_err(&format!("{name}={raw:?}"));
            assert_eq!(
                message,
                format!("{name} must be an integer of zero or more"),
                "{name}={raw:?}"
            );
        }
    }
}

/// The prune removes used tokens and expired tokens of every account. An
/// unused token that has not expired stays.
#[test]
fn the_prune_removes_used_and_expired_tokens_only() {
    let env = setup();
    let user = create_user(&env.pool, &DataMap::new());
    let other = create_user(&env.pool, &DataMap::new());
    let at = now();
    let token = |user: &User, created: OffsetDateTime, used: Option<OffsetDateTime>| {
        let mut overrides = DataMap::from([
            ("user_id".to_string(), json!(user.id)),
            ("created_at".to_string(), rfc3339(created)),
        ]);
        if let Some(used) = used {
            overrides.insert("used_at".to_string(), rfc3339(used));
        }
        create_device_enrollment_token(&env.pool, &overrides).0
    };
    let live = token(&user, at, None);
    let used = token(&user, at, Some(at));
    let expired = token(&user, at - Duration::hours(1), None);
    let used_and_expired = token(
        &user,
        at - Duration::hours(1),
        Some(at - Duration::hours(1)),
    );
    let expired_of_other = token(&other, at - Duration::hours(1), None);

    // The count is for the whole table. A shared test database can hold
    // stale tokens that a different run committed, so the count is at least
    // the 4 tokens of this test. The rows of this test prove the rule.
    let removed = env.pool.delete_stale_device_enrollment_tokens(at).unwrap();

    assert!(removed >= 4, "{removed}");
    assert!(token_exists(&env, &live));
    for gone in [&used, &expired, &used_and_expired, &expired_of_other] {
        assert!(!token_exists(&env, gone));
    }
    // A second prune keeps the live token.
    env.pool.delete_stale_device_enrollment_tokens(at).unwrap();
    assert!(token_exists(&env, &live));
}

/// The start-up prune (`main` calls it) removes used and expired tokens at
/// the time now and keeps a live token.
#[test]
fn the_startup_prune_removes_used_and_expired_tokens() {
    let env = setup();
    let user = create_user(&env.pool, &DataMap::new());
    let at = liblinkkeys::timestamp::now_whole_milliseconds();
    let make = |overrides: Vec<(&str, serde_json::Value)>| {
        let mut map = DataMap::from([("user_id".to_string(), json!(user.id))]);
        for (k, v) in overrides {
            map.insert(k.to_string(), v);
        }
        create_device_enrollment_token(&env.pool, &map).0
    };
    let live = make(vec![("created_at", rfc3339(at))]);
    let used = make(vec![("created_at", rfc3339(at)), ("used_at", rfc3339(at))]);
    let expired = make(vec![
        ("created_at", rfc3339(at - Duration::hours(1))),
        ("expires_at", rfc3339(at - Duration::seconds(1))),
    ]);

    // The count is for the whole table. A shared test database can hold
    // stale tokens that a different run committed, so the count is at least
    // the 2 tokens of this test. The rows of this test prove the rule.
    let removed = linkkeys::db::devices::prune_stale_tokens_on_startup(&env.pool);
    assert!(removed >= 2, "{removed}");

    assert!(token_exists(&env, &live));
    assert!(!token_exists(&env, &used));
    assert!(!token_exists(&env, &expired));
    // A second prune keeps the live token.
    linkkeys::db::devices::prune_stale_tokens_on_startup(&env.pool);
    assert!(token_exists(&env, &live));
}
