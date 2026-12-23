//! The device client library (`linkkeys-device`) against the real server
//! dispatcher and a real test database: enroll, list, a token made by an
//! enrolled device, a second device, sign-in at an application, status,
//! unenroll, and refusal of a proof after unenroll. Then the `linkkeys`
//! binary: the confirmation of `device authorize`, and the revoke commands.
//!
//! The transport is the HTTPS-carrier dispatcher in process, with an offline
//! network. Each test runs in its own rolled-back transaction (DataUtils
//! pattern). The device stores are in temporary directories that are deleted
//! when the test ends.

use crate::common;

use common::data_factory::{
    api_key_for, create_consent_grant, create_domain_key, create_user, DataMap,
};
use common::device_factory::{create_device_enrollment, rfc3339};
use liblinkkeys::auth_request::{build_auth_request, sign_auth_request};
use liblinkkeys::claims::DomainKeySet;
use liblinkkeys::crypto::{self, SigningAlgorithm};
use liblinkkeys::generated::codec;
use liblinkkeys::generated::types::{
    ApplicationRef, ClaimRequest, CreateDeviceEnrollmentTokenRequest,
    DeviceCreateEnrollmentTokenRequest, DeviceEnrollmentState, DomainPublicKey, EmptyRequest,
    RelyingPartyApplication, RequestedClaim,
};
use linkkeys::db::models::{DomainKey, User};
use linkkeys::db::DbPool;
use linkkeys::services::auth;
use linkkeys_device::DeviceAuthorizeRefusalCode;
use linkkeys_device::{
    DeviceStore, EnrollOptions, Error, KeyProtection, Reply, Transport, TransportError,
};
use serde_json::json;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, MutexGuard};
use time::Duration;

const DOMAIN: &str = "devices-cli.test";
const PASSPHRASE: &[u8] = b"test-passphrase";
const FORBIDDEN: i32 = 4;

// ---------------------------------------------------------------------------
// Harness
// ---------------------------------------------------------------------------

/// The warm domain signer is a process-wide cache. Tests that sign run one at
/// a time and drop the cache first.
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

fn home_keys(env: &Env) -> DomainKeySet {
    DomainKeySet {
        domain: DOMAIN.to_string(),
        keys: vec![DomainPublicKey::from(&env.domain_key)],
    }
}

/// A temporary directory, deleted with its key files when dropped.
struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "linkkeys-device-cli-{name}-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn store(&self) -> DeviceStore {
        DeviceStore::open(self.0.join("devices")).unwrap()
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The server dispatcher in process, on the HTTPS carrier (it has the
/// outbound context that `Device/authorize` needs), with an offline network.
struct InProcess<'a> {
    pool: &'a DbPool,
    net: linkkeys::net::Net,
    runtime: tokio::runtime::Runtime,
}

impl<'a> InProcess<'a> {
    fn new(pool: &'a DbPool) -> Self {
        Self {
            pool,
            net: common::net::offline_net(),
            runtime: tokio::runtime::Runtime::new().unwrap(),
        }
    }

    fn call_as(
        &self,
        service: &str,
        op: &str,
        payload: Vec<u8>,
        api_key: Option<&str>,
    ) -> Result<Reply, TransportError> {
        let mut request = csilgen_transport::rpc::RpcRequest::new(service, op, payload);
        if let Some(key) = api_key {
            request = request.with_auth(key);
        }
        let ready = Arc::new(AtomicBool::new(true));
        let outbound = linkkeys::tcp::OutboundCtx {
            net: &self.net,
            rt: self.runtime.handle(),
        };
        let bytes = linkkeys::tcp::dispatch_web_envelope(
            &request.encode().unwrap(),
            &ready,
            self.pool,
            None,
            "test-peer",
            &outbound,
        );
        let response = csilgen_transport::rpc::RpcResponse::decode(&bytes).unwrap();
        if response.status.is_ok() {
            Ok(Reply {
                variant: response.variant,
                payload: response.payload,
            })
        } else {
            Err(TransportError::Server {
                status: response.status.code() as i32,
                message: response.error.unwrap_or_default(),
            })
        }
    }
}

impl Transport for InProcess<'_> {
    fn call(&self, service: &str, op: &str, payload: Vec<u8>) -> Result<Reply, TransportError> {
        self.call_as(service, op, payload, None)
    }
}

/// The account makes a token with its API key, as `linkkeys account
/// create-device-token` does.
fn account_token(t: &InProcess<'_>, api_key: &str, label: &str) -> String {
    let reply = t
        .call_as(
            "Account",
            "create-device-enrollment-token",
            codec::encode_create_device_enrollment_token_request(
                &CreateDeviceEnrollmentTokenRequest {
                    label: Some(label.to_string()),
                },
            )
            .unwrap(),
            Some(api_key),
        )
        .expect("token issued");
    codec::decode_create_device_enrollment_token_response(&reply.payload)
        .unwrap()
        .token
}

// ---------------------------------------------------------------------------
// Application sign-in fixtures (the domain is its own relying party, so the
// test needs no network)
// ---------------------------------------------------------------------------

fn rp_application() -> RelyingPartyApplication {
    RelyingPartyApplication {
        application: ApplicationRef {
            subject_user_id: "00000000-0000-0000-0000-0000000000ce".to_string(),
            subject_domain: DOMAIN.to_string(),
            application_id: "device-cli-app".to_string(),
        },
        display_name: "Device CLI App".to_string(),
    }
}

/// A signed auth request of the application that asks for `email`.
fn signed_request(env: &Env, nonce: &str) -> String {
    signed_request_for(
        env,
        nonce,
        Some(ClaimRequest {
            required: vec![RequestedClaim {
                claim_type: "email".to_string(),
                datatype: liblinkkeys::claim_policy::ValueType::Email,
                verified_by: None,
            }],
            optional: Vec::new(),
        }),
    )
}

fn signed_request_for(env: &Env, nonce: &str, claims: Option<ClaimRequest>) -> String {
    signed_request_with(
        env,
        nonce,
        &format!("https://{DOMAIN}/cb"),
        rp_application(),
        claims,
    )
}

fn signed_request_with(
    env: &Env,
    nonce: &str,
    callback_url: &str,
    application: RelyingPartyApplication,
    claims: Option<ClaimRequest>,
) -> String {
    let sk =
        crypto::decrypt_private_key(&env.domain_key.private_key_encrypted, PASSPHRASE).unwrap();
    let mut request = build_auth_request(
        DOMAIN,
        callback_url,
        nonce,
        &env.domain_key.id,
        claims,
        None,
        application,
    );
    request.relying_party_claims = None;
    let signed =
        sign_auth_request(&request, &env.domain_key.id, SigningAlgorithm::MlDsa65, &sk).unwrap();
    liblinkkeys::encoding::signed_auth_request_to_url_param(&signed).unwrap()
}

/// A human account with an email value that signed in to the home domain
/// in a browser now, so a device sign-in is in the renewal period.
fn user_with_email(env: &Env) -> User {
    let user = create_user(&env.pool, &DataMap::new());
    env.pool
        .record_user_authentication(
            &user.id,
            liblinkkeys::timestamp::now_whole_milliseconds(),
            &[auth::METHOD_TYPE_PASSWORD],
        )
        .unwrap();
    env.pool
        .create_claim(
            &uuid::Uuid::now_v7().to_string(),
            &user.id,
            "email",
            b"device-cli@example.com",
            &[],
            None,
            liblinkkeys::timestamp::now_whole_milliseconds(),
        )
        .unwrap();
    user
}

fn grant_email(env: &Env, user: &User) {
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
            ("claim_types".to_string(), json!(["email"])),
        ]),
    );
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[test]
fn device_life_cycle_through_the_client_library() {
    let env = setup();
    // A vouched encryption key, so the sign-in can seal the assertion.
    let _rp = common::data_factory::create_domain_encryption_key(&env.pool, &env.domain_key);
    let user = user_with_email(&env);
    grant_email(&env, &user);
    let api_key = api_key_for(&env.pool, &user.id);
    let t = InProcess::new(&env.pool);
    let keys = home_keys(&env);

    // 1. The account makes a token; the first device enrolls with a
    //    passphrase.
    let dir1 = TempDir::new("one");
    let store1 = dir1.store();
    let token = account_token(&t, &api_key, "laptop");
    let e1 = linkkeys_device::enroll(
        &store1,
        &t,
        EnrollOptions {
            domain: DOMAIN,
            token: &token,
            key_protection: KeyProtection::Passphrase(b"device passphrase"),
            label: Some("my laptop"),
            home_domain_keys: Some(&keys),
        },
    )
    .expect("first device enrolled");
    assert_eq!(e1.account_id(), user.id);
    assert_eq!(e1.domain(), DOMAIN);
    assert!(e1.key_encrypted());
    let row = env
        .pool
        .find_device_enrollment(e1.device_key_id())
        .unwrap()
        .expect("stored at the home domain");
    assert_eq!(row.user_id, user.id);
    assert_eq!(row.label.as_deref(), Some("laptop"));
    assert_eq!(
        row.signed_enrollment,
        codec::encode_signed_device_enrollment(e1.signed_record()).unwrap(),
        "the device keeps the record as the server signed it"
    );

    // The token is single use.
    let reuse = linkkeys_device::enroll(
        &TempDir::new("reuse").store(),
        &t,
        EnrollOptions {
            domain: DOMAIN,
            token: &token,
            key_protection: KeyProtection::Unencrypted,
            label: None,
            home_domain_keys: Some(&keys),
        },
    )
    .unwrap_err();
    assert!(
        matches!(
            reuse,
            Error::Transport(TransportError::Server {
                status: FORBIDDEN,
                ..
            })
        ),
        "{reuse}"
    );

    // 2. List.
    let listed = store1.list().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].device_key_id(), e1.device_key_id());
    assert_eq!(listed[0].label(), Some("my laptop"));

    // 3. The enrolled device makes a token for a second device, which
    //    enrolls with it (no passphrase).
    let device1 = e1.unlock(Some(b"device passphrase")).unwrap();
    let token2 = device1
        .create_enrollment_token(&t, Some("ci runner"))
        .expect("device-made token");
    assert!(token2.expires_at > liblinkkeys::timestamp::now_whole_seconds());
    let dir2 = TempDir::new("two");
    let store2 = dir2.store();
    let e2 = linkkeys_device::enroll(
        &store2,
        &t,
        EnrollOptions {
            domain: DOMAIN,
            token: &token2.token,
            key_protection: KeyProtection::Unencrypted,
            label: None,
            home_domain_keys: Some(&keys),
        },
    )
    .expect("second device enrolled");
    assert_eq!(e2.account_id(), user.id);
    assert_ne!(e2.device_key_id(), e1.device_key_id());
    assert!(!e2.key_encrypted());
    let row2 = env
        .pool
        .find_device_enrollment(e2.device_key_id())
        .unwrap()
        .unwrap();
    assert_eq!(row2.label.as_deref(), Some("ci runner"));

    // The account sees both devices.
    let reply = t
        .call_as(
            "Account",
            "list-devices",
            codec::encode_empty_request(&EmptyRequest {}).unwrap(),
            Some(&api_key),
        )
        .unwrap();
    assert_eq!(
        codec::decode_list_devices_response(&reply.payload)
            .unwrap()
            .devices
            .len(),
        2
    );

    // 4. Sign in at an application with the standing grant.
    let url = device1
        .authorize(&t, &signed_request(&env, "device-cli-nonce-1"))
        .expect("signed in");
    assert!(
        url.starts_with(&format!("https://{DOMAIN}/cb?encrypted_token=")),
        "{url}"
    );

    // 5. Status, with the domain signature checked.
    let status = linkkeys_device::enrollment_status(&t, &e1, Some(&keys)).unwrap();
    assert_eq!(status.state, DeviceEnrollmentState::Enrolled);
    assert!(status.signature_verified);

    // 6. Unenroll the first device. A proof made before is refused after.
    let stale = device1
        .prove_operation(linkkeys_device::OP_CREATE_ENROLLMENT_TOKEN, b"")
        .unwrap();
    let revoked_at = device1.unenroll(&t, &store1).expect("unenrolled");
    assert!(store1.list().unwrap().is_empty(), "local files are deleted");
    let refused = t
        .call(
            linkkeys_device::SERVICE,
            linkkeys_device::OP_CREATE_ENROLLMENT_TOKEN,
            codec::encode_device_create_enrollment_token_request(
                &DeviceCreateEnrollmentTokenRequest {
                    proof: stale,
                    label: None,
                },
            )
            .unwrap(),
        )
        .unwrap_err();
    match refused {
        TransportError::Server { status, message } => {
            assert_eq!(status, FORBIDDEN);
            assert!(message.contains("not enrolled"), "{message}");
        }
        other => panic!("unexpected {other:?}"),
    }
    let status = linkkeys_device::enrollment_status(&t, &e1, Some(&keys)).unwrap();
    assert_eq!(status.state, DeviceEnrollmentState::Revoked);
    assert_eq!(status.revoked_at, Some(revoked_at));

    // The second device is not affected.
    let status = linkkeys_device::enrollment_status(&t, &e2, Some(&keys)).unwrap();
    assert_eq!(status.state, DeviceEnrollmentState::Enrolled);
    e2.unlock(None)
        .unwrap()
        .create_enrollment_token(&t, None)
        .expect("the second device still works");
}

#[test]
fn a_second_local_enrollment_of_the_same_account_is_ended_again() {
    let env = setup();
    let user = create_user(&env.pool, &DataMap::new());
    let api_key = api_key_for(&env.pool, &user.id);
    let t = InProcess::new(&env.pool);
    let keys = home_keys(&env);
    let dir = TempDir::new("twice");
    let store = dir.store();
    let enroll = |token: &str| {
        linkkeys_device::enroll(
            &store,
            &t,
            EnrollOptions {
                domain: DOMAIN,
                token,
                key_protection: KeyProtection::Unencrypted,
                label: None,
                home_domain_keys: Some(&keys),
            },
        )
    };
    let first = enroll(&account_token(&t, &api_key, "a")).unwrap();
    let err = enroll(&account_token(&t, &api_key, "b")).unwrap_err();
    assert!(
        matches!(
            err,
            Error::AlreadyEnrolled {
                rolled_back: true,
                ..
            }
        ),
        "{err}"
    );
    let rows = env.pool.list_device_enrollments_for_user(&user.id).unwrap();
    assert_eq!(rows.len(), 2);
    for row in rows {
        assert_eq!(
            row.revoked_at.is_none(),
            row.device_key_id == first.device_key_id(),
            "only the new enrollment is revoked"
        );
    }
}

/// Enroll one unencrypted device for a new account with an email claim.
fn enrolled_device(env: &Env, t: &InProcess<'_>, dir: &TempDir) -> linkkeys_device::Enrollment {
    enrolled_device_for(env, t, dir, &user_with_email(env))
}

/// Enroll one unencrypted device for `user`.
fn enrolled_device_for(
    env: &Env,
    t: &InProcess<'_>,
    dir: &TempDir,
    user: &User,
) -> linkkeys_device::Enrollment {
    let api_key = api_key_for(&env.pool, &user.id);
    linkkeys_device::enroll(
        &dir.store(),
        t,
        EnrollOptions {
            domain: DOMAIN,
            token: &account_token(t, &api_key, "x"),
            key_protection: KeyProtection::Unencrypted,
            label: None,
            home_domain_keys: Some(&home_keys(env)),
        },
    )
    .unwrap()
}

fn assert_consent_required(err: Error) {
    match err {
        Error::BrowserSignInRequired { code, message } => {
            assert_eq!(code, DeviceAuthorizeRefusalCode::ConsentRequired);
            assert!(!message.is_empty());
        }
        other => panic!("expected a typed consent refusal, got {other:?}"),
    }
}

#[test]
fn sign_in_without_an_approval_needs_the_browser() {
    let env = setup();
    let _rp = common::data_factory::create_domain_encryption_key(&env.pool, &env.domain_key);
    let t = InProcess::new(&env.pool);
    let dir = TempDir::new("browser");
    let e = enrolled_device(&env, &t, &dir);
    let err = e
        .unlock(None)
        .unwrap()
        .authorize(&t, &signed_request(&env, "device-cli-nonce-2"))
        .unwrap_err();
    assert_consent_required(err);
}

#[test]
fn sign_in_with_no_claims_and_no_approval_needs_the_browser() {
    let env = setup();
    let _rp = common::data_factory::create_domain_encryption_key(&env.pool, &env.domain_key);
    let t = InProcess::new(&env.pool);
    let dir = TempDir::new("no-claims");
    let e = enrolled_device(&env, &t, &dir);
    let err = e
        .unlock(None)
        .unwrap()
        .authorize(&t, &signed_request_for(&env, "device-cli-nonce-3", None))
        .unwrap_err();
    assert_consent_required(err);
}

#[test]
fn sign_in_with_no_recent_browser_sign_in_needs_the_home_domain() {
    let env = setup();
    let _rp = common::data_factory::create_domain_encryption_key(&env.pool, &env.domain_key);
    let t = InProcess::new(&env.pool);
    let dir = TempDir::new("home-sign-in");
    // A human account with an approval whose last browser sign-in is older
    // than the renewal period (30 days).
    let user = create_user(&env.pool, &DataMap::new());
    env.pool
        .record_user_authentication(
            &user.id,
            liblinkkeys::timestamp::now_whole_milliseconds() - Duration::days(31),
            &[auth::METHOD_TYPE_PASSWORD],
        )
        .unwrap();
    grant_email(&env, &user);
    let e = enrolled_device_for(&env, &t, &dir, &user);
    let err = e
        .unlock(None)
        .unwrap()
        .authorize(&t, &signed_request(&env, "device-cli-nonce-4"))
        .unwrap_err();
    match err {
        Error::HomeSignInRequired { domain, message } => {
            assert_eq!(domain, DOMAIN);
            assert!(message.contains(DOMAIN), "{message}");
        }
        other => panic!("expected a home domain sign-in refusal, got {other:?}"),
    }
}

#[test]
fn a_device_without_a_recent_browser_sign_in_cannot_make_a_token() {
    let env = setup();
    let t = InProcess::new(&env.pool);
    let dir = TempDir::new("token-standing");
    // No browser sign-in on record: outside the renewal period.
    let user = create_user(&env.pool, &DataMap::new());
    let e = enrolled_device_for(&env, &t, &dir, &user);
    let err = e
        .unlock(None)
        .unwrap()
        .create_enrollment_token(&t, Some("tablet"))
        .unwrap_err();
    match err {
        Error::Transport(TransportError::Server { status, message }) => {
            assert_eq!(status, FORBIDDEN);
            assert!(
                message.contains(&format!("Sign in to {DOMAIN}")),
                "{message}"
            );
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// The `linkkeys` binary: revoke with "compromised since", and the device list
// ---------------------------------------------------------------------------

/// A SQLite database file for the `linkkeys` binary. The binary opens its own
/// connection, so the data cannot be in a test transaction. The file is in a
/// temporary directory that is deleted when the test ends.
struct CliDb {
    dir: TempDir,
    pool: DbPool,
}

impl CliDb {
    fn new(name: &str) -> Self {
        use diesel::connection::SimpleConnection as _;
        use diesel::r2d2::{ConnectionManager, Pool};
        let dir = TempDir::new(name);
        let manager = ConnectionManager::<diesel::SqliteConnection>::new(
            dir.0.join("linkkeys.db").to_string_lossy().to_string(),
        );
        let pool = Pool::builder().max_size(1).build(manager).unwrap();
        {
            let mut conn = pool.get().unwrap();
            conn.batch_execute("PRAGMA foreign_keys=ON;").unwrap();
            linkkeys::db::migrate_sqlite(&mut conn).unwrap();
        }
        Self {
            dir,
            pool: DbPool::Sqlite(pool),
        }
    }

    /// Store an enrollment that `maker` enrolled (or the account when
    /// `None`). A revoke and a list do not check the signed record, so the
    /// factory placeholder is enough.
    fn enroll(&self, user: &User, maker: Option<&str>, at: time::OffsetDateTime) -> String {
        let mut overrides = DataMap::from([
            ("user_id".to_string(), serde_json::json!(user.id)),
            ("enrolled_at".to_string(), rfc3339(at)),
        ]);
        if let Some(maker) = maker {
            overrides.insert(
                "enrolled_by_device_key_id".to_string(),
                serde_json::json!(maker),
            );
        }
        create_device_enrollment(&self.pool, &overrides).device_key_id
    }

    fn revoked(&self, device_key_id: &str) -> bool {
        self.pool
            .find_device_enrollment(device_key_id)
            .unwrap()
            .unwrap()
            .revoked_at
            .is_some()
    }

    /// Run the `linkkeys` binary on this database.
    fn run(&self, args: &[&str]) -> std::process::Output {
        std::process::Command::new(env!("CARGO_BIN_EXE_linkkeys"))
            .args(args)
            .env("DATABASE_BACKEND", "sqlite")
            .env("DATABASE_URL", self.dir.0.join("linkkeys.db"))
            .env("DOMAIN_NAME", DOMAIN)
            .env_remove("LINKKEYS_API_KEY")
            .output()
            .unwrap()
    }
}

fn stdout(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stdout).to_string()
}

fn stderr(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stderr).to_string()
}

#[test]
fn cli_revoke_local_with_compromised_for_revokes_the_devices_it_enrolled() {
    let db = CliDb::new("cli-cascade");
    let user = create_user(&db.pool, &DataMap::new());
    let now = liblinkkeys::timestamp::now_whole_seconds();
    let a = db.enroll(&user, None, now - Duration::days(30));
    // Enrolled by A before the 7 days, and in them; C enrolled D.
    let b = db.enroll(&user, Some(&a), now - Duration::days(10));
    let c = db.enroll(&user, Some(&a), now - Duration::days(2));
    let d = db.enroll(&user, Some(&c), now - Duration::days(1));

    // The device list shows the maker of each device.
    let out = db.run(&["user", "list-devices", &user.id, "--local"]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stdout(&out).contains(&format!("enrolled_by={a}")),
        "{}",
        stdout(&out)
    );
    assert!(
        stdout(&out).contains(&format!("enrolled_by={c}")),
        "{}",
        stdout(&out)
    );
    assert!(stdout(&out).contains("4 device(s)"), "{}", stdout(&out));

    let out = db.run(&[
        "user",
        "revoke-device-local",
        &user.id,
        &a,
        "--compromised-for",
        "7d",
    ]);
    assert!(out.status.success(), "{}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("Device revoked at"), "{text}");
    assert!(text.contains("Also revoked 2 device(s)"), "{text}");
    assert!(text.contains(&c) && text.contains(&d), "{text}");
    assert!(!text.contains(&b), "{text}");
    assert!(db.revoked(&a) && db.revoked(&c) && db.revoked(&d));
    assert!(!db.revoked(&b));

    // The audit record has the cascade: ids and times only.
    let audit = db.pool.list_audit(10).unwrap();
    let records: Vec<_> = audit
        .iter()
        .filter(|e| e.event == linkkeys::services::device::AUDIT_DEVICE_REVOKED)
        .collect();
    assert_eq!(records.len(), 1, "one record for one request");
    assert_eq!(records[0].actor.as_deref(), Some("local-cli"));
    assert_eq!(records[0].subject.as_deref(), Some(user.id.as_str()));
    let detail = records[0].detail.as_deref().unwrap();
    assert!(
        detail.starts_with(&format!("device_key_id={a} ")),
        "{detail}"
    );
    assert!(detail.contains("compromised_since="), "{detail}");
    assert!(detail.contains(&c) && detail.contains(&d), "{detail}");
}

#[test]
fn cli_revoke_local_with_compromised_since_and_without_a_time() {
    let db = CliDb::new("cli-since");
    let user = create_user(&db.pool, &DataMap::new());
    let now = liblinkkeys::timestamp::now_whole_seconds();
    let a = db.enroll(&user, None, now - Duration::days(30));
    let b = db.enroll(&user, Some(&a), now - Duration::days(10));
    let c = db.enroll(&user, Some(&a), now - Duration::days(2));

    // Without a time: only A. The output names no other device.
    let out = db.run(&["user", "revoke-device-local", &user.id, &a]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(!stdout(&out).contains("Also revoked"), "{}", stdout(&out));
    assert!(!db.revoked(&b) && !db.revoked(&c));

    // Again, with a time: the cascade runs on the revoked device.
    let since = liblinkkeys::timestamp::Rfc3339::to_rfc3339_secs_z(&(now - Duration::days(5)));
    let out = db.run(&[
        "user",
        "revoke-device-local",
        &user.id,
        &a,
        "--compromised-since",
        &since,
    ]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stdout(&out).contains("Also revoked 1 device(s)"),
        "{}",
        stdout(&out)
    );
    assert!(db.revoked(&c));
    assert!(!db.revoked(&b));

    // A time in the future: refused, exit code 1.
    let future = liblinkkeys::timestamp::Rfc3339::to_rfc3339_secs_z(&(now + Duration::days(1)));
    let out = db.run(&[
        "user",
        "revoke-device-local",
        &user.id,
        &b,
        "--compromised-since",
        &future,
    ]);
    assert_eq!(out.status.code(), Some(1), "{}", stderr(&out));
    assert!(stderr(&out).contains("future"), "{}", stderr(&out));
    assert!(!db.revoked(&b));
}

#[test]
fn cli_revoke_compromise_flags_conflict_and_are_checked() {
    let db = CliDb::new("cli-flags");
    for args in [
        vec![
            "user",
            "revoke-device-local",
            "alice",
            "dk-1",
            "--compromised-since",
            "2026-12-12T09:00:00Z",
            "--compromised-for",
            "7d",
        ],
        vec![
            "account",
            "revoke-device",
            "dk-1",
            "--compromised-for",
            "7y",
        ],
        vec![
            "user",
            "revoke-device",
            "u-1",
            "dk-1",
            "--compromised-since",
            "yesterday",
        ],
    ] {
        let out = db.run(&args);
        assert_eq!(out.status.code(), Some(2), "{args:?}: {}", stderr(&out));
    }
    // Each revoke command documents both flags.
    for args in [
        vec!["account", "revoke-device", "--help"],
        vec!["user", "revoke-device", "--help"],
        vec!["user", "revoke-device-local", "--help"],
    ] {
        let out = db.run(&args);
        assert!(out.status.success(), "{args:?}");
        assert!(stdout(&out).contains("--compromised-since"), "{args:?}");
        assert!(stdout(&out).contains("--compromised-for"), "{args:?}");
    }
}

// ---------------------------------------------------------------------------
// `linkkeys device authorize`: the description and the confirmation
// ---------------------------------------------------------------------------

#[test]
fn the_description_shows_the_fields_of_the_request() {
    let env = setup();
    let d = linkkeys_device::describe_sign_in_request(&signed_request(&env, "describe-1"))
        .expect("the request decodes");
    assert_eq!(d.relying_party, DOMAIN);
    assert_eq!(d.application_name, "Device CLI App");
    assert_eq!(d.application_id, "device-cli-app");
    assert_eq!(d.application_domain, DOMAIN);
    assert_eq!(d.callback_host, DOMAIN);
    assert!(!d.callback_host_is_unusual);
    assert_eq!(d.required_claims, vec!["email".to_string()]);
    assert!(d.optional_claims.is_empty());
    assert_eq!(d.claims_not_shown, 0);
}

/// Each text of the request is untrusted: no control or bidirectional
/// characters, a bounded length, a bounded list, and the real host of a
/// callback URL with user information.
#[test]
fn the_description_makes_hostile_text_safe() {
    let env = setup();
    let claim = |n: usize| RequestedClaim {
        claim_type: format!("claim\u{0007}{n}\n"),
        datatype: liblinkkeys::claim_policy::ValueType::Text,
        verified_by: None,
    };
    let mut application = rp_application();
    application.display_name = format!("Your\u{202E}Bank\r\n{}", "x".repeat(1_000));
    let request = signed_request_with(
        &env,
        "describe-2",
        "https://bank.example@evil.example/cb",
        application,
        Some(ClaimRequest {
            required: (0..40).map(claim).collect(),
            optional: (0..3).map(claim).collect(),
        }),
    );
    let d = linkkeys_device::describe_sign_in_request(&request).unwrap();
    assert!(
        d.application_name.starts_with("YourBankx"),
        "{}",
        d.application_name
    );
    assert_eq!(
        d.application_name.chars().count(),
        linkkeys_device::MAX_FIELD_CHARS
    );
    assert!(d.application_name.ends_with('…'));
    assert_eq!(d.callback_host, "evil.example");
    assert!(!d.callback_host_is_unusual);
    assert_eq!(d.required_claims.len(), linkkeys_device::MAX_CLAIMS_SHOWN);
    assert_eq!(d.required_claims[0], "claim0");
    assert_eq!(d.optional_claims.len(), 3);
    assert_eq!(d.claims_not_shown, 40 - linkkeys_device::MAX_CLAIMS_SHOWN);
    for text in d.required_claims.iter().chain([&d.application_name]) {
        assert!(!text.chars().any(liblinkkeys::display_text::is_unsafe_char));
    }
}

/// Invisible characters cannot pad or join the application name, and a
/// callback host with a look-alike letter is escaped and flagged.
#[test]
fn the_description_shows_invisible_text_and_look_alike_hosts() {
    let env = setup();
    let mut application = rp_application();
    application.display_name = format!(
        "Notes\u{200B}\u{2060}App{}\u{3000}\u{00A0}(by\u{E0041}\u{FEFF} you)",
        "\u{3164}".repeat(200)
    );
    let request = signed_request_with(
        &env,
        "describe-3",
        "https://\u{0430}pp.example/cb",
        application,
        None,
    );
    let d = linkkeys_device::describe_sign_in_request(&request).unwrap();
    assert_eq!(d.application_name, "NotesApp (by you)");
    assert_eq!(d.callback_host, "\\u{0430}pp.example");
    assert!(d.callback_host_is_unusual);
}

/// The shown callback host and port are the host and port that the home
/// domain and a browser use (a WHATWG URL parser), or the description flags
/// them. Each URL here is one that the home domain accepts.
#[test]
fn the_description_shows_the_host_that_the_home_domain_uses() {
    let env = setup();
    // 249 characters: under the limit of 253, so it shows in full.
    let label = format!("{}.", "a".repeat(55));
    let long_host = format!("bank.example.{}evil.example", label.repeat(4));
    assert_eq!(long_host.len(), 249);
    // (callback URL, flagged, the host and port as the home domain writes
    // them when the shown text is different). A numeric host and an IPv6
    // address show as written; the home domain writes their canonical forms.
    // The flag covers those cases.
    for (n, (callback, unusual, server_form)) in [
        ("https://app.example:8443/cb".to_string(), false, None),
        ("https://127.0.0.1/cb".to_string(), false, None),
        ("https://[::1]:8443/cb".to_string(), false, None),
        ("https://[::ffff:102:304]/cb".to_string(), false, None),
        // The home domain writes no port for these.
        ("https://app.example:443/cb".to_string(), false, None),
        ("https://app.example:/cb".to_string(), false, None),
        ("https:///evil.example/cb".to_string(), true, None),
        ("https:////evil.example/".to_string(), true, None),
        ("https://\\evil.example/".to_string(), true, None),
        ("https://ev\til.example/".to_string(), true, None),
        ("https://ev\nil.example/".to_string(), true, None),
        ("https://2130706433/".to_string(), true, Some("127.0.0.1")),
        ("https://0x7f.1/".to_string(), true, Some("127.0.0.1")),
        (
            "https://[0:0:0:0:0:0:0:1]/cb".to_string(),
            true,
            Some("[::1]"),
        ),
        (
            "https://[::ffff:1.2.3.4]/cb".to_string(),
            true,
            Some("[::ffff:102:304]"),
        ),
        (
            "https://app.example:08443/cb".to_string(),
            true,
            Some("app.example:8443"),
        ),
        (
            "https://app.example:000000000443/cb".to_string(),
            true,
            Some("app.example"),
        ),
        (format!("https://{long_host}/cb"), false, None),
    ]
    .into_iter()
    .enumerate()
    {
        let server_host = linkkeys::services::callback_url::callback_host(&callback)
            .unwrap_or_else(|e| panic!("{callback:?}: the home domain refuses it: {e:?}"));
        let server_port = reqwest::Url::parse(&callback)
            .unwrap_or_else(|e| panic!("{callback:?}: {e}"))
            .port();
        let server = match server_port {
            Some(port) => format!("{server_host}:{port}"),
            None => server_host,
        };
        let request = signed_request_with(
            &env,
            &format!("describe-host-{n}"),
            &callback,
            rp_application(),
            None,
        );
        let d = linkkeys_device::describe_sign_in_request(&request).unwrap();
        assert_eq!(d.callback_host_is_unusual, unusual, "{callback:?}");
        match server_form {
            None => assert_eq!(d.callback_host, server, "{callback:?}"),
            Some(form) => {
                assert_eq!(server, form, "{callback:?}");
                assert_ne!(d.callback_host, server, "{callback:?}");
            }
        }
    }
}

/// The command prints a warning when the callback URL is not a plain https
/// URL with a plain host name.
/// With no terminal and no `--yes`, it stops (exit code 4) after the
/// description, with no network use.
#[cfg(unix)]
#[test]
fn cli_authorize_warns_about_a_host_that_is_not_plain() {
    let env = setup();
    let user = user_with_email(&env);
    let dir = TempDir::new("authorize-idn");
    enroll_into(&env, &dir, &user);
    let home = HomeServer::new();
    for (callback, warned) in [
        ("https://\u{0430}pp.example/cb", true),
        ("https://%61pp.example/cb", true),
        ("https:///evil.example/cb", true),
        ("https://0x7f.1/cb", true),
        ("https://app.example:0443/cb", true),
        ("https://app.example/cb", false),
    ] {
        let request = signed_request_with(&env, "device-cli-idn", callback, rp_application(), None);
        let output = run_authorize(&dir, &home.addr(), &home.fingerprint, &request, &[]);
        assert_eq!(
            output.status.code(),
            Some(4),
            "{callback}: {}",
            stderr(&output)
        );
        let text = stderr(&output);
        assert_eq!(
            text.contains(
                "WARNING: The callback URL is not a plain https URL with a plain host name. \
                 The host can look like a different name. The command removes tabs, line \
                 breaks, and the spaces and control characters at the start and end of the \
                 URL. In the host and the port, the command shows each remaining space as \
                 \\u{code point}. It shows each other character that is not printable \
                 ASCII in the same form."
            ),
            warned,
            "{callback}: {text}"
        );
        assert!(!home.has_pending_connection(), "nothing was sent");
    }
}

/// Enroll one unencrypted device for `user` into a store in `dir`.
fn enroll_into(env: &Env, dir: &TempDir, user: &User) -> linkkeys_device::Enrollment {
    enrolled_device_for(env, &InProcess::new(&env.pool), dir, user)
}

/// Run `linkkeys device authorize` with no controlling terminal (a new
/// session), the store of `dir`, and `signed_request` on stdin.
#[cfg(unix)]
fn run_authorize(
    dir: &TempDir,
    server: &str,
    fingerprint: &str,
    signed_request: &str,
    extra: &[&str],
) -> std::process::Output {
    use std::io::Write as _;
    use std::os::unix::process::CommandExt as _;
    use std::process::Stdio;
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_linkkeys"));
    command
        .args([
            "device",
            "authorize",
            "--domain",
            DOMAIN,
            "--server",
            server,
        ])
        .args(extra)
        .env("LINKKEYS_DEVICE_DIR", dir.0.join("devices"))
        .env("LINKKEYS_FINGERPRINTS", fingerprint)
        .env("LINKKEYS_ALLOW_PRIVATE_PEERS", "true")
        .env_remove("LINKKEYS_DEVICE_PASSPHRASE")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: `setsid` is async-signal-safe. The child gets no controlling
    // terminal, so it cannot open /dev/tty.
    unsafe {
        command.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn().unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(signed_request.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

/// A pseudo-terminal pair. `master` is the side of the test; the child opens
/// `slave_path` and makes it its controlling terminal.
#[cfg(target_os = "linux")]
struct Pty {
    master: std::fs::File,
    slave_path: std::ffi::CString,
}

#[cfg(target_os = "linux")]
fn open_pty() -> Pty {
    use std::os::fd::FromRawFd as _;
    let os_error = std::io::Error::last_os_error;
    // SAFETY: each call gets a descriptor that this function owns, and
    // `ptsname_r` writes at most `name.len()` bytes, with a terminating NUL
    // on success.
    unsafe {
        let fd = libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC);
        assert!(fd >= 0, "posix_openpt: {}", os_error());
        let master = std::fs::File::from_raw_fd(fd);
        // Other tests start children at the same time; they must not get
        // the master side.
        assert_ne!(
            libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC),
            -1,
            "fcntl: {}",
            os_error()
        );
        assert_eq!(libc::grantpt(fd), 0, "grantpt: {}", os_error());
        assert_eq!(libc::unlockpt(fd), 0, "unlockpt: {}", os_error());
        let mut name = [0 as libc::c_char; 128];
        assert_eq!(
            libc::ptsname_r(fd, name.as_mut_ptr(), name.len()),
            0,
            "ptsname_r: {}",
            os_error()
        );
        let slave_path = std::ffi::CStr::from_ptr(name.as_ptr()).to_owned();
        Pty { master, slave_path }
    }
}

/// The result of `linkkeys device authorize` on a pseudo-terminal.
#[cfg(target_os = "linux")]
struct TerminalRun {
    output: std::process::Output,
    /// All that the command wrote to the terminal, with the echo of the
    /// answer.
    terminal: String,
}

/// The longest time that a test waits for the command. A slow machine needs
/// much less; the limit only stops a hang.
#[cfg(target_os = "linux")]
const CHILD_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(180);

/// Run `linkkeys device authorize` with a pseudo-terminal as its controlling
/// terminal (so `/dev/tty` is that terminal), the store of `dir`, and
/// `signed_request` on stdin. When the question `[y/N] ` shows on the
/// terminal, the test types `answer` and Enter. stdout and stderr are pipes.
/// The child is killed if it does not stop in `CHILD_TIMEOUT`.
#[cfg(target_os = "linux")]
fn run_authorize_on_terminal(
    dir: &TempDir,
    server: &str,
    fingerprint: &str,
    signed_request: &str,
    answer: &str,
) -> TerminalRun {
    use std::io::{Read as _, Write as _};
    use std::os::unix::process::CommandExt as _;
    use std::process::Stdio;
    let pty = open_pty();
    let slave_path = pty.slave_path.clone();
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_linkkeys"));
    command
        .args([
            "device",
            "authorize",
            "--domain",
            DOMAIN,
            "--server",
            server,
        ])
        .env("LINKKEYS_DEVICE_DIR", dir.0.join("devices"))
        .env("LINKKEYS_FINGERPRINTS", fingerprint)
        .env("LINKKEYS_ALLOW_PRIVATE_PEERS", "true")
        .env_remove("LINKKEYS_DEVICE_PASSPHRASE")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // SAFETY: `setsid`, `open` and `ioctl` are async-signal-safe, and the
    // path was made before the fork. The child starts a new session with no
    // terminal, then makes the pseudo-terminal its controlling terminal. The
    // descriptor stays open in the child (no close-on-exec), so the terminal
    // side stays open while the command runs.
    unsafe {
        command.pre_exec(move || {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            let fd = libc::open(slave_path.as_ptr(), libc::O_RDWR | libc::O_NOCTTY);
            if fd == -1 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::ioctl(fd, libc::TIOCSCTTY, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn().unwrap();

    // Read the terminal; type the answer when the question shows. The read
    // ends with an error (EIO) when the child closes the terminal side.
    let (sender, receiver) = std::sync::mpsc::channel();
    let mut master = pty.master;
    let typed = format!("{answer}\n");
    std::thread::spawn(move || {
        let mut seen = Vec::new();
        let mut answered = false;
        let mut buf = [0u8; 1024];
        loop {
            match master.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    seen.extend_from_slice(&buf[..n]);
                    if !answered && String::from_utf8_lossy(&seen).contains("[y/N] ") {
                        answered = true;
                        if master.write_all(typed.as_bytes()).is_err() {
                            break;
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        let _ = sender.send(String::from_utf8_lossy(&seen).into_owned());
    });

    let mut stdin = child.stdin.take().unwrap();
    stdin.write_all(signed_request.as_bytes()).unwrap();
    drop(stdin);

    let deadline = std::time::Instant::now() + CHILD_TIMEOUT;
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if std::time::Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("`linkkeys device authorize` did not stop in {CHILD_TIMEOUT:?}");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    child
        .stdout
        .take()
        .unwrap()
        .read_to_end(&mut stdout)
        .unwrap();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_end(&mut stderr)
        .unwrap();
    let terminal = receiver
        .recv_timeout(CHILD_TIMEOUT)
        .expect("the terminal closed when the command stopped");
    TerminalRun {
        output: std::process::Output {
            status,
            stdout,
            stderr,
        },
        terminal,
    }
}

/// A TLS server of the home domain for the binary: it answers the channel
/// bind with a key of the returned fingerprint and gives each later CSIL-RPC
/// frame to the real dispatcher (HTTPS carrier, offline network) with the
/// test database.
struct HomeServer {
    listener: std::net::TcpListener,
    tls: Arc<rustls::ServerConfig>,
    identity: linkkeys_rpc_client::DomainIdentity,
    fingerprint: String,
}

impl HomeServer {
    fn new() -> Self {
        let (public_key, private_key) = crypto::generate_keypair(SigningAlgorithm::MlDsa65);
        let fingerprint = crypto::fingerprint(&public_key);
        Self {
            listener: std::net::TcpListener::bind("127.0.0.1:0").unwrap(),
            tls: linkkeys::tcp::tls::build_server_config(DOMAIN).unwrap(),
            identity: linkkeys_rpc_client::DomainIdentity {
                domain: DOMAIN.to_string(),
                algorithm: SigningAlgorithm::MlDsa65,
                public_key,
                private_key: zeroize::Zeroizing::new(private_key),
            },
            fingerprint,
        }
    }

    fn addr(&self) -> String {
        self.listener.local_addr().unwrap().to_string()
    }

    /// True when a client connected and the server did not accept it yet.
    fn has_pending_connection(&self) -> bool {
        self.listener.set_nonblocking(true).unwrap();
        let pending = self.listener.accept().is_ok();
        self.listener.set_nonblocking(false).unwrap();
        pending
    }

    /// Serve one connection with one request, then return the request.
    /// Waits at most 60 seconds for the connection.
    fn serve_one(&self, pool: &DbPool) -> Option<csilgen_transport::rpc::RpcRequest> {
        use std::io::{Read as _, Write as _};
        self.listener.set_nonblocking(true).unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        let stream = loop {
            match self.listener.accept() {
                Ok((stream, _)) => break stream,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if std::time::Instant::now() > deadline {
                        return None;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(20));
                }
                Err(e) => panic!("accept: {e}"),
            }
        };
        stream.set_nonblocking(false).unwrap();
        let connection = rustls::ServerConnection::new(self.tls.clone()).unwrap();
        let mut tls = rustls::StreamOwned::new(connection, stream);
        linkkeys_rpc_client::answer_bind(&mut tls, &self.identity).unwrap();
        let mut length = [0u8; 4];
        tls.read_exact(&mut length).unwrap();
        let mut frame = vec![0u8; u32::from_be_bytes(length) as usize];
        tls.read_exact(&mut frame).unwrap();
        let request = csilgen_transport::rpc::RpcRequest::decode(&frame).unwrap();

        let net = common::net::offline_net();
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let reply = linkkeys::tcp::dispatch_web_envelope(
            &frame,
            &Arc::new(AtomicBool::new(true)),
            pool,
            None,
            "test-peer",
            &linkkeys::tcp::OutboundCtx {
                net: &net,
                rt: runtime.handle(),
            },
        );
        tls.write_all(&(reply.len() as u32).to_be_bytes()).unwrap();
        tls.write_all(&reply).unwrap();
        tls.flush().unwrap();
        tls.conn.send_close_notify();
        let _ = tls.flush();
        Some(request)
    }
}

/// With `--yes` and no terminal, the command shows the request, signs it,
/// and writes the redirect URL.
#[cfg(unix)]
#[test]
fn cli_authorize_with_yes_signs_with_no_terminal() {
    let env = setup();
    let _rp = common::data_factory::create_domain_encryption_key(&env.pool, &env.domain_key);
    let user = user_with_email(&env);
    grant_email(&env, &user);
    let dir = TempDir::new("authorize-yes");
    enroll_into(&env, &dir, &user);
    let home = HomeServer::new();
    let request = signed_request(&env, "device-cli-yes");

    let (output, served) = std::thread::scope(|scope| {
        let server = scope.spawn(|| home.serve_one(&env.pool));
        let output = run_authorize(&dir, &home.addr(), &home.fingerprint, &request, &["--yes"]);
        (output, server.join().unwrap())
    });

    assert!(output.status.success(), "{}", stderr(&output));
    assert!(
        stdout(&output).starts_with(&format!("https://{DOMAIN}/cb?encrypted_token=")),
        "{}",
        stdout(&output)
    );
    let served = served.expect("the command called the home domain");
    assert_eq!(
        (served.service.as_str(), served.op.as_str()),
        ("Device", "authorize")
    );
    let text = stderr(&output);
    for fact in [
        format!("Relying party:   {DOMAIN}"),
        format!("Application:     Device CLI App (id device-cli-app, at {DOMAIN})"),
        format!("Callback host:   {DOMAIN}"),
        "Required claims: email".to_string(),
    ] {
        assert!(text.contains(&fact), "{fact:?} not in {text}");
    }
    assert!(!text.contains("[y/N]"), "{text}");
}

/// With no terminal and no `--yes`, the command refuses with exit code 4 (not
/// 2, the usage-error code of clap) and sends nothing: the home domain gets no connection.
#[cfg(unix)]
#[test]
fn cli_authorize_with_no_terminal_and_no_yes_refuses_and_sends_nothing() {
    let env = setup();
    let user = user_with_email(&env);
    let dir = TempDir::new("authorize-no-tty");
    enroll_into(&env, &dir, &user);
    let home = HomeServer::new();

    let output = run_authorize(
        &dir,
        &home.addr(),
        &home.fingerprint,
        &signed_request(&env, "device-cli-no-tty"),
        &[],
    );

    assert_eq!(output.status.code(), Some(4), "{}", stderr(&output));
    assert!(stdout(&output).is_empty(), "{}", stdout(&output));
    let text = stderr(&output);
    assert!(
        text.contains(&format!("Relying party:   {DOMAIN}")),
        "{text}"
    );
    assert!(text.contains("no terminal"), "{text}");
    assert!(text.contains("--yes"), "{text}");
    assert!(!home.has_pending_connection(), "nothing was sent");

    // A request that does not decode is an error before any network use.
    let output = run_authorize(
        &dir,
        &home.addr(),
        &home.fingerprint,
        "not-a-request",
        &["--yes"],
    );
    assert_eq!(output.status.code(), Some(1), "{}", stderr(&output));
    assert!(
        stderr(&output).contains("signed request is not valid"),
        "{}",
        stderr(&output)
    );
    assert!(!home.has_pending_connection(), "nothing was sent");
}

/// An answer on the terminal that is not `y` or `yes` (an empty line is the
/// default, no) stops the command with exit code 1. It sends nothing: the home
/// domain gets no connection.
#[cfg(target_os = "linux")]
#[test]
fn cli_authorize_answer_that_is_not_yes_sends_nothing() {
    let env = setup();
    let user = user_with_email(&env);
    let dir = TempDir::new("authorize-tty-no");
    enroll_into(&env, &dir, &user);
    let home = HomeServer::new();

    for (i, answer) in ["n", "", "no", "N", "yess", "y y", "ja"]
        .into_iter()
        .enumerate()
    {
        let run = run_authorize_on_terminal(
            &dir,
            &home.addr(),
            &home.fingerprint,
            &signed_request(&env, &format!("device-cli-tty-no-{i}")),
            answer,
        );
        let text = stderr(&run.output);
        assert_eq!(run.output.status.code(), Some(1), "{answer:?}: {text}");
        assert!(
            text.contains("Not signed in. Nothing was sent to the home domain."),
            "{answer:?}: {text}"
        );
        assert!(stdout(&run.output).is_empty(), "{answer:?}");
        // stderr is not the terminal, so the question repeats the facts on
        // the terminal.
        assert!(
            run.terminal.contains("Sign in to this application? [y/N] "),
            "{answer:?}: {}",
            run.terminal
        );
        assert!(
            run.terminal.contains(&format!("Relying party:   {DOMAIN}")),
            "{answer:?}: {}",
            run.terminal
        );
        assert!(
            !home.has_pending_connection(),
            "{answer:?}: nothing was sent"
        );
    }
}

/// The answer `y` or `yes`, in upper or lower case, signs in: the command
/// calls the home domain and writes the redirect URL.
#[cfg(target_os = "linux")]
#[test]
fn cli_authorize_answer_y_or_yes_signs_in() {
    let env = setup();
    let _rp = common::data_factory::create_domain_encryption_key(&env.pool, &env.domain_key);
    let user = user_with_email(&env);
    grant_email(&env, &user);
    let dir = TempDir::new("authorize-tty-yes");
    enroll_into(&env, &dir, &user);
    let home = HomeServer::new();

    for (i, answer) in ["y", "Y", "yes", "YES", "Yes", " y "]
        .into_iter()
        .enumerate()
    {
        let request = signed_request(&env, &format!("device-cli-tty-yes-{i}"));
        let (run, served) = std::thread::scope(|scope| {
            let server = scope.spawn(|| home.serve_one(&env.pool));
            let run =
                run_authorize_on_terminal(&dir, &home.addr(), &home.fingerprint, &request, answer);
            (run, server.join().unwrap())
        });
        assert!(
            run.output.status.success(),
            "{answer:?}: {}",
            stderr(&run.output)
        );
        assert!(
            stdout(&run.output).starts_with(&format!("https://{DOMAIN}/cb?encrypted_token=")),
            "{answer:?}: {}",
            stdout(&run.output)
        );
        let served = served.expect("the command called the home domain");
        assert_eq!(
            (served.service.as_str(), served.op.as_str()),
            ("Device", "authorize"),
            "{answer:?}"
        );
        assert!(
            run.terminal.contains("[y/N] "),
            "{answer:?}: {}",
            run.terminal
        );
    }
}

#[test]
fn cli_authorize_help_documents_the_confirmation() {
    let db = CliDb::new("authorize-help");
    let out = db.run(&["device", "authorize", "--help"]);
    assert!(out.status.success());
    let text = stdout(&out);
    for part in [
        "--yes",
        "[y/N]",
        "y or yes, in upper or lower case",
        "ignores spaces before and after the answer",
        "An empty line or any other answer does not sign in",
        "Exit code 1",
        "Exit code 3",
        "Exit code 4",
        "--server",
        "--account",
    ] {
        assert!(text.contains(part), "{part} not in {text}");
    }
}
