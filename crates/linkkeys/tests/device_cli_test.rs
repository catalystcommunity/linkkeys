//! The device client library (`linkkeys-device`) against the real server
//! dispatcher and a real test database: enroll, list, a token made by an
//! enrolled device, a second device, sign-in at an application, status,
//! unenroll, and refusal of a proof after unenroll.
//!
//! The transport is the HTTPS-carrier dispatcher in process, with an offline
//! network. Each test runs in its own rolled-back transaction (DataUtils
//! pattern). The device stores are in temporary directories that are deleted
//! when the test ends.

mod common;

use common::data_factory::{create_auth_credential, create_domain_key, create_user, DataMap};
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

fn api_key_for(pool: &DbPool, user_id: &str) -> String {
    let (api_key, hash) = auth::generate_api_key(user_id);
    create_auth_credential(pool, user_id, auth::CREDENTIAL_TYPE_API_KEY, &hash);
    api_key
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
    let sk =
        crypto::decrypt_private_key(&env.domain_key.private_key_encrypted, PASSPHRASE).unwrap();
    let mut request = build_auth_request(
        DOMAIN,
        &format!("https://{DOMAIN}/cb"),
        nonce,
        &env.domain_key.id,
        claims,
        None,
        rp_application(),
    );
    request.relying_party_claims = None;
    let signed =
        sign_auth_request(&request, &env.domain_key.id, SigningAlgorithm::Ed25519, &sk).unwrap();
    liblinkkeys::encoding::signed_auth_request_to_url_param(&signed).unwrap()
}

/// A person account with an email value that signed in to the home domain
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
    let issued_at = liblinkkeys::timestamp::now_whole_seconds();
    env.pool
        .upsert_consent_grant(
            &uuid::Uuid::now_v7().to_string(),
            &user.id,
            DOMAIN,
            DOMAIN,
            Some(&rp_application().application),
            &["email".to_string()],
            &["email".to_string()],
            b"grant",
            None,
            issued_at,
            issued_at + Duration::days(30),
        )
        .unwrap();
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
    // A person account with an approval whose last browser sign-in is older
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

    /// Store an enrollment, with a token that `maker` made (or the account
    /// when `None`). The signed record is not checked by a revoke or a
    /// list, so it is a placeholder.
    fn enroll(&self, user: &User, maker: Option<&str>, at: time::OffsetDateTime) -> String {
        let device_key_id = format!("dk-{}", uuid::Uuid::now_v7());
        let token = match self
            .pool
            .insert_device_enrollment_token(
                &user.id,
                device_key_id.as_bytes(),
                None,
                maker,
                at,
                at + Duration::minutes(10),
                5,
            )
            .unwrap()
        {
            linkkeys::db::devices::TokenInsertOutcome::Stored(token) => token,
            other => panic!("token not stored: {other:?}"),
        };
        let outcome = self
            .pool
            .complete_device_enrollment(
                &token.id,
                at,
                &linkkeys::db::devices::NewDeviceEnrollment {
                    device_key_id: &device_key_id,
                    algorithm: "ed25519",
                    public_key: device_key_id.as_bytes(),
                    protection: "software",
                    evidence_verified: false,
                    signed_enrollment: b"placeholder",
                    enrolled_at: at,
                },
            )
            .unwrap();
        assert!(matches!(
            outcome,
            linkkeys::db::devices::EnrollmentOutcome::Enrolled(_)
        ));
        device_key_id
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
