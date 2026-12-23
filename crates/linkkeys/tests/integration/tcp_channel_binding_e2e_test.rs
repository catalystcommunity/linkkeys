//! End-to-end tests of the TCP channel binding (docs/post-quantum-migration.md
//! §2.1) over real TLS on loopback: the REAL listener, handshake, message loop
//! and bind handling (`linkkeys::tcp::spawn_for_test_with_binding`), with a
//! throwaway server certificate, against the real client
//! (`linkkeys_rpc_client::BoundConnection`) and a raw client that sends
//! frames of its own.
//!
//! Client-domain pins come from a static DNS fake through an isolated pin
//! cache, so the tests share no process-wide state, except the two that use
//! the production proof key source (the warm signer cache), which take
//! `WARM_SIGNER`.

use crate::common;

use common::net::StaticDns;
use csilgen_transport::rpc::{RpcRequest, RpcResponse};
use csilgen_transport::Status;
use liblinkkeys::channel_binding::{EXPORTER_LABEL, EXPORTER_LEN};
use liblinkkeys::crypto::{self, SigningAlgorithm};
use liblinkkeys::generated::types::{ChannelBindRequest, ChannelBindingProof, ChannelBindingRole};
use linkkeys::db::DbPool;
use linkkeys::services::public_ratelimit::PublicReadLimiterConfig;
use linkkeys::tcp::binding::{BindingContext, ProofSigner};
use linkkeys::tcp::dns_pin_cache::{DnsPinCache, DnsPinCacheConfig};
use linkkeys::tcp::limits::TcpServerConfig;
use linkkeys::tcp::{self, tls, TestServer};
use linkkeys_rpc_client::{BoundConnection, ClientError, DomainIdentity};
use rustls::pki_types::ServerName;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

const SERVER_DOMAIN: &str = "idp-a.test";
const CLIENT_DOMAIN: &str = "idp-b.test";
const PASSPHRASE: &str = "test-passphrase";

/// The warm signer cache is process-wide; tests that read the server key
/// from the database run one at a time.
static WARM_SIGNER: Mutex<()> = Mutex::new(());

fn identity(domain: &str, algorithm: SigningAlgorithm) -> DomainIdentity {
    let (public_key, private_key) = crypto::generate_keypair(algorithm);
    DomainIdentity {
        domain: domain.to_string(),
        algorithm,
        public_key,
        private_key: zeroize::Zeroizing::new(private_key),
    }
}

fn fp(identity: &DomainIdentity) -> String {
    crypto::fingerprint(&identity.public_key)
}

fn config() -> TcpServerConfig {
    TcpServerConfig {
        max_connections: 100,
        listen_backlog: 128,
        handshake_timeout: Duration::from_secs(5),
        handshake_concurrency: 16,
        idle_timeout: Duration::from_secs(5),
        io_timeout: Duration::from_secs(5),
        max_inflight_frames: 4,
        write_queue_bound: 4,
        dns_sync_fallback_concurrency: 4,
        handshake_limiter: PublicReadLimiterConfig {
            per_source_capacity: 1_000_000.0,
            per_source_refill_per_sec: 1_000_000.0,
            global_capacity: 1_000_000.0,
            global_refill_per_sec: 1_000_000.0,
            overflow_capacity: 1_000_000.0,
            overflow_refill_per_sec: 1_000_000.0,
            distinct_source_threshold: 1_000_000,
            window_seconds: 60,
            ipv6_prefix_len: 64,
            trusted_proxies: Vec::new(),
            shard_count: 4,
        },
    }
}

/// DNS that pins `client` for `CLIENT_DOMAIN`.
fn client_dns(client: &DomainIdentity) -> StaticDns {
    StaticDns::new().with(
        &liblinkkeys::dns::linkkeys_dns_name(CLIENT_DOMAIN),
        &[&format!("v=lk1 fp={}", fp(client))],
    )
}

async fn spawn(db_pool: DbPool, dns: StaticDns, signer: ProofSigner) -> TestServer {
    let binding = BindingContext {
        dns: Arc::new(dns),
        pin_cache: Arc::new(DnsPinCache::new(DnsPinCacheConfig {
            positive_ttl: Duration::from_secs(300),
            negative_ttl: Duration::from_secs(30),
            max_entries: 100,
            max_concurrent_refreshes: 4,
        })),
        dns_lookups: Arc::new(tokio::sync::Semaphore::new(4)),
        signer,
    };
    tcp::spawn_for_test_with_binding(
        tls::build_server_config(SERVER_DOMAIN).unwrap(),
        db_pool,
        config(),
        binding,
    )
    .await
    .unwrap()
}

/// Open a [`BoundConnection`] (a blocking client) off the async runtime and
/// run `then` on it.
async fn with_bound<T: Send + 'static>(
    server: &TestServer,
    fingerprints: Vec<String>,
    identity: Option<DomainIdentity>,
    then: impl FnOnce(&mut BoundConnection<std::net::TcpStream>) -> T + Send + 'static,
) -> Result<T, ClientError> {
    let addr = server.addr;
    tokio::task::spawn_blocking(move || {
        let sock = std::net::TcpStream::connect(addr).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut conn =
            BoundConnection::open(sock, SERVER_DOMAIN, &fingerprints, identity.as_ref())?;
        Ok(then(&mut conn))
    })
    .await
    .unwrap()
}

// -- Raw client: frames of its own over the client TLS config --------------

struct Raw {
    tls: TlsStream<TcpStream>,
    exporter: [u8; EXPORTER_LEN],
}

async fn raw_connect(server: &TestServer) -> Raw {
    let sock = TcpStream::connect(server.addr).await.unwrap();
    let tls = TlsConnector::from(tls::client_config())
        .connect(ServerName::try_from(SERVER_DOMAIN).unwrap(), sock)
        .await
        .unwrap();
    let exporter = tls
        .get_ref()
        .1
        .export_keying_material([0u8; EXPORTER_LEN], EXPORTER_LABEL, None)
        .unwrap();
    Raw { tls, exporter }
}

impl Raw {
    async fn send(&mut self, service: &str, op: &str, payload: Vec<u8>) {
        let bytes = RpcRequest::new(service, op, payload).encode().unwrap();
        self.tls
            .write_all(&(bytes.len() as u32).to_be_bytes())
            .await
            .unwrap();
        self.tls.write_all(&bytes).await.unwrap();
        self.tls.flush().await.unwrap();
    }

    /// The next reply, or `None` when the server closed the connection.
    async fn recv(&mut self) -> Option<RpcResponse> {
        let mut len = [0u8; 4];
        tokio::time::timeout(Duration::from_secs(5), self.tls.read_exact(&mut len))
            .await
            .expect("the server neither replies nor closes")
            .ok()?;
        let mut buf = vec![0u8; u32::from_be_bytes(len) as usize];
        self.tls.read_exact(&mut buf).await.ok()?;
        Some(RpcResponse::decode(&buf).unwrap())
    }

    async fn bind(&mut self, client_proof: Option<ChannelBindingProof>) -> RpcResponse {
        let payload = liblinkkeys::generated::encode_channel_bind_request(&ChannelBindRequest {
            client_proof,
        })
        .unwrap();
        self.send("Handshake", "bind", payload).await;
        self.recv().await.expect("a bind reply")
    }

    fn client_proof(&self, identity: &DomainIdentity) -> ChannelBindingProof {
        identity
            .prove(ChannelBindingRole::Client, &self.exporter)
            .unwrap()
    }
}

// -- Client-domain probe -----------------------------------------------------

/// `Identity/get-user-info` checks that the connection's client domain is the
/// assertion audience. This returns an assertion for `CLIENT_DOMAIN`, signed
/// by a domain key of the server's database, as the request payload.
fn audience_probe(db_pool: &DbPool) -> Vec<u8> {
    let key = common::data_factory::create_domain_key(db_pool);
    let sk =
        crypto::decrypt_private_key(&key.private_key_encrypted, PASSPHRASE.as_bytes()).unwrap();
    let algorithm = linkkeys::conversions::stored_signing_algorithm(&key.algorithm).unwrap();
    let assertion = liblinkkeys::assertions::build_assertion(
        "no-such-user",
        SERVER_DOMAIN,
        CLIENT_DOMAIN,
        &uuid::Uuid::now_v7().to_string(),
        None,
        300,
        Vec::new(),
        common::test_app_ref(),
    );
    let signed =
        liblinkkeys::assertions::sign_assertion(&assertion, &key.id, algorithm, &sk).unwrap();
    let token = liblinkkeys::encoding::assertion_to_url_param(&signed).unwrap();
    liblinkkeys::generated::encode_get_user_info_request(
        &liblinkkeys::generated::types::GetUserInfoRequest {
            token: token.into_bytes(),
        },
    )
    .unwrap()
}

const NOT_AUDIENCE: &str = "Caller is not the assertion audience";

// -- Tests --------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bind_proves_the_server_and_negotiates_the_hybrid_group() {
    let server_id = identity(SERVER_DOMAIN, SigningAlgorithm::MlDsa65);
    let pins = vec![fp(&server_id)];
    let server = spawn(
        common::create_test_pool(),
        StaticDns::new(),
        ProofSigner::Fixed(Arc::new(server_id)),
    )
    .await;

    let (domain, group, hello) = with_bound(&server, pins, None, |conn| {
        let mut payload = Vec::new();
        ciborium::ser::into_writer(&serde_json::json!({"name": null}), &mut payload).unwrap();
        let hello = conn.call("Hello", "hello", payload, None).is_ok();
        (
            conn.server_domain().to_string(),
            conn.negotiated_group(),
            hello,
        )
    })
    .await
    .expect("the bind succeeds");
    assert_eq!(domain, SERVER_DOMAIN);
    assert_eq!(group, Some(rustls::NamedGroup::X25519MLKEM768));
    assert!(hello, "a request after the bind is served");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_with_the_wrong_fingerprints_sends_no_request() {
    let server_id = identity(SERVER_DOMAIN, SigningAlgorithm::MlDsa65);
    let impostor_pins = vec![fp(&identity(SERVER_DOMAIN, SigningAlgorithm::MlDsa65))];
    let server = spawn(
        common::create_test_pool(),
        StaticDns::new(),
        ProofSigner::Fixed(Arc::new(server_id)),
    )
    .await;

    let err = with_bound(&server, impostor_pins, None, |_| ())
        .await
        .expect_err("the client refuses the server proof");
    assert!(matches!(err, ClientError::Binding(_)), "{err}");
    // Let the server see the client's close.
    for _ in 0..50 {
        if server.metrics.open_connections() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        server.metrics.frames_processed(),
        1,
        "only the bind frame reached the server"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_good_client_proof_sets_the_client_domain() {
    let server_id = identity(SERVER_DOMAIN, SigningAlgorithm::MlDsa65);
    let client = identity(CLIENT_DOMAIN, SigningAlgorithm::MlDsa65);
    let pins = vec![fp(&server_id)];
    let db_pool = common::create_test_pool();
    let probe_unbound = audience_probe(&db_pool);
    let probe_bound = audience_probe(&db_pool);
    let server = spawn(
        db_pool,
        client_dns(&client),
        ProofSigner::Fixed(Arc::new(server_id)),
    )
    .await;

    // No bind: the connection is anonymous.
    let mut raw = raw_connect(&server).await;
    raw.send("Identity", "get-user-info", probe_unbound).await;
    let reply = raw.recv().await.unwrap();
    assert_eq!(reply.error.as_deref(), Some(NOT_AUDIENCE));

    // A verified client proof: the server confirms the domain, and later
    // requests on the connection carry it.
    let (confirmed, reply) = with_bound(&server, pins, Some(client), move |conn| {
        let confirmed = conn.client_domain().map(str::to_string);
        let reply = conn.call("Identity", "get-user-info", probe_bound, None);
        (confirmed, reply)
    })
    .await
    .expect("the bind with a client proof succeeds");
    assert_eq!(confirmed.as_deref(), Some(CLIENT_DOMAIN));
    match reply {
        Err(ClientError::ServerError { message, .. }) => assert_ne!(message, NOT_AUDIENCE),
        Err(other) => panic!("unexpected error {other}"),
        Ok(_) => {}
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_proof_with_an_unpinned_key_is_refused_and_closed() {
    let server_id = identity(SERVER_DOMAIN, SigningAlgorithm::MlDsa65);
    let pinned_client = identity(CLIENT_DOMAIN, SigningAlgorithm::MlDsa65);
    let other_key = identity(CLIENT_DOMAIN, SigningAlgorithm::MlDsa65);
    let server = spawn(
        common::create_test_pool(),
        client_dns(&pinned_client),
        ProofSigner::Fixed(Arc::new(server_id)),
    )
    .await;

    let mut raw = raw_connect(&server).await;
    let proof = raw.client_proof(&other_key);
    let reply = raw.bind(Some(proof)).await;
    assert_eq!(reply.status, Status::Unauthenticated);
    assert!(
        raw.recv().await.is_none(),
        "the server closes the connection"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_proof_from_another_session_is_refused() {
    let server_id = identity(SERVER_DOMAIN, SigningAlgorithm::MlDsa65);
    let client = identity(CLIENT_DOMAIN, SigningAlgorithm::MlDsa65);
    let server = spawn(
        common::create_test_pool(),
        client_dns(&client),
        ProofSigner::Fixed(Arc::new(server_id)),
    )
    .await;

    let mut first = raw_connect(&server).await;
    let captured = first.client_proof(&client);
    let reply = first.bind(Some(captured.clone())).await;
    assert_eq!(
        reply.status,
        Status::Ok,
        "the proof is good in its own session"
    );

    let mut second = raw_connect(&server).await;
    assert_ne!(first.exporter, second.exporter);
    let reply = second.bind(Some(captured)).await;
    assert_eq!(reply.status, Status::Unauthenticated);
    assert!(second.recv().await.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_bind_is_refused_and_closed() {
    let server_id = identity(SERVER_DOMAIN, SigningAlgorithm::MlDsa65);
    let pins = vec![fp(&server_id)];
    let server = spawn(
        common::create_test_pool(),
        StaticDns::new(),
        ProofSigner::Fixed(Arc::new(server_id)),
    )
    .await;

    let mut raw = raw_connect(&server).await;
    let reply = raw.bind(None).await;
    assert_eq!(reply.status, Status::Ok);
    let response = liblinkkeys::generated::decode_channel_bind_response(&reply.payload).unwrap();
    assert_eq!(response.client_domain, None);
    liblinkkeys::channel_binding::verify_proof(
        &response.server_proof,
        ChannelBindingRole::Server,
        Some(SERVER_DOMAIN),
        &raw.exporter,
        &pins,
    )
    .expect("the server proof covers this session");

    let reply = raw.bind(None).await;
    assert_eq!(reply.status, Status::Forbidden);
    assert!(
        raw.recv().await.is_none(),
        "the server closes the connection"
    );
}

/// The production proof key source: the server's active domain signing key
/// from the database, through the warm signer.
// The guard serializes the tests that share the process-wide warm signer.
// Each test has its own runtime, so a blocked lock cannot stall this one.
#[allow(clippy::await_holding_lock)]
async fn domain_key_server_proves(algorithm: SigningAlgorithm) {
    let _serial = WARM_SIGNER.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("DOMAIN_KEY_PASSPHRASE", PASSPHRASE);
    linkkeys::services::warm_signer::invalidate();
    let db_pool = common::create_test_pool();
    let (public_key, private_key) = crypto::generate_keypair(algorithm);
    let encrypted = crypto::encrypt_private_key(&private_key, PASSPHRASE.as_bytes()).unwrap();
    let fingerprint = crypto::fingerprint(&public_key);
    db_pool
        .create_domain_key(
            &public_key,
            &encrypted,
            &fingerprint,
            algorithm.key_algorithm().as_str(),
            liblinkkeys::timestamp::now_whole_milliseconds() + time::Duration::days(365),
        )
        .unwrap();
    let server = spawn(db_pool, StaticDns::new(), ProofSigner::DomainKeys).await;

    let result = with_bound(&server, vec![fingerprint], None, |_| ()).await;
    // Ed25519 verification follows the wall clock: refused after the sunset.
    if !algorithm.is_classical()
        || crypto::classical_accepted_at(&liblinkkeys::timestamp::now_whole_milliseconds())
    {
        result.expect("the proof of the active domain key verifies");
    } else {
        assert!(
            result.is_err(),
            "an Ed25519 proof is refused after the sunset"
        );
    }
    linkkeys::services::warm_signer::invalidate();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_active_ml_dsa_domain_key_proves_the_server() {
    domain_key_server_proves(SigningAlgorithm::MlDsa65).await;
}

/// Pre-migration: a domain whose DNS still pins Ed25519 keys signs its proof
/// with its Ed25519 active key.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_active_ed25519_domain_key_still_proves_the_server() {
    domain_key_server_proves(SigningAlgorithm::Ed25519).await;
}
