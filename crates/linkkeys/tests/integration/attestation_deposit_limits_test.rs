//! Limits on `Attestation/deposit-claim`. The operation is anonymous, and to
//! verify a claim the server fetches the keys of the other domains that signed
//! it. These tests prove that:
//!
//! - a deposit without a valid signing request of the subject gets the same
//!   reply for an account that exists and for one that does not exist;
//! - one signing request gives at most one stored claim of each claim type;
//! - a claim with too many signing domains or signatures is refused before
//!   any key fetch;
//! - a claim that no trusted issuer signed causes no key fetch;
//! - the per-peer limit refuses calls after its burst;
//! - the per-account limit refuses stored claims after its burst, also when
//!   the caller changes its address;
//! - a normal deposit still fetches the issuer keys and stores the claim;
//! - the HTTPS carrier (`POST /csil/v1/rpc`) never fetches keys for a deposit.
//!
//! DNS and CSIL-RPC come from canned fakes that count each use, so no test
//! opens a socket. Each test gives the dispatch its own rate limiters
//! ([`Limits`]), so no test uses the budget of another. The two tests that
//! go through the HTTPS route use the process-wide limiters for one or two
//! deposits each. The process environment is set one time (`set_env`).

use crate::common;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use common::data_factory::{create_domain_key, create_user, DataMap};
use common::net::{CannedHttp, CannedRpc, StaticDns};
use csilgen_transport::rpc::{RpcRequest, RpcResponse};
use csilgen_transport::Status as RpcStatus;
use liblinkkeys::claims::{sign_claim, ClaimSigner, ClaimSpec};
use liblinkkeys::crypto::{self, SigningAlgorithm};
use liblinkkeys::generated::types::{
    Claim, ClaimSignature, DepositClaimRequest, DomainPublicKey, GetDomainKeysResponse,
    KeyAlgorithm, KeyUsage, SignedSigningRequest,
};
use liblinkkeys::signing_request::{sign_signing_request, SigningRequestSpec};
use linkkeys::db::models::PeerKey;
use linkkeys::db::DbPool;
use linkkeys::net::{DnsResolver, DomainRpc, Net, NetError};
use linkkeys::services::attestation::{
    self, DEPOSIT_REFUSED, DEPOSIT_REQUEST_USED, MAX_DEPOSIT_SIGNATURES, MAX_DEPOSIT_SIGNER_DOMAINS,
};
use linkkeys::services::public_ratelimit::{
    deposit_claim_limiter_config, PublicReadLimiter, PublicReadLimiterConfig,
};
use linkkeys::services::ratelimit::RateLimiter;
use linkkeys::tcp::DepositLimiters;
use rocket::http::{ContentType, Status};
use rocket::local::asynchronous::Client;
use time::Duration;

const OUR_DOMAIN: &str = "deposit-limits.test";
const CLAIM_TYPE: &str = "age_over_21";

/// Set the process environment one time, before any test reads it. Every
/// test calls this first; `Once` makes the other tests wait until the one
/// write is done, so no test writes the environment while another reads it.
fn set_env() {
    static ENV: std::sync::Once = std::sync::Once::new();
    ENV.call_once(|| {
        std::env::set_var("DOMAIN_NAME", OUR_DOMAIN);
        std::env::set_var("DOMAIN_KEY_PASSPHRASE", "test-passphrase");
        // For the operator login of the same-domain issue test.
        std::env::set_var("ENABLE_PASSWORD_AUTH", "true");
    });
}

/// The deposit rate limiters of one test, so that no test uses the budget
/// of another. They have the production settings unless a test changes
/// them.
struct Limits {
    per_source: PublicReadLimiter,
    per_account: RateLimiter,
}

impl Limits {
    fn new() -> Self {
        Self::with_per_source(deposit_claim_limiter_config())
    }

    fn with_per_source(config: PublicReadLimiterConfig) -> Self {
        Limits {
            per_source: PublicReadLimiter::new(config),
            per_account: linkkeys::services::ratelimit::deposit_claim_subject_limiter(),
        }
    }

    fn limiters(&self) -> DepositLimiters<'_> {
        DepositLimiters {
            per_source: &self.per_source,
            per_account: &self.per_account,
        }
    }
}

/// A signing key of our own domain, decrypted once, to sign the signing
/// requests that a deposit carries.
struct Home {
    key_id: String,
    private_key: Vec<u8>,
}

/// A test pool with one signing key of our domain.
fn fixture() -> (DbPool, Home) {
    let pool = common::create_test_pool();
    let key = create_domain_key(&pool);
    let private_key =
        crypto::decrypt_private_key(&key.private_key_encrypted, b"test-passphrase").unwrap();
    (
        pool,
        Home {
            key_id: key.id,
            private_key: private_key.to_vec(),
        },
    )
}

/// A signing request that our domain signed: `subject` asks `issuer_domain`
/// for `types`. It expires `expires_in` from now (negative: expired).
fn request_signed_by(
    home: &Home,
    subject: &str,
    issuer_domain: &str,
    types: &[&str],
    expires_in: Duration,
) -> SignedSigningRequest {
    let types: Vec<String> = types.iter().map(|t| t.to_string()).collect();
    let now = liblinkkeys::timestamp::now_whole_seconds();
    sign_signing_request(
        &SigningRequestSpec {
            request_id: &uuid::Uuid::now_v7().to_string(),
            subject_user_id: subject,
            subject_domain: OUR_DOMAIN,
            issuer_domain,
            requested_claim_types: &types,
            nonce: &uuid::Uuid::now_v7().to_string(),
            issued_at: now - Duration::minutes(1),
            expires_at: now + expires_in,
            callback: None,
        },
        &[ClaimSigner {
            domain: OUR_DOMAIN,
            key_id: &home.key_id,
            algorithm: SigningAlgorithm::MlDsa65,
            private_key_bytes: &home.private_key,
        }],
    )
    .unwrap()
}

/// A live request of `subject` to `issuer` for `CLAIM_TYPE`.
fn request_for(home: &Home, subject: &str, issuer: &Issuer) -> SignedSigningRequest {
    request_signed_by(
        home,
        subject,
        &issuer.name,
        &[CLAIM_TYPE],
        Duration::hours(1),
    )
}

/// An empty request: what a caller with no request sends.
fn no_request() -> SignedSigningRequest {
    SignedSigningRequest {
        request: Vec::new(),
        signatures: Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// Counting network fakes
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct CountingDns {
    inner: StaticDns,
    uses: Arc<AtomicUsize>,
}

#[rocket::async_trait]
impl DnsResolver for CountingDns {
    async fn txt_lookup(&self, name: &str) -> Result<Vec<String>, NetError> {
        self.uses.fetch_add(1, Ordering::SeqCst);
        self.inner.txt_lookup(name).await
    }
}

#[derive(Debug)]
struct CountingRpc {
    inner: CannedRpc,
    uses: Arc<AtomicUsize>,
}

#[rocket::async_trait]
impl DomainRpc for CountingRpc {
    async fn call(
        &self,
        addr: &str,
        hostname: &str,
        fingerprints: Vec<String>,
        client_cert: Option<linkkeys_rpc_client::DomainIdentity>,
        service: &str,
        op: &str,
        payload: Vec<u8>,
        auth: Option<String>,
    ) -> Result<Vec<u8>, NetError> {
        self.uses.fetch_add(1, Ordering::SeqCst);
        self.inner
            .call(
                addr,
                hostname,
                fingerprints,
                client_cert,
                service,
                op,
                payload,
                auth,
            )
            .await
    }
}

struct Issuer {
    name: String,
    key: DomainPublicKey,
    private_key: Vec<u8>,
}

fn issuer(name: &str) -> Issuer {
    let (public_key, private_key) = crypto::generate_keypair(SigningAlgorithm::MlDsa65);
    let now = liblinkkeys::timestamp::now_whole_seconds();
    Issuer {
        name: name.to_string(),
        key: DomainPublicKey {
            key_id: format!("{name}-sign-1"),
            fingerprint: crypto::fingerprint(&public_key),
            public_key,
            algorithm: KeyAlgorithm::MlDsa65,
            key_usage: KeyUsage::Sign,
            signed_by_key_id: None,
            key_signature: None,
            created_at: now - Duration::days(30),
            expires_at: now + Duration::days(365),
            revoked_at: None,
        },
        private_key,
    }
}

/// A net that serves the DNS records and domain keys of `issuer`, and counts
/// each DNS lookup and each CSIL-RPC call. Any use counts as a key fetch.
fn counting_net(issuer: &Issuer) -> (Net, Arc<AtomicUsize>) {
    let uses = Arc::new(AtomicUsize::new(0));
    let dns = StaticDns::new()
        .with(
            &liblinkkeys::dns::linkkeys_dns_name(&issuer.name),
            &[&format!("v=lk1 fp={}", issuer.key.fingerprint)],
        )
        .with(
            &liblinkkeys::dns::linkkeys_apis_dns_name(&issuer.name),
            &[&format!("v=lk1 tcp={}", issuer.name)],
        );
    let rpc = CannedRpc::new().with(
        &issuer.name,
        "DomainKeys",
        "get-domain-keys",
        liblinkkeys::generated::encode_get_domain_keys_response(&GetDomainKeysResponse {
            domain: issuer.name.clone(),
            keys: vec![issuer.key.clone()],
            recent_revocations_available: None,
            successions: None,
        })
        .unwrap(),
    );
    let net = Net {
        dns: Arc::new(CountingDns {
            inner: dns,
            uses: uses.clone(),
        }),
        http: Arc::new(CannedHttp::new()),
        rpc: Arc::new(CountingRpc {
            inner: rpc,
            uses: uses.clone(),
        }),
    };
    (net, uses)
}

fn signed_claim(issuer: &Issuer, subject_id: &str) -> Claim {
    signed_claim_of_type(issuer, subject_id, CLAIM_TYPE)
}

fn signed_claim_of_type(issuer: &Issuer, subject_id: &str, claim_type: &str) -> Claim {
    let claim_id = uuid::Uuid::now_v7().to_string();
    sign_claim(
        &ClaimSpec {
            claim_id: &claim_id,
            claim_type,
            claim_value: b"true",
            user_id: subject_id,
            subject_domain: OUR_DOMAIN,
            expires_at: None,
            attested_at: liblinkkeys::timestamp::now_whole_seconds(),
        },
        &[ClaimSigner {
            domain: &issuer.name,
            key_id: &issuer.key.key_id,
            algorithm: SigningAlgorithm::MlDsa65,
            private_key_bytes: &issuer.private_key,
        }],
    )
    .unwrap()
}

/// A claim of `asked` about `subject`, co-signed by `cosigner`.
fn cosigned_claim(asked: &Issuer, cosigner: &Issuer, subject: &str) -> Claim {
    let mut claim = signed_claim(asked, subject);
    let cosigned = sign_claim(
        &ClaimSpec {
            claim_id: &claim.claim_id,
            claim_type: CLAIM_TYPE,
            claim_value: &claim.claim_value,
            user_id: subject,
            subject_domain: OUR_DOMAIN,
            expires_at: None,
            attested_at: claim.attested_at,
        },
        &[ClaimSigner {
            domain: &cosigner.name,
            key_id: &cosigner.key.key_id,
            algorithm: SigningAlgorithm::MlDsa65,
            private_key_bytes: &cosigner.private_key,
        }],
    )
    .unwrap();
    claim.signatures.extend(cosigned.signatures);
    claim
}

fn cache_issuer_key(pool: &DbPool, issuer: &Issuer) {
    pool.cache_peer_key(&PeerKey {
        domain: issuer.name.clone(),
        key_id: issuer.key.key_id.clone(),
        public_key: issuer.key.public_key.clone(),
        algorithm: "ml_dsa_65".to_string(),
        fingerprint: issuer.key.fingerprint.clone(),
        key_usage: "sign".to_string(),
        expires_at: issuer.key.expires_at,
        revoked_at: None,
    })
    .unwrap();
}

/// A claim with the given signatures. The signature bytes are not valid: the
/// limits must refuse the claim before any signature check.
fn claim_signed_by(subject_id: &str, signatures: Vec<ClaimSignature>) -> Claim {
    let now = liblinkkeys::timestamp::now_whole_seconds();
    Claim {
        claim_id: uuid::Uuid::now_v7().to_string(),
        user_id: subject_id.to_string(),
        claim_type: CLAIM_TYPE.to_string(),
        claim_value: b"true".to_vec(),
        signatures,
        attested_at: now,
        created_at: now,
        expires_at: None,
        revoked_at: None,
    }
}

fn signature(domain: &str, key_id: &str) -> ClaimSignature {
    ClaimSignature {
        domain: domain.to_string(),
        signed_by_key_id: key_id.to_string(),
        signature: vec![0_u8; crypto::ML_DSA_65_SIGNATURE_LEN],
    }
}

fn deposit_payload(claim: Claim, signing_request: SignedSigningRequest) -> Vec<u8> {
    liblinkkeys::generated::encode_deposit_claim_request(&DepositClaimRequest {
        claim,
        signing_request,
    })
    .unwrap()
}

/// A deposit of a claim of `issuer` about `subject`, with a live request of
/// `subject` for it.
fn requested_deposit(home: &Home, issuer: &Issuer, subject: &str) -> Vec<u8> {
    deposit_payload(
        signed_claim(issuer, subject),
        request_for(home, subject, issuer),
    )
}

/// Dispatch one deposit with no outbound context, from the peer address
/// `source`, with the limiters of the test. Returns the response envelope.
fn deposit_from(pool: &DbPool, limits: &Limits, source: &str, payload: Vec<u8>) -> RpcResponse {
    dispatch_deposit(pool, limits, source, payload, None)
}

/// Dispatch one deposit with an outbound context on `net`, as the TCP
/// carrier does.
fn deposit_with_net(pool: &DbPool, limits: &Limits, payload: Vec<u8>, net: &Net) -> RpcResponse {
    dispatch_deposit(pool, limits, "test-peer", payload, Some(net))
}

fn dispatch_deposit(
    pool: &DbPool,
    limits: &Limits,
    source: &str,
    payload: Vec<u8>,
    net: Option<&Net>,
) -> RpcResponse {
    let envelope = RpcRequest::new("Attestation", "deposit-claim", payload)
        .encode()
        .unwrap();
    let bytes =
        linkkeys::tcp::dispatch_deposit_for_test(&envelope, pool, source, net, &limits.limiters());
    RpcResponse::decode(&bytes).unwrap()
}

fn stored_count(pool: &DbPool, subject_id: &str) -> usize {
    stored_count_of_type(pool, subject_id, CLAIM_TYPE)
}

fn stored_count_of_type(pool: &DbPool, subject_id: &str, claim_type: &str) -> usize {
    pool.list_active_claims(subject_id)
        .unwrap()
        .iter()
        .filter(|c| c.claim_type == claim_type)
        .count()
}

// ---------------------------------------------------------------------------
// The signing request of the subject
// ---------------------------------------------------------------------------

/// Each failure that a caller without a valid signing request of the subject
/// can cause gets the same status and the same message for an account that
/// exists and for one that does not exist. The issuer is trusted and its key
/// is cached, so only the request decides.
#[test]
fn a_deposit_without_a_valid_request_gets_one_reply_for_real_and_missing_accounts() {
    set_env();
    let limits = Limits::new();
    let (pool, home) = fixture();
    let real = create_user(&pool, &DataMap::new()).id;
    let missing = uuid::Uuid::now_v7().to_string();
    let other_user = create_user(&pool, &DataMap::new()).id;
    let trusted = issuer("dl-oracle.example");
    pool.add_trusted_issuer(CLAIM_TYPE, &trusted.name).unwrap();
    cache_issuer_key(&pool, &trusted);
    // A key that is not a key of our domain.
    let (_, stranger_sk) = crypto::generate_keypair(SigningAlgorithm::MlDsa65);
    let stranger = Home {
        key_id: home.key_id.clone(),
        private_key: stranger_sk,
    };

    type Variant = fn(&Home, &Home, &Issuer, &str, &str) -> SignedSigningRequest;
    let variants: Vec<(&str, Variant)> = vec![
        ("no request", |_, _, _, _, _| no_request()),
        ("bytes that are not a request", |_, _, _, _, _| {
            SignedSigningRequest {
                request: vec![0xff, 0x00, 0x13],
                signatures: Vec::new(),
            }
        }),
        ("unsigned", |home, _, issuer, subject, _| {
            SignedSigningRequest {
                signatures: Vec::new(),
                ..request_for(home, subject, issuer)
            }
        }),
        (
            "signed with a key that is not ours",
            |_, stranger, issuer, subject, _| request_for(stranger, subject, issuer),
        ),
        ("signed by another domain", |home, _, issuer, subject, _| {
            let mut signed = request_for(home, subject, issuer);
            for s in &mut signed.signatures {
                s.domain = issuer.name.clone();
            }
            signed
        }),
        ("changed after signing", |home, _, issuer, subject, _| {
            let mut signed = request_signed_by(
                home,
                subject,
                &issuer.name,
                &["email_verified"],
                Duration::hours(1),
            );
            let mut request =
                liblinkkeys::generated::decode_signing_request(&signed.request).unwrap();
            request.requested_claim_types = vec![CLAIM_TYPE.to_string()];
            signed.request = liblinkkeys::generated::encode_signing_request(&request).unwrap();
            signed
        }),
        ("for another subject", |home, _, issuer, _, other| {
            request_for(home, other, issuer)
        }),
        ("for another issuer", |home, _, _, subject, _| {
            request_signed_by(
                home,
                subject,
                "dl-oracle-other.example",
                &[CLAIM_TYPE],
                Duration::hours(1),
            )
        }),
        ("expired", |home, _, issuer, subject, _| {
            request_signed_by(
                home,
                subject,
                &issuer.name,
                &[CLAIM_TYPE],
                -Duration::hours(1),
            )
        }),
        ("for another claim type", |home, _, issuer, subject, _| {
            request_signed_by(
                home,
                subject,
                &issuer.name,
                &["email_verified"],
                Duration::hours(1),
            )
        }),
    ];

    let mut source = 0;
    for (name, make) in variants {
        let mut replies = Vec::new();
        for subject in [&real, &missing] {
            source += 1;
            let request = make(&home, &stranger, &trusted, subject, &other_user);
            let reply = deposit_from(
                &pool,
                &limits,
                &format!("192.0.2.{source}"),
                deposit_payload(signed_claim(&trusted, subject), request),
            );
            replies.push((reply.status, reply.error));
        }
        assert_eq!(
            replies[0], replies[1],
            "{name}: same reply for both accounts"
        );
        assert_eq!(replies[0].0, RpcStatus::Forbidden, "{name}");
        assert_eq!(replies[0].1.as_deref(), Some(DEPOSIT_REFUSED), "{name}");
    }
    assert_eq!(stored_count(&pool, &real), 0);
}

/// We signed a request for an account that no longer exists. A valid
/// request then gets the same general refusal as a missing request.
#[test]
fn a_valid_request_for_a_deleted_account_gets_the_general_refusal() {
    set_env();
    let limits = Limits::new();
    let (pool, home) = fixture();
    let deleted = uuid::Uuid::now_v7().to_string();
    let trusted = issuer("dl-deleted.example");
    pool.add_trusted_issuer(CLAIM_TYPE, &trusted.name).unwrap();
    cache_issuer_key(&pool, &trusted);

    let reply = deposit_from(
        &pool,
        &limits,
        "192.0.2.201",
        requested_deposit(&home, &trusted, &deleted),
    );
    assert_eq!(reply.status, RpcStatus::Forbidden);
    assert_eq!(reply.error.as_deref(), Some(DEPOSIT_REFUSED));
}

#[test]
fn one_request_gives_one_claim_of_each_claim_type() {
    set_env();
    let limits = Limits::new();
    let (pool, home) = fixture();
    let user = create_user(&pool, &DataMap::new());
    let trusted = issuer("dl-replay.example");
    const OTHER_TYPE: &str = "email_verified";
    pool.add_trusted_issuer(CLAIM_TYPE, &trusted.name).unwrap();
    pool.add_trusted_issuer(OTHER_TYPE, &trusted.name).unwrap();
    cache_issuer_key(&pool, &trusted);
    let request = request_signed_by(
        &home,
        &user.id,
        &trusted.name,
        &[CLAIM_TYPE, OTHER_TYPE],
        Duration::hours(1),
    );

    let first = deposit_from(
        &pool,
        &limits,
        "192.0.2.211",
        deposit_payload(signed_claim(&trusted, &user.id), request.clone()),
    );
    assert_eq!(first.status, RpcStatus::Ok, "{:?}", first.error);

    // The same request and claim type again, with a new claim: refused.
    let replay = deposit_from(
        &pool,
        &limits,
        "192.0.2.212",
        deposit_payload(signed_claim(&trusted, &user.id), request.clone()),
    );
    assert_eq!(replay.status, RpcStatus::Forbidden);
    assert_eq!(replay.error.as_deref(), Some(DEPOSIT_REQUEST_USED));
    assert_eq!(stored_count(&pool, &user.id), 1);

    // The other claim type of the same request: stored.
    let second_type = deposit_from(
        &pool,
        &limits,
        "192.0.2.213",
        deposit_payload(
            signed_claim_of_type(&trusted, &user.id, OTHER_TYPE),
            request,
        ),
    );
    assert_eq!(second_type.status, RpcStatus::Ok, "{:?}", second_type.error);
    assert_eq!(stored_count_of_type(&pool, &user.id, OTHER_TYPE), 1);
    assert_eq!(stored_count(&pool, &user.id), 1);
}

/// The issuer that the user asked must be a trusted issuer of the claim
/// type. A trusted co-signer does not stand in for it.
#[test]
fn the_request_issuer_itself_must_be_trusted() {
    set_env();
    let limits = Limits::new();
    let (pool, home) = fixture();
    let user = create_user(&pool, &DataMap::new());
    let asked = issuer("dl-asked.example");
    let cosigner = issuer("dl-cosigner.example");
    pool.add_trusted_issuer(CLAIM_TYPE, &cosigner.name).unwrap();
    cache_issuer_key(&pool, &asked);
    cache_issuer_key(&pool, &cosigner);

    let claim = cosigned_claim(&asked, &cosigner, &user.id);

    let reply = deposit_from(
        &pool,
        &limits,
        "192.0.2.221",
        deposit_payload(claim, request_for(&home, &user.id, &asked)),
    );
    assert_eq!(reply.status, RpcStatus::Forbidden);
    assert_ne!(reply.error.as_deref(), Some(DEPOSIT_REFUSED));
    assert_eq!(stored_count(&pool, &user.id), 0);
}

/// The service function checks the request issuer itself, not only the
/// dispatch: a caller of `verify_and_store_attested` that skips the dispatch
/// check is still refused.
#[test]
fn the_service_refuses_a_request_issuer_that_is_not_trusted() {
    set_env();
    let (pool, home) = fixture();
    let user = create_user(&pool, &DataMap::new());
    let asked = issuer("dl-svc-asked.example");
    let cosigner = issuer("dl-svc-cosigner.example");
    pool.add_trusted_issuer(CLAIM_TYPE, &cosigner.name).unwrap();
    cache_issuer_key(&pool, &asked);
    cache_issuer_key(&pool, &cosigner);
    let claim = cosigned_claim(&asked, &cosigner, &user.id);
    let request =
        attestation::verify_deposit_request(&pool, &claim, &request_for(&home, &user.id, &asked))
            .expect("the request verifies");
    // A trusted co-signer passes the signer check.
    attestation::require_trusted_signer(&pool, &claim).expect("a trusted co-signer");

    let err = attestation::verify_and_store_attested(&pool, &claim, &request).unwrap_err();
    assert_eq!(err.code, 403);
    assert_ne!(err.message, DEPOSIT_REFUSED);
    assert_eq!(stored_count(&pool, &user.id), 0);
    assert!(!attestation::deposit_request_used(&pool, &request).unwrap());
}

// ---------------------------------------------------------------------------
// Caps on one claim
// ---------------------------------------------------------------------------

#[test]
fn a_claim_over_the_signing_domain_cap_is_refused_before_any_fetch() {
    set_env();
    let limits = Limits::new();
    let (pool, home) = fixture();
    let user = create_user(&pool, &DataMap::new());
    let trusted = issuer("dl-cap-trusted.example");
    pool.add_trusted_issuer(CLAIM_TYPE, &trusted.name).unwrap();
    let (net, uses) = counting_net(&trusted);

    // A trusted issuer plus enough other domains to go one over the cap.
    let mut signatures = vec![signature(&trusted.name, &trusted.key.key_id)];
    for i in 0..MAX_DEPOSIT_SIGNER_DOMAINS {
        signatures.push(signature(&format!("dl-cap-{i}.example"), "k"));
    }
    let reply = deposit_with_net(
        &pool,
        &limits,
        deposit_payload(
            claim_signed_by(&user.id, signatures),
            request_for(&home, &user.id, &trusted),
        ),
        &net,
    );

    assert_eq!(reply.status, RpcStatus::MalformedEnvelope);
    assert_eq!(uses.load(Ordering::SeqCst), 0, "no DNS lookup or RPC call");
    assert_eq!(stored_count(&pool, &user.id), 0);
}

#[test]
fn a_claim_at_the_signing_domain_cap_passes_the_cap() {
    set_env();
    let pool = common::create_test_pool();
    let user = create_user(&pool, &DataMap::new());

    // Exactly at the cap: the shape check accepts it.
    let signatures = (0..MAX_DEPOSIT_SIGNER_DOMAINS)
        .map(|i| signature(&format!("dl-at-cap-{i}.example"), "k"))
        .collect();
    let claim = claim_signed_by(&user.id, signatures);
    linkkeys::services::attestation::check_deposit_shape(&claim).expect("at the cap is allowed");
}

#[test]
fn a_claim_over_the_signature_cap_or_with_a_bad_domain_is_refused_before_any_fetch() {
    set_env();
    let limits = Limits::new();
    let (pool, home) = fixture();
    let user = create_user(&pool, &DataMap::new());
    let trusted = issuer("dl-sigcap.example");
    pool.add_trusted_issuer(CLAIM_TYPE, &trusted.name).unwrap();
    let (net, uses) = counting_net(&trusted);

    let too_many = (0..=MAX_DEPOSIT_SIGNATURES)
        .map(|i| signature(&trusted.name, &format!("k{i}")))
        .collect();
    let long_domain = vec![
        signature(&trusted.name, &trusted.key.key_id),
        signature(&format!("{}.example", "a".repeat(250)), "k"),
    ];
    let empty_domain = vec![
        signature(&trusted.name, &trusted.key.key_id),
        signature("", "k"),
    ];

    for signatures in [too_many, long_domain, empty_domain] {
        let reply = deposit_with_net(
            &pool,
            &limits,
            deposit_payload(
                claim_signed_by(&user.id, signatures),
                request_for(&home, &user.id, &trusted),
            ),
            &net,
        );
        assert_eq!(reply.status, RpcStatus::MalformedEnvelope);
    }
    assert_eq!(uses.load(Ordering::SeqCst), 0, "no DNS lookup or RPC call");
}

#[test]
fn a_claim_that_no_trusted_issuer_signed_causes_no_fetch() {
    set_env();
    let limits = Limits::new();
    let (pool, home) = fixture();
    let user = create_user(&pool, &DataMap::new());
    // The net could serve the keys, but the domain is not a trusted issuer.
    // The request is valid, so only the trust gate refuses.
    let untrusted = issuer("dl-untrusted.example");
    let (net, uses) = counting_net(&untrusted);

    let reply = deposit_with_net(
        &pool,
        &limits,
        requested_deposit(&home, &untrusted, &user.id),
        &net,
    );

    assert_eq!(reply.status, RpcStatus::Forbidden);
    assert_eq!(uses.load(Ordering::SeqCst), 0, "no DNS lookup or RPC call");
    assert_eq!(stored_count(&pool, &user.id), 0);
}

#[test]
fn a_deposit_without_a_valid_request_causes_no_fetch() {
    set_env();
    let limits = Limits::new();
    let (pool, _home) = fixture();
    let user = create_user(&pool, &DataMap::new());
    let trusted = issuer("dl-norequest.example");
    pool.add_trusted_issuer(CLAIM_TYPE, &trusted.name).unwrap();
    let (net, uses) = counting_net(&trusted);

    let reply = deposit_with_net(
        &pool,
        &limits,
        deposit_payload(signed_claim(&trusted, &user.id), no_request()),
        &net,
    );

    assert_eq!(reply.status, RpcStatus::Forbidden);
    assert_eq!(uses.load(Ordering::SeqCst), 0, "no DNS lookup or RPC call");
    assert_eq!(stored_count(&pool, &user.id), 0);
}

// ---------------------------------------------------------------------------
// A normal deposit
// ---------------------------------------------------------------------------

#[test]
fn a_normal_deposit_fetches_the_issuer_keys_and_stores_the_claim() {
    set_env();
    let limits = Limits::new();
    let (pool, home) = fixture();
    let user = create_user(&pool, &DataMap::new());
    let trusted = issuer("dl-normal.example");
    pool.add_trusted_issuer(CLAIM_TYPE, &trusted.name).unwrap();
    let (net, uses) = counting_net(&trusted);

    // No cached key: the deposit must fetch it.
    let reply = deposit_with_net(
        &pool,
        &limits,
        requested_deposit(&home, &trusted, &user.id),
        &net,
    );

    assert_eq!(reply.status, RpcStatus::Ok);
    assert!(
        liblinkkeys::generated::decode_deposit_claim_response(&reply.payload)
            .unwrap()
            .stored
    );
    assert!(
        uses.load(Ordering::SeqCst) > 0,
        "the issuer keys were fetched"
    );
    assert_eq!(stored_count(&pool, &user.id), 1);
}

#[test]
fn a_second_deposit_of_the_same_issuer_uses_the_key_cache() {
    set_env();
    let limits = Limits::new();
    let (pool, home) = fixture();
    let user = create_user(&pool, &DataMap::new());
    let trusted = issuer("dl-cached.example");
    pool.add_trusted_issuer(CLAIM_TYPE, &trusted.name).unwrap();
    let (net, uses) = counting_net(&trusted);

    let deposit = |pool: &DbPool| {
        deposit_with_net(
            pool,
            &limits,
            requested_deposit(&home, &trusted, &user.id),
            &net,
        )
    };

    assert_eq!(deposit(&pool).status, RpcStatus::Ok);
    let after_first = uses.load(Ordering::SeqCst);
    assert!(after_first > 0, "the first deposit fetched the issuer keys");

    for _ in 0..5 {
        assert_eq!(deposit(&pool).status, RpcStatus::Ok);
    }
    assert_eq!(
        uses.load(Ordering::SeqCst),
        after_first,
        "no more DNS lookups or RPC calls while the cache record is fresh"
    );
    assert_eq!(stored_count(&pool, &user.id), 6);
}

// ---------------------------------------------------------------------------
// Rate limits
// ---------------------------------------------------------------------------

#[test]
fn the_per_peer_limit_refuses_after_its_burst() {
    set_env();
    let limits = Limits::new();
    let pool = common::create_test_pool();
    let source = "198.51.100.71";
    let other_source = "198.51.100.72";

    // The limit is checked before the request is decoded, so a payload that
    // does not decode still counts. 20 is the burst of the limit.
    for _ in 0..20 {
        let reply = deposit_from(&pool, &limits, source, vec![0xff]);
        assert_eq!(reply.status, RpcStatus::MalformedEnvelope);
    }
    let reply = deposit_from(&pool, &limits, source, vec![0xff]);
    assert_eq!(reply.status, RpcStatus::Unavailable);
    assert!(
        reply
            .error
            .as_deref()
            .unwrap_or_default()
            .starts_with("Rate limited"),
        "{:?}",
        reply.error
    );

    // Another peer has its own budget.
    let reply = deposit_from(&pool, &limits, other_source, vec![0xff]);
    assert_eq!(reply.status, RpcStatus::MalformedEnvelope);
}

/// The global bucket counts every source: new peer addresses do not get
/// past it.
#[test]
fn the_global_limit_refuses_new_peer_addresses_after_its_burst() {
    set_env();
    let pool = common::create_test_pool();
    let limits = Limits::with_per_source(PublicReadLimiterConfig {
        global_capacity: 3.0,
        global_refill_per_sec: 0.0001,
        ..deposit_claim_limiter_config()
    });
    for i in 0..3 {
        let reply = deposit_from(
            &pool,
            &limits,
            &format!("198.51.100.{}", 10 + i),
            vec![0xff],
        );
        assert_eq!(reply.status, RpcStatus::MalformedEnvelope);
    }
    let reply = deposit_from(&pool, &limits, "198.51.100.20", vec![0xff]);
    assert_eq!(reply.status, RpcStatus::Unavailable);
    assert!(reply
        .error
        .as_deref()
        .unwrap_or_default()
        .starts_with("Rate limited"));
    assert_eq!(limits.per_source.rejected_global(), 1);
    assert_eq!(limits.per_source.rejected_per_source(), 0);
}

/// When the window holds the most distinct sources, each new source draws
/// on the one shared overflow bucket. A known source keeps its own bucket.
#[test]
fn new_peer_addresses_share_the_overflow_bucket_in_protection_mode() {
    set_env();
    let pool = common::create_test_pool();
    let limits = Limits::with_per_source(PublicReadLimiterConfig {
        distinct_source_threshold: 2,
        window_seconds: 3600,
        overflow_capacity: 1.0,
        overflow_refill_per_sec: 0.0001,
        ..deposit_claim_limiter_config()
    });
    // Two sources fill the window.
    for source in ["198.51.100.31", "198.51.100.32"] {
        let reply = deposit_from(&pool, &limits, source, vec![0xff]);
        assert_eq!(reply.status, RpcStatus::MalformedEnvelope);
    }
    // The third source takes the one overflow token; the fourth finds none.
    let reply = deposit_from(&pool, &limits, "198.51.100.33", vec![0xff]);
    assert_eq!(reply.status, RpcStatus::MalformedEnvelope);
    let reply = deposit_from(&pool, &limits, "198.51.100.34", vec![0xff]);
    assert_eq!(reply.status, RpcStatus::Unavailable);
    assert_eq!(limits.per_source.rejected_overflow(), 1);
    // A source in the window is not affected.
    let reply = deposit_from(&pool, &limits, "198.51.100.31", vec![0xff]);
    assert_eq!(reply.status, RpcStatus::MalformedEnvelope);
}

#[test]
fn the_per_account_limit_refuses_after_its_burst_across_peer_addresses() {
    set_env();
    let limits = Limits::new();
    let (pool, home) = fixture();
    let user = create_user(&pool, &DataMap::new());
    let trusted = issuer("dl-account.example");
    pool.add_trusted_issuer(CLAIM_TYPE, &trusted.name).unwrap();
    cache_issuer_key(&pool, &trusted);

    // 20 stored claims, from two peer addresses so that the per-peer limit
    // (also 20) does not stop the calls first.
    let sources = ["198.51.100.81", "198.51.100.82"];
    for i in 0..20 {
        let reply = deposit_from(
            &pool,
            &limits,
            sources[i % 2],
            requested_deposit(&home, &trusted, &user.id),
        );
        assert_eq!(reply.status, RpcStatus::Ok, "{:?}", reply.error);
    }
    let reply = deposit_from(
        &pool,
        &limits,
        "198.51.100.83",
        requested_deposit(&home, &trusted, &user.id),
    );
    assert_eq!(reply.status, RpcStatus::Unavailable);
    assert_eq!(stored_count(&pool, &user.id), 20);

    // Another account is not affected.
    let other = create_user(&pool, &DataMap::new());
    let reply = deposit_from(
        &pool,
        &limits,
        "198.51.100.83",
        requested_deposit(&home, &trusted, &other.id),
    );
    assert_eq!(reply.status, RpcStatus::Ok, "{:?}", reply.error);
}

#[test]
fn concurrent_deposits_do_not_store_more_than_the_budget_of_an_account() {
    set_env();
    let limits = Limits::new();
    let (pool, home) = fixture();
    let user = create_user(&pool, &DataMap::new());
    let trusted = issuer("dl-concurrent.example");
    pool.add_trusted_issuer(CLAIM_TYPE, &trusted.name).unwrap();
    cache_issuer_key(&pool, &trusted);

    // 60 deposits at the same time, each from its own peer address and with
    // its own request. The budget of the account is 20.
    let payloads: Vec<Vec<u8>> = (0..60)
        .map(|_| requested_deposit(&home, &trusted, &user.id))
        .collect();
    let barrier = std::sync::Barrier::new(payloads.len());
    let stored = std::thread::scope(|scope| {
        let handles: Vec<_> = payloads
            .into_iter()
            .enumerate()
            .map(|(i, payload)| {
                let pool = &pool;
                let limits = &limits;
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    let reply =
                        deposit_from(pool, limits, &format!("203.0.113.{}", i + 1), payload);
                    reply.status == RpcStatus::Ok
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|ok| *ok)
            .count()
    });

    assert_eq!(stored, 20, "exactly the budget is stored");
    assert_eq!(stored_count(&pool, &user.id), 20);
}

/// Concurrent deposits of one request and one claim type store one claim.
#[test]
fn concurrent_replays_of_one_request_store_one_claim() {
    set_env();
    let limits = Limits::new();
    let (pool, home) = fixture();
    let user = create_user(&pool, &DataMap::new());
    let trusted = issuer("dl-concurrent-replay.example");
    pool.add_trusted_issuer(CLAIM_TYPE, &trusted.name).unwrap();
    cache_issuer_key(&pool, &trusted);
    let request = request_for(&home, &user.id, &trusted);

    let payloads: Vec<Vec<u8>> = (0..10)
        .map(|_| deposit_payload(signed_claim(&trusted, &user.id), request.clone()))
        .collect();
    let barrier = std::sync::Barrier::new(payloads.len());
    let stored = std::thread::scope(|scope| {
        let handles: Vec<_> = payloads
            .into_iter()
            .enumerate()
            .map(|(i, payload)| {
                let pool = &pool;
                let limits = &limits;
                let barrier = &barrier;
                scope.spawn(move || {
                    barrier.wait();
                    let reply =
                        deposit_from(pool, limits, &format!("203.0.113.{}", 100 + i), payload);
                    reply.status == RpcStatus::Ok
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(|ok| *ok)
            .count()
    });

    assert_eq!(stored, 1);
    assert_eq!(stored_count(&pool, &user.id), 1);
}

#[test]
fn refused_deposits_do_not_use_the_budget_of_an_account() {
    set_env();
    let limits = Limits::new();
    let (pool, home) = fixture();
    let user = create_user(&pool, &DataMap::new());
    let trusted = issuer("dl-refused.example");
    pool.add_trusted_issuer(CLAIM_TYPE, &trusted.name).unwrap();
    // One request for all the calls: a refused deposit does not use it.
    let request = request_for(&home, &user.id, &trusted);
    // No cached key and no outbound context: each signature fails to verify.
    for i in 0..25 {
        let reply = deposit_from(
            &pool,
            &limits,
            &format!("198.51.100.{}", 100 + i),
            deposit_payload(signed_claim(&trusted, &user.id), request.clone()),
        );
        assert_eq!(reply.status, RpcStatus::Forbidden);
    }

    cache_issuer_key(&pool, &trusted);
    let reply = deposit_from(
        &pool,
        &limits,
        "198.51.100.99",
        deposit_payload(signed_claim(&trusted, &user.id), request),
    );
    assert_eq!(reply.status, RpcStatus::Ok, "{:?}", reply.error);
}

// ---------------------------------------------------------------------------
// The HTTPS carrier
// ---------------------------------------------------------------------------

/// `dispatch_http` drops the outbound context for the `Attestation` service.
/// A deposit over `POST /csil/v1/rpc` must not fetch keys, also when the net
/// could serve them. The same claim over TCP fetches them (see
/// `a_normal_deposit_fetches_the_issuer_keys_and_stores_the_claim`).
#[rocket::async_test]
async fn a_deposit_over_https_does_not_fetch_keys() {
    set_env();
    let (pool, home) = fixture();
    let user = create_user(&pool, &DataMap::new());
    let trusted = issuer("dl-https.example");
    pool.add_trusted_issuer(CLAIM_TYPE, &trusted.name).unwrap();
    let (net, uses) = counting_net(&trusted);
    let payload = requested_deposit(&home, &trusted, &user.id);

    let config = rocket::Config {
        secret_key: rocket::config::SecretKey::derive_from(&[7_u8; 64]),
        ..rocket::Config::debug_default()
    };
    let rocket =
        linkkeys::web::build_rocket(pool.clone(), Arc::new(AtomicBool::new(true)), net, config);
    let client = Client::tracked(rocket).await.expect("Rocket client");

    let response = client
        .post("/csil/v1/rpc")
        .header(ContentType::new("application", "cbor"))
        .body(
            RpcRequest::new("Attestation", "deposit-claim", payload)
                .encode()
                .unwrap(),
        )
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    let reply = RpcResponse::decode(&response.into_bytes().await.unwrap()).unwrap();

    // The key is not cached and was not fetched, so the signature does not
    // verify and nothing is stored.
    assert_eq!(reply.status, RpcStatus::Forbidden, "{:?}", reply.error);
    assert_eq!(uses.load(Ordering::SeqCst), 0, "no DNS lookup or RPC call");
    assert_eq!(stored_count(&pool, &user.id), 0);
}

// ---------------------------------------------------------------------------
// Same-domain issue and deposit, end to end
// ---------------------------------------------------------------------------

/// An RPC fake that serves our domain keys and sends `deposit-claim` to the
/// real dispatch of `pool`, as our own TCP endpoint would.
struct LoopbackRpc {
    pool: DbPool,
    keys: Vec<u8>,
    limits: Limits,
}

impl std::fmt::Debug for LoopbackRpc {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LoopbackRpc")
    }
}

#[rocket::async_trait]
impl DomainRpc for LoopbackRpc {
    async fn call(
        &self,
        _addr: &str,
        _hostname: &str,
        _fingerprints: Vec<String>,
        _client_cert: Option<linkkeys_rpc_client::DomainIdentity>,
        service: &str,
        op: &str,
        payload: Vec<u8>,
        _auth: Option<String>,
    ) -> Result<Vec<u8>, NetError> {
        match (service, op) {
            ("DomainKeys", "get-domain-keys") => Ok(self.keys.clone()),
            ("Attestation", "deposit-claim") => {
                let reply = deposit_from(&self.pool, &self.limits, "192.0.2.250", payload);
                if reply.status == RpcStatus::Ok {
                    Ok(reply.payload)
                } else {
                    Err(NetError(reply.error.unwrap_or_default()))
                }
            }
            _ => Err(NetError(format!("no fake for {service}/{op}"))),
        }
    }
}

/// An operator of our domain answers a request of one of our own users. The
/// claim goes through the deposit with the request, and a second issue for
/// the same request and claim type gets a hand-off instead of a second
/// stored claim.
#[rocket::async_test]
async fn a_same_domain_issue_deposits_with_the_request_once_per_claim_type() {
    set_env();
    let (pool, _home) = fixture();
    pool.add_trusted_issuer(CLAIM_TYPE, OUR_DOMAIN).unwrap();
    let subject = create_user(&pool, &DataMap::new());
    let mut overrides = DataMap::new();
    overrides.insert("username".to_string(), serde_json::json!("operator"));
    let operator = create_user(&pool, &overrides);
    let password = "correct horse battery staple";
    let hash = linkkeys::services::password::hash_for_storage(password).unwrap();
    common::data_factory::create_auth_credential(&pool, &operator.id, "password", &hash);
    common::data_factory::create_relation(
        &pool,
        "user",
        &operator.id,
        "manage_claims",
        "domain",
        OUR_DOMAIN,
    );

    let our_keys: Vec<DomainPublicKey> = pool
        .list_active_domain_keys()
        .unwrap()
        .iter()
        .map(Into::into)
        .collect();
    let dns = StaticDns::new()
        .with(
            &liblinkkeys::dns::linkkeys_dns_name(OUR_DOMAIN),
            &[&format!("v=lk1 fp={}", our_keys[0].fingerprint)],
        )
        .with(
            &liblinkkeys::dns::linkkeys_apis_dns_name(OUR_DOMAIN),
            &[&format!("v=lk1 tcp={OUR_DOMAIN}")],
        );
    let net = Net {
        dns: Arc::new(dns),
        http: Arc::new(CannedHttp::new()),
        rpc: Arc::new(LoopbackRpc {
            pool: pool.clone(),
            keys: liblinkkeys::generated::encode_get_domain_keys_response(&GetDomainKeysResponse {
                domain: OUR_DOMAIN.to_string(),
                keys: our_keys,
                recent_revocations_available: None,
                successions: None,
            })
            .unwrap(),
            limits: Limits::new(),
        }),
    };

    let signed = linkkeys::services::attestation::mint_signing_request(
        &pool,
        &subject.id,
        OUR_DOMAIN,
        &[CLAIM_TYPE.to_string()],
    )
    .unwrap();
    use base64ct::Encoding as _;
    let request_text = base64ct::Base64UrlUnpadded::encode_string(
        &liblinkkeys::generated::encode_signed_signing_request(&signed).unwrap(),
    );

    let rocket = linkkeys::web::build_rocket(
        pool.clone(),
        Arc::new(AtomicBool::new(true)),
        net,
        rocket::Config {
            secret_key: rocket::config::SecretKey::derive_from(&[9_u8; 64]),
            ..rocket::Config::debug_default()
        },
    );
    let client = Client::tracked(rocket).await.expect("Rocket client");
    let call = |service: &'static str, op: &'static str, payload: Vec<u8>| {
        let client = &client;
        async move {
            let response = client
                .post("/csil/v1/rpc")
                .header(ContentType::new("application", "cbor"))
                .header(rocket::http::Header::new("Host", OUR_DOMAIN))
                .header(rocket::http::Header::new(
                    "Origin",
                    format!("https://{OUR_DOMAIN}"),
                ))
                .body(RpcRequest::new(service, op, payload).encode().unwrap())
                .dispatch()
                .await;
            assert_eq!(response.status(), Status::Ok);
            RpcResponse::decode(&response.into_bytes().await.unwrap()).unwrap()
        }
    };
    let login = call(
        "Session",
        "login-password",
        liblinkkeys::generated::encode_session_password_login_request(
            &liblinkkeys::generated::types::SessionPasswordLoginRequest {
                username: format!("operator@{OUR_DOMAIN}"),
                password: password.to_string(),
            },
        )
        .unwrap(),
    )
    .await;
    assert_eq!(login.status, RpcStatus::Ok, "{:?}", login.error);

    let issue = || {
        liblinkkeys::generated::encode_issue_for_signing_request_request(
            &liblinkkeys::generated::types::IssueForSigningRequestRequest {
                signed_request: request_text.clone(),
                claim_types: vec![CLAIM_TYPE.to_string()],
                claim_values: vec!["true".to_string()],
            },
        )
        .unwrap()
    };
    let outcome = |reply: &RpcResponse| {
        assert_eq!(reply.status, RpcStatus::Ok, "{:?}", reply.error);
        let issued =
            liblinkkeys::generated::decode_issue_for_signing_request_response(&reply.payload)
                .unwrap();
        assert_eq!(issued.results.len(), 1);
        (
            issued.results[0].outcome.as_str().to_string(),
            issued.results[0].message.clone(),
        )
    };

    let first = call("BrowserIssuer", "issue-for-signing-request", issue()).await;
    assert_eq!(outcome(&first).0, "deposited");
    assert_eq!(stored_count(&pool, &subject.id), 1);

    let second = call("BrowserIssuer", "issue-for-signing-request", issue()).await;
    let (second_outcome, message) = outcome(&second);
    assert_eq!(second_outcome, "handoff");
    assert!(
        message.unwrap_or_default().contains(DEPOSIT_REQUEST_USED),
        "the hand-off says why"
    );
    assert_eq!(stored_count(&pool, &subject.id), 1);
}
