//! Limits on `Attestation/deposit-claim`. The operation is anonymous, and to
//! verify a claim the server fetches the keys of the other domains that signed
//! it. These tests prove that:
//!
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
//! opens a socket. The rate-limit state is process-wide, so each test uses
//! its own peer addresses, accounts, and remote domain names.

mod common;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;

use common::data_factory::{create_user, DataMap};
use common::net::{CannedHttp, CannedRpc, StaticDns};
use csilgen_transport::rpc::{RpcRequest, RpcResponse};
use csilgen_transport::Status as RpcStatus;
use liblinkkeys::claims::{sign_claim, ClaimSigner, ClaimSpec};
use liblinkkeys::crypto::{self, SigningAlgorithm};
use liblinkkeys::generated::types::{
    Claim, ClaimSignature, DepositClaimRequest, DomainPublicKey, GetDomainKeysResponse,
    KeyAlgorithm, KeyUsage,
};
use linkkeys::db::models::PeerKey;
use linkkeys::db::DbPool;
use linkkeys::net::{DnsResolver, DomainRpc, Net, NetError};
use linkkeys::services::attestation::{MAX_DEPOSIT_SIGNATURES, MAX_DEPOSIT_SIGNER_DOMAINS};
use rocket::http::{ContentType, Status};
use rocket::local::asynchronous::Client;
use time::Duration;

const OUR_DOMAIN: &str = "deposit-limits.test";
const CLAIM_TYPE: &str = "age_over_21";

/// Status codes of the response envelope, as `RpcResponse::status.code()`.
const STATUS_OK: i32 = 0;

fn set_env() {
    // Every test in this file sets the same values, so the order of the
    // tests does not matter.
    std::env::set_var("DOMAIN_NAME", OUR_DOMAIN);
    std::env::set_var("DOMAIN_KEY_PASSPHRASE", "test-passphrase");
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
        client_cert: Option<(Vec<u8>, Vec<u8>)>,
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
    let (vk, sk) = crypto::generate_ed25519_keypair();
    let public_key = vk.as_bytes().to_vec();
    let now = liblinkkeys::timestamp::now_whole_seconds();
    Issuer {
        name: name.to_string(),
        key: DomainPublicKey {
            key_id: format!("{name}-sign-1"),
            fingerprint: crypto::fingerprint(&public_key),
            public_key,
            algorithm: KeyAlgorithm::Ed25519,
            key_usage: KeyUsage::Sign,
            signed_by_key_id: None,
            key_signature: None,
            created_at: now - Duration::days(30),
            expires_at: now + Duration::days(365),
            revoked_at: None,
        },
        private_key: sk.to_bytes().to_vec(),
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
    let claim_id = uuid::Uuid::now_v7().to_string();
    sign_claim(
        &ClaimSpec {
            claim_id: &claim_id,
            claim_type: CLAIM_TYPE,
            claim_value: b"true",
            user_id: subject_id,
            subject_domain: OUR_DOMAIN,
            expires_at: None,
            attested_at: liblinkkeys::timestamp::now_whole_seconds() - Duration::days(1),
        },
        &[ClaimSigner {
            domain: &issuer.name,
            key_id: &issuer.key.key_id,
            algorithm: SigningAlgorithm::Ed25519,
            private_key_bytes: &issuer.private_key,
        }],
    )
    .unwrap()
}

fn cache_issuer_key(pool: &DbPool, issuer: &Issuer) {
    pool.cache_peer_key(&PeerKey {
        domain: issuer.name.clone(),
        key_id: issuer.key.key_id.clone(),
        public_key: issuer.key.public_key.clone(),
        algorithm: "ed25519".to_string(),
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
        signature: vec![0_u8; 64],
    }
}

fn deposit_payload(claim: Claim) -> Vec<u8> {
    liblinkkeys::generated::encode_deposit_claim_request(&DepositClaimRequest { claim }).unwrap()
}

/// Dispatch one deposit with no outbound context, from the peer address
/// `source`. Returns the response envelope.
fn deposit_from(pool: &DbPool, source: &str, payload: Vec<u8>) -> RpcResponse {
    let envelope = RpcRequest::new("Attestation", "deposit-claim", payload)
        .encode()
        .unwrap();
    let bytes = linkkeys::tcp::dispatch_envelope_with_browser(
        &envelope,
        &Arc::new(AtomicBool::new(true)),
        pool,
        None,
        source,
    );
    RpcResponse::decode(&bytes).unwrap()
}

fn stored_count(pool: &DbPool, subject_id: &str) -> usize {
    pool.list_active_claims(subject_id)
        .unwrap()
        .iter()
        .filter(|c| c.claim_type == CLAIM_TYPE)
        .count()
}

// ---------------------------------------------------------------------------
// Caps on one claim
// ---------------------------------------------------------------------------

#[test]
fn a_claim_over_the_signing_domain_cap_is_refused_before_any_fetch() {
    set_env();
    let pool = common::create_test_pool();
    let user = create_user(&pool, &DataMap::new());
    let trusted = issuer("dl-cap-trusted.example");
    pool.add_trusted_issuer(CLAIM_TYPE, &trusted.name).unwrap();
    let (net, uses) = counting_net(&trusted);

    // A trusted issuer plus enough other domains to go one over the cap.
    let mut signatures = vec![signature(&trusted.name, &trusted.key.key_id)];
    for i in 0..MAX_DEPOSIT_SIGNER_DOMAINS {
        signatures.push(signature(&format!("dl-cap-{i}.example"), "k"));
    }
    let reply = linkkeys::tcp::dispatch_for_test_with_net(
        "Attestation",
        "deposit-claim",
        deposit_payload(claim_signed_by(&user.id, signatures)),
        None,
        &pool,
        &net,
    );

    assert_eq!(reply.status, RpcStatus::MalformedEnvelope.code() as i32);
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
    let pool = common::create_test_pool();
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
        let reply = linkkeys::tcp::dispatch_for_test_with_net(
            "Attestation",
            "deposit-claim",
            deposit_payload(claim_signed_by(&user.id, signatures)),
            None,
            &pool,
            &net,
        );
        assert_eq!(reply.status, RpcStatus::MalformedEnvelope.code() as i32);
    }
    assert_eq!(uses.load(Ordering::SeqCst), 0, "no DNS lookup or RPC call");
}

#[test]
fn a_claim_that_no_trusted_issuer_signed_causes_no_fetch() {
    set_env();
    let pool = common::create_test_pool();
    let user = create_user(&pool, &DataMap::new());
    // The net could serve the keys, but the domain is not a trusted issuer.
    let untrusted = issuer("dl-untrusted.example");
    let (net, uses) = counting_net(&untrusted);

    let reply = linkkeys::tcp::dispatch_for_test_with_net(
        "Attestation",
        "deposit-claim",
        deposit_payload(signed_claim(&untrusted, &user.id)),
        None,
        &pool,
        &net,
    );

    assert_eq!(reply.status, RpcStatus::Forbidden.code() as i32);
    assert_eq!(uses.load(Ordering::SeqCst), 0, "no DNS lookup or RPC call");
    assert_eq!(stored_count(&pool, &user.id), 0);
}

// ---------------------------------------------------------------------------
// A normal deposit
// ---------------------------------------------------------------------------

#[test]
fn a_normal_deposit_fetches_the_issuer_keys_and_stores_the_claim() {
    set_env();
    let pool = common::create_test_pool();
    let user = create_user(&pool, &DataMap::new());
    let trusted = issuer("dl-normal.example");
    pool.add_trusted_issuer(CLAIM_TYPE, &trusted.name).unwrap();
    let (net, uses) = counting_net(&trusted);

    // No cached key: the deposit must fetch it.
    let reply = linkkeys::tcp::dispatch_for_test_with_net(
        "Attestation",
        "deposit-claim",
        deposit_payload(signed_claim(&trusted, &user.id)),
        None,
        &pool,
        &net,
    );

    assert_eq!(reply.status, STATUS_OK);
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

// ---------------------------------------------------------------------------
// Rate limits
// ---------------------------------------------------------------------------

#[test]
fn the_per_peer_limit_refuses_after_its_burst() {
    set_env();
    let pool = common::create_test_pool();
    let source = "198.51.100.71";
    let other_source = "198.51.100.72";

    // The limit is checked before the request is decoded, so a payload that
    // does not decode still counts. 20 is the burst of the limit.
    for _ in 0..20 {
        let reply = deposit_from(&pool, source, vec![0xff]);
        assert_eq!(reply.status, RpcStatus::MalformedEnvelope);
    }
    let reply = deposit_from(&pool, source, vec![0xff]);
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
    let reply = deposit_from(&pool, other_source, vec![0xff]);
    assert_eq!(reply.status, RpcStatus::MalformedEnvelope);
}

#[test]
fn the_per_account_limit_refuses_after_its_burst_across_peer_addresses() {
    set_env();
    let pool = common::create_test_pool();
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
            sources[i % 2],
            deposit_payload(signed_claim(&trusted, &user.id)),
        );
        assert_eq!(reply.status, RpcStatus::Ok, "{:?}", reply.error);
    }
    let reply = deposit_from(
        &pool,
        "198.51.100.83",
        deposit_payload(signed_claim(&trusted, &user.id)),
    );
    assert_eq!(reply.status, RpcStatus::Unavailable);
    assert_eq!(stored_count(&pool, &user.id), 20);

    // Another account is not affected.
    let other = create_user(&pool, &DataMap::new());
    let reply = deposit_from(
        &pool,
        "198.51.100.83",
        deposit_payload(signed_claim(&trusted, &other.id)),
    );
    assert_eq!(reply.status, RpcStatus::Ok, "{:?}", reply.error);
}

#[test]
fn refused_deposits_do_not_use_the_budget_of_an_account() {
    set_env();
    let pool = common::create_test_pool();
    let user = create_user(&pool, &DataMap::new());
    let trusted = issuer("dl-refused.example");
    pool.add_trusted_issuer(CLAIM_TYPE, &trusted.name).unwrap();
    // No cached key and no outbound context: each signature fails to verify.
    for i in 0..25 {
        let reply = deposit_from(
            &pool,
            &format!("198.51.100.{}", 100 + i),
            deposit_payload(signed_claim(&trusted, &user.id)),
        );
        assert_eq!(reply.status, RpcStatus::Forbidden);
    }

    cache_issuer_key(&pool, &trusted);
    let reply = deposit_from(
        &pool,
        "198.51.100.99",
        deposit_payload(signed_claim(&trusted, &user.id)),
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
    let pool = common::create_test_pool();
    let user = create_user(&pool, &DataMap::new());
    let trusted = issuer("dl-https.example");
    pool.add_trusted_issuer(CLAIM_TYPE, &trusted.name).unwrap();
    let (net, uses) = counting_net(&trusted);
    let payload = deposit_payload(signed_claim(&trusted, &user.id));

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
