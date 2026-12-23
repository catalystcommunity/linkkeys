//! The HTTPS carrier `POST /csil/v1/rpc` gives the shared dispatcher the
//! outbound context, as the TCP carrier does. Thus an application that can use
//! only HTTPS can use the ops of its RP server that call another domain.
//!
//! The tests drive the real Rocket routes with a local client. DNS and
//! CSIL-RPC to other domains come from the canned `Net` seam, so no test opens
//! a socket. Each test uses its own remote domain names, because the
//! domain-key cache and its fetch coalescing are process-wide.

use crate::common;

use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use common::data_factory::{create_auth_credential, create_relation, create_user, DataMap};
use common::net::{net_with_rpc, CannedRpc, StaticDns};
use csilgen_transport::rpc::{RpcRequest, RpcResponse};
use csilgen_transport::Status as RpcStatus;
use liblinkkeys::claims::{sign_claim, ClaimSigner, ClaimSpec};
use liblinkkeys::crypto::{self, SigningAlgorithm};
use liblinkkeys::generated::types::{
    Claim, ClaimCheckStatus, DomainPublicKey, EmptyRequest, GetDomainKeysResponse, KeyAlgorithm,
    KeyUsage, RpCacheStatus, RpResolveDomainKeysRequest, RpVerifyClaimsRequest,
};
use linkkeys::net::Net;
use linkkeys::services::auth;
use rocket::http::{ContentType, Header, Status};
use rocket::local::asynchronous::Client;
use time::Duration;

const DOMAIN: &str = "web-rpc-outbound.test";
const USER_ID: &str = "4d1c8f6e-2b7a-4f0e-9c3d-6a5b4c3d2e1f";

struct Remote {
    name: String,
    key: DomainPublicKey,
    private_key: Vec<u8>,
}

fn remote(name: &str) -> Remote {
    let (public_key, sk) = crypto::generate_keypair(crypto::SigningAlgorithm::MlDsa65);
    let now = liblinkkeys::timestamp::now_whole_seconds();
    Remote {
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
        private_key: sk.clone(),
    }
}

/// A net that serves the DNS records and the domain keys of `remote`.
fn net_for(remote: &Remote) -> Net {
    let dns = StaticDns::new()
        .with(
            &liblinkkeys::dns::linkkeys_dns_name(&remote.name),
            &[&format!("v=lk1 fp={}", remote.key.fingerprint)],
        )
        .with(
            &liblinkkeys::dns::linkkeys_apis_dns_name(&remote.name),
            &[&format!("v=lk1 tcp={}", remote.name)],
        );
    let rpc = CannedRpc::new().with(
        &remote.name,
        "DomainKeys",
        "get-domain-keys",
        liblinkkeys::generated::encode_get_domain_keys_response(&GetDomainKeysResponse {
            domain: remote.name.clone(),
            keys: vec![remote.key.clone()],
            recent_revocations_available: None,
            successions: None,
        })
        .unwrap(),
    );
    net_with_rpc(dns, rpc)
}

fn signed_claim(remote: &Remote) -> Claim {
    sign_claim(
        &ClaimSpec {
            claim_id: "c-email",
            claim_type: "email",
            claim_value: b"me@example.test",
            user_id: USER_ID,
            subject_domain: &remote.name,
            expires_at: None,
            attested_at: liblinkkeys::timestamp::now_whole_seconds() - Duration::days(1),
        },
        &[ClaimSigner {
            domain: &remote.name,
            key_id: &remote.key.key_id,
            algorithm: SigningAlgorithm::MlDsa65,
            private_key_bytes: &remote.private_key,
        }],
    )
    .unwrap()
}

/// A user with an API key. With `api_access`, the user also gets the relation
/// that the `Rp` service requires.
fn user_with_key(pool: &linkkeys::db::DbPool, api_access: bool) -> (String, String) {
    let user = create_user(pool, &DataMap::new());
    let (api_key, hash) = auth::generate_api_key(&user.id);
    create_auth_credential(pool, &user.id, auth::CREDENTIAL_TYPE_API_KEY, &hash);
    if api_access {
        create_relation(pool, "user", &user.id, "api_access", "domain", DOMAIN);
    }
    (user.id, api_key)
}

async fn client(pool: linkkeys::db::DbPool, net: Net) -> Client {
    std::env::set_var("DOMAIN_NAME", DOMAIN);
    std::env::set_var("DOMAIN_KEY_PASSPHRASE", "test-passphrase");
    let config = rocket::Config {
        secret_key: rocket::config::SecretKey::derive_from(&[9_u8; 64]),
        ..rocket::Config::debug_default()
    };
    let rocket = linkkeys::web::build_rocket(pool, Arc::new(AtomicBool::new(true)), net, config);
    Client::tracked(rocket).await.expect("Rocket client")
}

/// POST one envelope to `/csil/v1/rpc`. `same_origin` adds the headers of a
/// same-origin browser request; an application sends neither.
async fn call(
    client: &Client,
    service: &str,
    op: &str,
    payload: Vec<u8>,
    auth: Option<&str>,
    same_origin: bool,
) -> RpcResponse {
    let mut request = RpcRequest::new(service, op, payload);
    if let Some(key) = auth {
        request = request.with_auth(key);
    }
    let mut post = client
        .post("/csil/v1/rpc")
        .header(ContentType::new("application", "cbor"))
        .body(request.encode().unwrap());
    if same_origin {
        post = post
            .header(Header::new("Host", DOMAIN))
            .header(Header::new("Origin", format!("https://{DOMAIN}")));
    }
    let response = post.dispatch().await;
    assert_eq!(response.status(), Status::Ok);
    RpcResponse::decode(&response.into_bytes().await.unwrap()).unwrap()
}

fn verify_claims_payload(remote: &Remote) -> Vec<u8> {
    liblinkkeys::generated::encode_rp_verify_claims_request(&RpVerifyClaimsRequest {
        subject_domain: remote.name.clone(),
        user_id: USER_ID.to_string(),
        claims: vec![signed_claim(remote)],
    })
    .unwrap()
}

#[rocket::async_test]
async fn rp_resolve_domain_keys_works_over_https() {
    let pool = common::create_test_pool();
    let (_, api_key) = user_with_key(&pool, true);
    let peer = remote("wro-resolve.example");
    let client = client(pool, net_for(&peer)).await;

    let response = call(
        &client,
        "Rp",
        "resolve-domain-keys",
        liblinkkeys::generated::encode_rp_resolve_domain_keys_request(
            &RpResolveDomainKeysRequest {
                domain: peer.name.clone(),
                max_cache_age_seconds: None,
            },
        )
        .unwrap(),
        Some(&api_key),
        false,
    )
    .await;
    assert_eq!(response.status, RpcStatus::Ok, "{:?}", response.error);
    let body =
        liblinkkeys::generated::decode_rp_resolve_domain_keys_response(&response.payload).unwrap();
    assert_eq!(body.domain, peer.name);
    // Refreshed: the keys came from the canned home domain, so the onward
    // call really ran.
    assert_eq!(body.cache_status, RpCacheStatus::Refreshed);
    assert_eq!(body.keys.len(), 1);
    assert_eq!(body.keys[0].key_id, peer.key.key_id);
}

#[rocket::async_test]
async fn rp_verify_claims_works_over_https() {
    let pool = common::create_test_pool();
    let (_, api_key) = user_with_key(&pool, true);
    let peer = remote("wro-verify.example");
    let client = client(pool, net_for(&peer)).await;

    let response = call(
        &client,
        "Rp",
        "verify-claims",
        verify_claims_payload(&peer),
        Some(&api_key),
        false,
    )
    .await;
    assert_eq!(response.status, RpcStatus::Ok, "{:?}", response.error);
    let body = liblinkkeys::generated::decode_rp_verify_claims_response(&response.payload).unwrap();
    assert_eq!(body.checks.len(), 1);
    let check = &body.checks[0];
    assert_eq!(check.claim_status, ClaimCheckStatus::Valid);
    assert!(check.verified);
    assert_eq!(check.signing_domains.len(), 1);
    assert_eq!(check.signing_domains[0].domain, peer.name);
    assert_eq!(check.signing_domains[0].status, ClaimCheckStatus::Valid);
}

#[rocket::async_test]
async fn rp_over_https_refuses_a_call_without_an_api_key() {
    let pool = common::create_test_pool();
    let peer = remote("wro-nokey.example");
    let client = client(pool, net_for(&peer)).await;

    for same_origin in [false, true] {
        let response = call(
            &client,
            "Rp",
            "verify-claims",
            verify_claims_payload(&peer),
            None,
            same_origin,
        )
        .await;
        assert_eq!(response.status, RpcStatus::Forbidden);
        assert_eq!(response.error.as_deref(), Some("Authentication required"));
    }
}

#[rocket::async_test]
async fn rp_over_https_refuses_an_unknown_api_key() {
    let pool = common::create_test_pool();
    let peer = remote("wro-badkey.example");
    let client = client(pool, net_for(&peer)).await;

    let response = call(
        &client,
        "Rp",
        "verify-claims",
        verify_claims_payload(&peer),
        Some("lk_not_a_real_key"),
        false,
    )
    .await;
    assert_ne!(response.status, RpcStatus::Ok);
}

#[rocket::async_test]
async fn rp_over_https_refuses_a_key_without_api_access() {
    let pool = common::create_test_pool();
    let (_, api_key) = user_with_key(&pool, false);
    let peer = remote("wro-noaccess.example");
    let client = client(pool, net_for(&peer)).await;

    let response = call(
        &client,
        "Rp",
        "verify-claims",
        verify_claims_payload(&peer),
        Some(&api_key),
        false,
    )
    .await;
    assert_eq!(response.status, RpcStatus::Forbidden);
    assert_eq!(response.error.as_deref(), Some("Forbidden"));
}

/// A browser session never authenticates the `Rp` service, even for a user
/// that has `api_access` and even on a same-origin request.
#[rocket::async_test]
async fn rp_over_https_refuses_a_browser_session_cookie() {
    let pool = common::create_test_pool();
    let mut values = DataMap::new();
    values.insert("username".to_string(), "wro-browser".into());
    let user = create_user(&pool, &values);
    let hash = linkkeys::services::password::hash_for_storage("correct-password").unwrap();
    create_auth_credential(&pool, &user.id, "password", &hash);
    create_relation(&pool, "user", &user.id, "api_access", "domain", DOMAIN);
    let peer = remote("wro-cookie.example");
    let client = client(pool, net_for(&peer)).await;

    let login = call(
        &client,
        "Session",
        "login-password",
        liblinkkeys::generated::encode_session_password_login_request(
            &liblinkkeys::generated::types::SessionPasswordLoginRequest {
                username: format!("wro-browser@{DOMAIN}"),
                password: "correct-password".to_string(),
            },
        )
        .unwrap(),
        None,
        true,
    )
    .await;
    assert_eq!(login.status, RpcStatus::Ok, "{:?}", login.error);
    assert!(
        client
            .cookies()
            .get(linkkeys::services::browser_session::COOKIE_NAME)
            .is_some(),
        "the login sets the session cookie"
    );

    let response = call(
        &client,
        "Rp",
        "verify-claims",
        verify_claims_payload(&peer),
        None,
        true,
    )
    .await;
    assert_eq!(response.status, RpcStatus::Forbidden);
    assert_eq!(response.error.as_deref(), Some("Authentication required"));
}

/// Over HTTPS, refresh-grant gets to its handler, which checks the grantee's
/// signature. It is no longer refused for want of the outbound context.
#[rocket::async_test]
async fn act_as_refresh_grant_reaches_its_handler_over_https() {
    let pool = common::create_test_pool();
    let client = client(pool, common::net::offline_net()).await;
    let request = liblinkkeys::generated::types::RefreshActAsGrantRequest {
        request: liblinkkeys::generated::types::SignedActAsRefreshRequest {
            request: vec![],
            proof: liblinkkeys::generated::types::GranteeProof {
                application_instance_id: Some("i".into()),
                local_rp_descriptor: None,
                signature: liblinkkeys::generated::types::ApplicationKeySignature {
                    signed_by_key_id: "k".into(),
                    signature: vec![],
                },
            },
        },
    };

    let response = call(
        &client,
        "ActAs",
        "refresh-grant",
        liblinkkeys::generated::encode_refresh_act_as_grant_request(&request).unwrap(),
        None,
        false,
    )
    .await;
    // The request is not validly signed, so the handler refuses it.
    assert_ne!(response.status, RpcStatus::Ok);
    let error = response.error.unwrap_or_default();
    assert!(!error.contains("unavailable on this carrier"), "{error}");
}

/// An op that makes no onward call works over HTTPS as before.
#[rocket::async_test]
async fn account_get_my_info_with_an_api_key_still_works() {
    let pool = common::create_test_pool();
    let (user_id, api_key) = user_with_key(&pool, false);
    let client = client(pool, common::net::offline_net()).await;

    let response = call(
        &client,
        "Account",
        "get-my-info",
        liblinkkeys::generated::encode_empty_request(&EmptyRequest {}).unwrap(),
        Some(&api_key),
        false,
    )
    .await;
    assert_eq!(response.status, RpcStatus::Ok, "{:?}", response.error);
    let body = liblinkkeys::generated::decode_get_my_info_response(&response.payload).unwrap();
    assert_eq!(body.user.id, user_id);
}
