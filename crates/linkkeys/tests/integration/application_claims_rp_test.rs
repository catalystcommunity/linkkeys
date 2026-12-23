//! `Rp/verify-application-claims` through the TCP dispatch: the RP server gets
//! the keys of each signing domain (canned DNS and CSIL-RPC, no sockets) and
//! checks each claim for the application in the request.
//!
//! Each test uses its own fake domain names, because the domain-key cache is
//! process-wide.

use crate::common;

use common::data_factory::{create_auth_credential, create_relation};
use common::net::{net_with_rpc, CannedRpc, StaticDns};
use liblinkkeys::application_claims::{sign_application_claim, ApplicationClaimSpec};
use liblinkkeys::claims::ClaimSigner;
use liblinkkeys::crypto::{self, SigningAlgorithm};
use liblinkkeys::generated::types::{
    ApplicationClaim, ApplicationRef, ClaimCheckStatus, DomainPublicKey, GetDomainKeysResponse,
    KeyAlgorithm, KeyUsage, RpVerifyApplicationClaimsRequest, RpVerifyClaimsResponse,
};
use linkkeys::net::Net;
use linkkeys::services::auth;
use time::Duration;

const RP_DOMAIN: &str = "rp.test";
/// The wire status of a refused request (`MalformedEnvelope`).
const BAD_REQUEST: i32 = 1;
const USER_ID: &str = "0b6f2f0e-3a51-4c1e-9d7e-1f2a3b4c5d6e";

struct Domain {
    name: String,
    key: DomainPublicKey,
    private_key: Vec<u8>,
}

fn domain(name: &str) -> Domain {
    let (public_key, sk) = crypto::generate_keypair(crypto::SigningAlgorithm::MlDsa65);
    let now = liblinkkeys::timestamp::now_whole_seconds();
    Domain {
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

/// A net that serves the keys of each domain in `domains`.
fn net_for(domains: &[&Domain]) -> Net {
    let mut dns = StaticDns::new();
    let mut rpc = CannedRpc::new();
    for d in domains {
        dns = dns
            .with(
                &liblinkkeys::dns::linkkeys_dns_name(&d.name),
                &[&format!("v=lk1 fp={}", d.key.fingerprint)],
            )
            .with(
                &liblinkkeys::dns::linkkeys_apis_dns_name(&d.name),
                &[&format!("v=lk1 tcp={}", d.name)],
            );
        rpc = rpc.with(
            &d.name,
            "DomainKeys",
            "get-domain-keys",
            liblinkkeys::generated::encode_get_domain_keys_response(&GetDomainKeysResponse {
                domain: d.name.clone(),
                keys: vec![d.key.clone()],
                recent_revocations_available: None,
                successions: None,
            })
            .unwrap(),
        );
    }
    net_with_rpc(dns, rpc)
}

fn app(home: &Domain, application_id: &str) -> ApplicationRef {
    ApplicationRef {
        subject_user_id: USER_ID.to_string(),
        subject_domain: home.name.clone(),
        application_id: application_id.to_string(),
    }
}

/// An application claim about `application`, signed by `signer`.
fn claim(claim_id: &str, application: &ApplicationRef, signer: &Domain) -> ApplicationClaim {
    let attested_at = liblinkkeys::timestamp::now_whole_seconds() - Duration::hours(1);
    sign_application_claim(
        &ApplicationClaimSpec {
            claim_id,
            application,
            claim_type: "display_name",
            claim_value: b"An App",
            attested_at,
            expires_at: attested_at + Duration::days(1),
        },
        &[ClaimSigner {
            domain: &signer.name,
            key_id: &signer.key.key_id,
            algorithm: SigningAlgorithm::MlDsa65,
            private_key_bytes: &signer.private_key,
        }],
    )
    .unwrap()
}

/// An application account with an API key and the `api_access` relation.
fn rp_app() -> (linkkeys::db::DbPool, String) {
    std::env::set_var("DOMAIN_NAME", RP_DOMAIN);
    std::env::set_var("DOMAIN_KEY_PASSPHRASE", "test-passphrase");
    let pool = common::create_test_pool();
    let user = pool
        .create_account("audience-app", "Audience App", Some("audience-app"))
        .expect("create application account");
    let (api_key, hash) = auth::generate_api_key(&user.id);
    create_auth_credential(&pool, &user.id, auth::CREDENTIAL_TYPE_API_KEY, &hash);
    create_relation(&pool, "user", &user.id, "api_access", "domain", RP_DOMAIN);
    (pool, api_key)
}

fn payload(application: &ApplicationRef, claims: Vec<ApplicationClaim>) -> Vec<u8> {
    liblinkkeys::generated::encode_rp_verify_application_claims_request(
        &RpVerifyApplicationClaimsRequest {
            application: application.clone(),
            claims,
        },
    )
    .unwrap()
}

fn verify(
    pool: &linkkeys::db::DbPool,
    api_key: &str,
    net: &Net,
    payload: Vec<u8>,
) -> (i32, Option<RpVerifyClaimsResponse>) {
    let reply = linkkeys::tcp::dispatch_for_test_with_net(
        "Rp",
        "verify-application-claims",
        payload,
        Some(api_key),
        pool,
        net,
    );
    if reply.status != 0 {
        return (reply.status, None);
    }
    let response = liblinkkeys::generated::decode_rp_verify_claims_response(&reply.payload)
        .expect("decode RpVerifyClaimsResponse");
    (0, Some(response))
}

#[test]
fn a_home_signed_claim_verifies_and_another_application_is_wrong_subject() {
    let (pool, api_key) = rp_app();
    let home = domain("acrp-home.example");
    let net = net_for(&[&home]);
    let expected = app(&home, "caller");
    let other = app(&home, "someone-else");
    let claims = vec![
        claim("mine", &expected, &home),
        claim("not-mine", &other, &home),
    ];

    let (status, response) = verify(&pool, &api_key, &net, payload(&expected, claims));
    assert_eq!(status, 0);
    let checks = response.unwrap().checks;
    assert_eq!(checks.len(), 2);

    assert_eq!(checks[0].claim_id, "mine");
    assert_eq!(checks[0].claim_status, ClaimCheckStatus::Valid);
    assert!(checks[0].verified);
    assert_eq!(checks[0].signing_domains.len(), 1);
    assert_eq!(checks[0].signing_domains[0].domain, home.name);
    assert_eq!(checks[0].signing_domains[0].status, ClaimCheckStatus::Valid);

    assert_eq!(checks[1].claim_status, ClaimCheckStatus::WrongSubject);
    assert!(!checks[1].verified);
}

#[test]
fn a_claim_signed_only_by_another_domain_is_not_verified() {
    let (pool, api_key) = rp_app();
    let home = domain("acrp-home2.example");
    let stranger = domain("acrp-stranger.example");
    let net = net_for(&[&home, &stranger]);
    let expected = app(&home, "caller");
    let (status, response) = verify(
        &pool,
        &api_key,
        &net,
        payload(&expected, vec![claim("c", &expected, &stranger)]),
    );
    assert_eq!(status, 0);
    let check = &response.unwrap().checks[0];
    assert!(!check.verified, "the home domain did not sign");
}

#[test]
fn unavailable_keys_are_reported() {
    let (pool, api_key) = rp_app();
    let home = domain("acrp-home3.example");
    // The net knows no domain, so the keys of the home domain are not
    // available.
    let net = net_for(&[]);
    let expected = app(&home, "caller");
    let (status, response) = verify(
        &pool,
        &api_key,
        &net,
        payload(&expected, vec![claim("c", &expected, &home)]),
    );
    assert_eq!(status, 0);
    let check = &response.unwrap().checks[0];
    assert!(!check.verified);
    assert_eq!(
        check.signing_domains[0].status,
        ClaimCheckStatus::KeysUnavailable
    );
}

#[test]
fn bad_requests_and_missing_carrier_are_refused() {
    let (pool, api_key) = rp_app();
    let home = domain("acrp-home4.example");
    let net = net_for(&[&home]);
    let expected = app(&home, "caller");

    // No claims.
    assert_eq!(
        verify(&pool, &api_key, &net, payload(&expected, vec![])).0,
        BAD_REQUEST
    );
    // More than the limit.
    let many: Vec<ApplicationClaim> = (0..65)
        .map(|i| claim(&format!("c{i}"), &expected, &home))
        .collect();
    assert_eq!(
        verify(&pool, &api_key, &net, payload(&expected, many)).0,
        BAD_REQUEST
    );
    // An empty application id.
    let empty = ApplicationRef {
        application_id: String::new(),
        ..expected.clone()
    };
    assert_eq!(
        verify(
            &pool,
            &api_key,
            &net,
            payload(&empty, vec![claim("c", &expected, &home)])
        )
        .0,
        BAD_REQUEST
    );

    // Without the outbound context the operation is not available.
    let (status, _) = linkkeys::tcp::dispatch_for_test_authed(
        "Rp",
        "verify-application-claims",
        payload(&expected, vec![claim("c", &expected, &home)]),
        Some(&api_key),
        &pool,
        None,
    );
    assert_ne!(status, 0);

    // A caller without api_access is refused.
    let user = pool
        .create_account("no-access", "No Access", Some("no-access"))
        .unwrap();
    let (key, hash) = auth::generate_api_key(&user.id);
    create_auth_credential(&pool, &user.id, auth::CREDENTIAL_TYPE_API_KEY, &hash);
    assert_ne!(
        verify(
            &pool,
            &key,
            &net,
            payload(&expected, vec![claim("c", &expected, &home)])
        )
        .0,
        0
    );
}
