//! End-to-end test for the SPA authorization boundary.
//!
//! The test uses Rocket's local client. It exercises the same routes, cookies,
//! CSIL envelopes, consent logic, and database writes as a browser.

use crate::common;

use common::data_factory::{create_auth_credential, create_user, rp_application, DataMap};
use csilgen_transport::rpc::{RpcRequest, RpcResponse};
use csilgen_transport::Status as RpcStatus;
use liblinkkeys::auth_request::{build_auth_request, sign_auth_request};
use liblinkkeys::crypto::{self, SigningAlgorithm};
use liblinkkeys::encoding::signed_auth_request_to_url_param;
use liblinkkeys::generated::types::{
    AuthenticationRequirements, BrowserAuthorizationCompleteRequest,
    BrowserAuthorizationInspectRequest, ClaimRequest, RequestedClaim, SessionPasswordLoginRequest,
};
use rocket::http::{ContentType, Header, Status};
use rocket::local::asynchronous::Client;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

const TEST_DOMAIN: &str = "e2e.test";
const PASSPHRASE: &[u8] = b"test-passphrase";
const USERNAME: &str = "alice";
const PASSWORD: &str = "correct horse battery staple";

fn envelope(service: &str, operation: &str, payload: Vec<u8>) -> Vec<u8> {
    RpcRequest::new(service, operation, payload)
        .encode()
        .expect("encode RPC request")
}

async fn rpc(client: &Client, service: &str, operation: &str, payload: Vec<u8>) -> RpcResponse {
    let response = client
        .post("/csil/v1/rpc")
        .header(ContentType::new("application", "cbor"))
        .header(Header::new("Host", TEST_DOMAIN))
        .header(Header::new("Origin", format!("https://{TEST_DOMAIN}")))
        .body(envelope(service, operation, payload))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Ok);
    RpcResponse::decode(&response.into_bytes().await.expect("RPC response body"))
        .expect("decode RPC response")
}

fn signed_request(
    signing_key_id: &str,
    signing_key: &[u8],
    nonce: &str,
    claims: Option<ClaimRequest>,
    requirements: Option<AuthenticationRequirements>,
) -> String {
    let mut request = build_auth_request(
        TEST_DOMAIN,
        &format!("https://{TEST_DOMAIN}/cb"),
        nonce,
        signing_key_id,
        claims,
        None,
        rp_application(TEST_DOMAIN),
    );
    request.relying_party_claims = None;
    request.authentication_requirements = requirements;
    let signed = sign_auth_request(
        &request,
        signing_key_id,
        SigningAlgorithm::MlDsa65,
        signing_key,
    )
    .expect("sign authorization request");
    signed_auth_request_to_url_param(&signed).expect("encode authorization request")
}

#[rocket::async_test]
async fn spa_consent_flow_end_to_end() {
    std::env::set_var("DOMAIN_NAME", TEST_DOMAIN);
    std::env::set_var("DOMAIN_KEY_PASSPHRASE", "test-passphrase");
    std::env::set_var("ENABLE_PASSWORD_AUTH", "true");

    let pool = common::create_test_pool();
    pool.seed_default_policies().expect("seed policies");

    let (public_key, signing_key_bytes) = crypto::generate_keypair(SigningAlgorithm::MlDsa65);
    let encrypted_signing_key =
        crypto::encrypt_private_key(&signing_key_bytes, PASSPHRASE).unwrap();
    let fingerprint = crypto::fingerprint(&public_key);
    let expires = liblinkkeys::timestamp::now_whole_seconds() + time::Duration::days(365);
    let signing = pool
        .create_domain_key(
            &public_key,
            &encrypted_signing_key,
            &fingerprint,
            "ml_dsa_65",
            expires,
        )
        .expect("signing key");

    let (encryption_public_key, encryption_private_key) = crypto::generate_kem_keypair();
    let encryption_fingerprint = crypto::fingerprint(&encryption_public_key);
    let encrypted_private_key =
        crypto::encrypt_private_key(&encryption_private_key, PASSPHRASE).unwrap();
    let vouch = liblinkkeys::dns::sign_key_vouch(
        &encryption_fingerprint,
        &expires,
        SigningAlgorithm::MlDsa65,
        &signing_key_bytes,
    )
    .unwrap();
    pool.create_domain_encryption_key(
        &encryption_public_key,
        &encrypted_private_key,
        &encryption_fingerprint,
        &signing.id,
        &vouch,
        expires,
    )
    .expect("encryption key");

    let mut overrides = DataMap::new();
    overrides.insert("username".to_string(), serde_json::json!(USERNAME));
    let user = create_user(&pool, &overrides);
    let hash = linkkeys::services::password::hash_for_storage(PASSWORD).unwrap();
    create_auth_credential(&pool, &user.id, "password", &hash);
    for (claim_type, value) in [("email", b"a@b.com".as_slice()), ("ssn", b"123".as_slice())] {
        pool.create_claim(
            &uuid::Uuid::now_v7().to_string(),
            &user.id,
            claim_type,
            value,
            &[],
            None,
            liblinkkeys::timestamp::now_whole_milliseconds(),
        )
        .expect("claim");
    }
    pool.upsert_release_policy(TEST_DOMAIN, "email", "forced_allow")
        .expect("force email release");

    let authorization = signed_request(
        &signing.id,
        &signing_key_bytes,
        "spa-login-nonce-1",
        Some(ClaimRequest {
            required: vec![RequestedClaim {
                claim_type: "email".to_string(),
                datatype: liblinkkeys::claim_policy::ValueType::Email,
                verified_by: None,
            }],
            optional: vec![RequestedClaim {
                claim_type: "ssn".to_string(),
                datatype: liblinkkeys::claim_policy::ValueType::Text,
                verified_by: None,
            }],
        }),
        None,
    );

    let config = rocket::Config {
        secret_key: rocket::config::SecretKey::derive_from(&[7_u8; 64]),
        ..rocket::Config::debug_default()
    };
    let rocket = linkkeys::web::build_rocket(
        pool.clone(),
        Arc::new(AtomicBool::new(true)),
        common::net::offline_net(),
        config,
    );
    let client = Client::tracked(rocket).await.expect("Rocket client");

    let response = client
        .get(format!(
            "/auth/authorize?username=alice%40{TEST_DOMAIN}&signed_request={authorization}"
        ))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Found);
    let expected_location =
        format!("/app/authorize?username=alice%40{TEST_DOMAIN}#request={authorization}");
    assert_eq!(
        response.headers().get_one("Location"),
        Some(expected_location.as_str())
    );

    let response = client
        .get(format!(
            "/auth/authorize?user_hint=legacy%2Bname&signed_request={authorization}"
        ))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Found);
    let expected_location =
        format!("/app/authorize?username=legacy%2Bname#request={authorization}");
    assert_eq!(
        response.headers().get_one("Location"),
        Some(expected_location.as_str())
    );

    let response = client
        .get(format!(
            "/auth/authorize?username=preferred&user_hint=legacy&signed_request={authorization}"
        ))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Found);
    let expected_location = format!("/app/authorize?username=preferred#request={authorization}");
    assert_eq!(
        response.headers().get_one("Location"),
        Some(expected_location.as_str())
    );

    let response = client
        .get("/auth/authorize?signed_request=not-valid")
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Found);
    assert_eq!(
        response.headers().get_one("Location"),
        Some("/app/error?reason=malformed")
    );
    let response = client.get("/auth/authorize").dispatch().await;
    assert_eq!(
        response.headers().get_one("Location"),
        Some("/app/error?reason=missing")
    );

    let inspect_payload = liblinkkeys::generated::encode_browser_authorization_inspect_request(
        &BrowserAuthorizationInspectRequest {
            signed_request: authorization.clone(),
        },
    )
    .unwrap();
    let response = rpc(
        &client,
        "BrowserAuthorization",
        "inspect",
        inspect_payload.clone(),
    )
    .await;
    assert_eq!(response.status, RpcStatus::Forbidden);

    let wrong_login = rpc(
        &client,
        "Session",
        "login-password",
        liblinkkeys::generated::encode_session_password_login_request(
            &SessionPasswordLoginRequest {
                username: USERNAME.to_string(),
                password: "wrong password".to_string(),
            },
        )
        .unwrap(),
    )
    .await;
    assert_ne!(wrong_login.status, RpcStatus::Ok);

    let login = rpc(
        &client,
        "Session",
        "login-password",
        liblinkkeys::generated::encode_session_password_login_request(
            &SessionPasswordLoginRequest {
                username: format!("{USERNAME}@{TEST_DOMAIN}"),
                password: PASSWORD.to_string(),
            },
        )
        .unwrap(),
    )
    .await;
    assert_eq!(login.status, RpcStatus::Ok);

    let response = rpc(&client, "BrowserAuthorization", "inspect", inspect_payload).await;
    assert_eq!(response.status, RpcStatus::Ok);
    let inspection =
        liblinkkeys::generated::decode_browser_authorization_inspect_response(&response.payload)
            .expect("decode inspection");
    assert_eq!(inspection.relying_party, TEST_DOMAIN);
    assert_eq!(inspection.claims.len(), 2);
    assert_eq!(inspection.already_consented, None);
    assert_eq!(inspection.authorized_claims, None);
    assert!(inspection
        .claims
        .iter()
        .any(|claim| claim.claim_type == "email"
            && claim.required
            && claim.available
            && claim.policy.as_str() == "forced_allow"));
    assert!(inspection
        .claims
        .iter()
        .any(|claim| claim.claim_type == "ssn" && !claim.required && claim.available));

    let complete_payload = liblinkkeys::generated::encode_browser_authorization_complete_request(
        &BrowserAuthorizationCompleteRequest {
            signed_request: authorization.clone(),
            authorized_claims: vec!["email".to_string()],
            claim_types_to_set: Vec::new(),
            claim_values_to_set: Vec::new(),
            use_standing_grant: None,
        },
    )
    .unwrap();
    let response = rpc(
        &client,
        "BrowserAuthorization",
        "complete",
        complete_payload.clone(),
    )
    .await;
    assert_eq!(response.status, RpcStatus::Ok);
    let completion =
        liblinkkeys::generated::decode_browser_authorization_complete_response(&response.payload)
            .expect("decode completion");
    assert_eq!(completion.callback_url, "https://e2e.test/cb");
    assert!(!completion.encrypted_token.is_empty());
    // The token is an X-Wing sealed box to this domain's encryption key, and
    // it holds an ML-DSA-65 signed assertion.
    let token = liblinkkeys::encoding::encrypted_token_from_url_param(&completion.encrypted_token)
        .expect("decode encrypted token");
    assert_eq!(token.kem, crypto::CURRENT_KEM_ALGORITHM);
    assert_eq!(token.kem_ciphertext.len(), 1120);
    let assertion_bytes = crypto::sealed_box_decrypt(
        &token.kem,
        &token.kem_ciphertext,
        &token.nonce,
        &token.ciphertext,
        &encryption_private_key,
        &crypto::resolve_aead_suite(token.suite.as_ref()),
    )
    .expect("open token with the domain encryption key");
    let signed_assertion =
        liblinkkeys::generated::decode_signed_identity_assertion(assertion_bytes.as_slice())
            .expect("decode signed assertion");
    assert_eq!(signed_assertion.signing_key_id, signing.id);
    assert_eq!(signed_assertion.signature.len(), 3309);

    let grant = pool
        .find_active_consent_grant(
            &user.id,
            TEST_DOMAIN,
            Some(&rp_application(TEST_DOMAIN).application),
        )
        .expect("query grant")
        .expect("stored grant");
    assert_eq!(grant.claim_types, vec!["email"]);

    let repeat_authorization = signed_request(
        &signing.id,
        &signing_key_bytes,
        "spa-login-nonce-repeat",
        Some(ClaimRequest {
            required: vec![RequestedClaim {
                claim_type: "email".to_string(),
                datatype: liblinkkeys::claim_policy::ValueType::Email,
                verified_by: None,
            }],
            optional: vec![RequestedClaim {
                claim_type: "ssn".to_string(),
                datatype: liblinkkeys::claim_policy::ValueType::Text,
                verified_by: None,
            }],
        }),
        None,
    );
    let response = rpc(
        &client,
        "BrowserAuthorization",
        "inspect",
        liblinkkeys::generated::encode_browser_authorization_inspect_request(
            &BrowserAuthorizationInspectRequest {
                signed_request: repeat_authorization.clone(),
            },
        )
        .unwrap(),
    )
    .await;
    assert_eq!(response.status, RpcStatus::Ok);
    let repeat_inspection =
        liblinkkeys::generated::decode_browser_authorization_inspect_response(&response.payload)
            .expect("decode repeat inspection");
    assert_eq!(repeat_inspection.already_consented, Some(true));
    assert_eq!(
        repeat_inspection.authorized_claims,
        Some(vec!["email".to_string()])
    );

    let response = rpc(
        &client,
        "BrowserAuthorization",
        "complete",
        liblinkkeys::generated::encode_browser_authorization_complete_request(
            &BrowserAuthorizationCompleteRequest {
                signed_request: repeat_authorization,
                authorized_claims: repeat_inspection.authorized_claims.unwrap(),
                claim_types_to_set: Vec::new(),
                claim_values_to_set: Vec::new(),
                use_standing_grant: Some(true),
            },
        )
        .unwrap(),
    )
    .await;
    assert_eq!(response.status, RpcStatus::Ok);

    let changed_policy_authorization = signed_request(
        &signing.id,
        &signing_key_bytes,
        "spa-login-nonce-changed-policy",
        Some(ClaimRequest {
            required: vec![RequestedClaim {
                claim_type: "email".to_string(),
                datatype: liblinkkeys::claim_policy::ValueType::Email,
                verified_by: None,
            }],
            optional: vec![RequestedClaim {
                claim_type: "ssn".to_string(),
                datatype: liblinkkeys::claim_policy::ValueType::Text,
                verified_by: None,
            }],
        }),
        None,
    );
    let response = rpc(
        &client,
        "BrowserAuthorization",
        "inspect",
        liblinkkeys::generated::encode_browser_authorization_inspect_request(
            &BrowserAuthorizationInspectRequest {
                signed_request: changed_policy_authorization.clone(),
            },
        )
        .unwrap(),
    )
    .await;
    assert_eq!(response.status, RpcStatus::Ok);
    let prior_policy_inspection =
        liblinkkeys::generated::decode_browser_authorization_inspect_response(&response.payload)
            .expect("decode prior-policy inspection");
    assert_eq!(prior_policy_inspection.already_consented, Some(true));

    pool.upsert_release_policy(TEST_DOMAIN, "ssn", "forced_allow")
        .expect("force a newly requested claim");
    let response = rpc(
        &client,
        "BrowserAuthorization",
        "complete",
        liblinkkeys::generated::encode_browser_authorization_complete_request(
            &BrowserAuthorizationCompleteRequest {
                signed_request: changed_policy_authorization.clone(),
                authorized_claims: prior_policy_inspection.authorized_claims.unwrap(),
                claim_types_to_set: Vec::new(),
                claim_values_to_set: Vec::new(),
                use_standing_grant: Some(true),
            },
        )
        .unwrap(),
    )
    .await;
    assert_ne!(response.status, RpcStatus::Ok);

    let response = rpc(
        &client,
        "BrowserAuthorization",
        "inspect",
        liblinkkeys::generated::encode_browser_authorization_inspect_request(
            &BrowserAuthorizationInspectRequest {
                signed_request: changed_policy_authorization,
            },
        )
        .unwrap(),
    )
    .await;
    assert_eq!(response.status, RpcStatus::Ok);
    let changed_policy_inspection =
        liblinkkeys::generated::decode_browser_authorization_inspect_response(&response.payload)
            .expect("decode changed-policy inspection");
    assert_eq!(changed_policy_inspection.already_consented, None);
    assert_eq!(changed_policy_inspection.authorized_claims, None);

    let replay = rpc(
        &client,
        "BrowserAuthorization",
        "complete",
        complete_payload,
    )
    .await;
    assert_ne!(replay.status, RpcStatus::Ok);

    let missing_claim_authorization = signed_request(
        &signing.id,
        &signing_key_bytes,
        "spa-login-nonce-2",
        Some(ClaimRequest {
            required: vec![RequestedClaim {
                claim_type: "display_name".to_string(),
                datatype: liblinkkeys::claim_policy::ValueType::Text,
                verified_by: None,
            }],
            optional: Vec::new(),
        }),
        None,
    );
    let response = rpc(
        &client,
        "BrowserAuthorization",
        "inspect",
        liblinkkeys::generated::encode_browser_authorization_inspect_request(
            &BrowserAuthorizationInspectRequest {
                signed_request: missing_claim_authorization.clone(),
            },
        )
        .unwrap(),
    )
    .await;
    assert_eq!(response.status, RpcStatus::Ok);
    let inspection =
        liblinkkeys::generated::decode_browser_authorization_inspect_response(&response.payload)
            .unwrap();
    assert!(inspection.claims.iter().any(|claim| {
        claim.claim_type == "display_name" && !claim.available && claim.user_settable
    }));

    // A claim that the app requires this domain to verify counts only when
    // this domain signed it. The stored email has no signature; the handle
    // below has this domain's signature.
    let handle_id = uuid::Uuid::now_v7().to_string();
    let attested_at = liblinkkeys::timestamp::now_whole_seconds();
    let handle = liblinkkeys::claims::sign_claim(
        &liblinkkeys::claims::ClaimSpec {
            claim_id: &handle_id,
            claim_type: "handle",
            claim_value: b"alice",
            user_id: &user.id,
            subject_domain: TEST_DOMAIN,
            expires_at: None,
            attested_at,
        },
        &[liblinkkeys::claims::ClaimSigner {
            domain: TEST_DOMAIN,
            key_id: &signing.id,
            algorithm: SigningAlgorithm::MlDsa65,
            private_key_bytes: &signing_key_bytes,
        }],
    )
    .unwrap();
    pool.create_claim(
        &handle_id,
        &user.id,
        "handle",
        b"alice",
        &handle.signatures,
        None,
        attested_at,
    )
    .expect("signed handle claim");
    let home = Some(liblinkkeys::generated::types::VerifyingParty::HomeDomain);
    let home_verified_authorization = signed_request(
        &signing.id,
        &signing_key_bytes,
        "spa-login-nonce-home",
        Some(ClaimRequest {
            required: vec![
                RequestedClaim {
                    claim_type: "email".to_string(),
                    datatype: liblinkkeys::claim_policy::ValueType::Email,
                    verified_by: home,
                },
                RequestedClaim {
                    claim_type: "handle".to_string(),
                    datatype: liblinkkeys::claim_policy::ValueType::Text,
                    verified_by: home,
                },
            ],
            optional: vec![RequestedClaim {
                claim_type: "ssn".to_string(),
                datatype: liblinkkeys::claim_policy::ValueType::Text,
                verified_by: None,
            }],
        }),
        None,
    );
    let response = rpc(
        &client,
        "BrowserAuthorization",
        "inspect",
        liblinkkeys::generated::encode_browser_authorization_inspect_request(
            &BrowserAuthorizationInspectRequest {
                signed_request: home_verified_authorization,
            },
        )
        .unwrap(),
    )
    .await;
    assert_eq!(response.status, RpcStatus::Ok);
    let inspection =
        liblinkkeys::generated::decode_browser_authorization_inspect_response(&response.payload)
            .unwrap();
    let row = |claim_type: &str| {
        inspection
            .claims
            .iter()
            .find(|claim| claim.claim_type == claim_type)
            .unwrap_or_else(|| panic!("no {claim_type} row"))
            .clone()
    };
    let email = row("email");
    assert!(!email.available, "an unsigned email is not home-verified");
    assert_eq!(email.home_verified, Some(true));
    let handle_row = row("handle");
    assert!(handle_row.available, "this domain signed the handle");
    assert_eq!(handle_row.home_verified, Some(true));
    let ssn = row("ssn");
    assert!(ssn.available);
    assert_eq!(ssn.home_verified, None);

    let response = rpc(
        &client,
        "BrowserAuthorization",
        "complete",
        liblinkkeys::generated::encode_browser_authorization_complete_request(
            &BrowserAuthorizationCompleteRequest {
                signed_request: missing_claim_authorization,
                authorized_claims: vec!["display_name".to_string()],
                claim_types_to_set: vec!["display_name".to_string()],
                claim_values_to_set: vec!["Ada".to_string()],
                use_standing_grant: None,
            },
        )
        .unwrap(),
    )
    .await;
    assert_eq!(response.status, RpcStatus::Ok);
    let claims = pool.list_active_claims(&user.id).expect("claims");
    let display_name = claims
        .iter()
        .find(|claim| claim.claim_type == "display_name")
        .expect("display name claim");
    assert_eq!(display_name.claim_value, b"Ada");
    assert!(!display_name.signatures.is_empty());

    let assurance_authorization = signed_request(
        &signing.id,
        &signing_key_bytes,
        "spa-login-nonce-3",
        None,
        Some(AuthenticationRequirements {
            minimum_factor_count: 2,
        }),
    );
    let response = client
        .get(format!(
            "/auth/authorize?signed_request={assurance_authorization}"
        ))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Found);
    assert_eq!(
        response.headers().get_one("Location"),
        Some("/app/error?reason=assurance"),
        "an assurance this provider cannot meet goes to the error page"
    );
}

/// An email login request from application `application_id` of the RP
/// domain, with its callback on another domain.
fn signed_app_request(
    signing_key_id: &str,
    signing_key: &[u8],
    nonce: &str,
    application_id: &str,
) -> String {
    signed_app_request_for(
        signing_key_id,
        signing_key,
        nonce,
        application_id,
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

/// The same request with the claims the caller gives. `None`: sign-in only.
fn signed_app_request_for(
    signing_key_id: &str,
    signing_key: &[u8],
    nonce: &str,
    application_id: &str,
    claims: Option<ClaimRequest>,
) -> String {
    let mut request = build_auth_request(
        TEST_DOMAIN,
        "https://homegrafana.catalystsquad.com/login/callback",
        nonce,
        signing_key_id,
        claims,
        None,
        liblinkkeys::generated::types::RelyingPartyApplication {
            application: liblinkkeys::generated::types::ApplicationRef {
                subject_user_id: "00000000-0000-0000-0000-0000000000aa".to_string(),
                subject_domain: TEST_DOMAIN.to_string(),
                application_id: application_id.to_string(),
            },
            // The signing RP chose this name. The IDP removes the bidi override
            // and the newline before the consent screen shows it.
            display_name: "Home \u{202E}Grafana\n".to_string(),
        },
    );
    request.relying_party_claims = None;
    let signed = sign_auth_request(
        &request,
        signing_key_id,
        SigningAlgorithm::MlDsa65,
        signing_key,
    )
    .expect("sign authorization request");
    signed_auth_request_to_url_param(&signed).expect("encode request")
}

async fn inspect(
    client: &Client,
    signed_request: &str,
) -> liblinkkeys::generated::types::BrowserAuthorizationInspectResponse {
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
    assert_eq!(response.status, RpcStatus::Ok);
    liblinkkeys::generated::decode_browser_authorization_inspect_response(&response.payload)
        .expect("decode inspection")
}

/// An application principal of the RP domain lives on another domain. The IDP
/// accepts the signed off-domain callback, shows the application and the
/// callback host, and sends the browser to that host after consent. The
/// standing consent then covers that application only, not a sibling.
#[rocket::async_test]
async fn off_domain_application_signs_in_with_per_application_consent() {
    std::env::set_var("DOMAIN_NAME", TEST_DOMAIN);
    std::env::set_var("DOMAIN_KEY_PASSPHRASE", "test-passphrase");
    std::env::set_var("ENABLE_PASSWORD_AUTH", "true");

    let pool = common::create_test_pool();
    pool.seed_default_policies().expect("seed policies");

    let (public_key, signing_key_bytes) = crypto::generate_keypair(SigningAlgorithm::MlDsa65);
    let encrypted_signing_key =
        crypto::encrypt_private_key(&signing_key_bytes, PASSPHRASE).unwrap();
    let expires = liblinkkeys::timestamp::now_whole_seconds() + time::Duration::days(365);
    let signing = pool
        .create_domain_key(
            &public_key,
            &encrypted_signing_key,
            &crypto::fingerprint(&public_key),
            "ml_dsa_65",
            expires,
        )
        .expect("signing key");
    let (encryption_public_key, encryption_private_key) = crypto::generate_kem_keypair();
    let encryption_fingerprint = crypto::fingerprint(&encryption_public_key);
    let vouch = liblinkkeys::dns::sign_key_vouch(
        &encryption_fingerprint,
        &expires,
        SigningAlgorithm::MlDsa65,
        &signing_key_bytes,
    )
    .unwrap();
    pool.create_domain_encryption_key(
        &encryption_public_key,
        &crypto::encrypt_private_key(&encryption_private_key, PASSPHRASE).unwrap(),
        &encryption_fingerprint,
        &signing.id,
        &vouch,
        expires,
    )
    .expect("encryption key");

    let mut overrides = DataMap::new();
    overrides.insert("username".to_string(), serde_json::json!(USERNAME));
    let user = create_user(&pool, &overrides);
    let hash = linkkeys::services::password::hash_for_storage(PASSWORD).unwrap();
    create_auth_credential(&pool, &user.id, "password", &hash);
    pool.create_claim(
        &uuid::Uuid::now_v7().to_string(),
        &user.id,
        "email",
        b"a@b.com",
        &[],
        None,
        liblinkkeys::timestamp::now_whole_milliseconds(),
    )
    .expect("claim");

    let authorization = signed_app_request(
        &signing.id,
        &signing_key_bytes,
        "app-nonce-1",
        "homegrafana",
    );

    let config = rocket::Config {
        secret_key: rocket::config::SecretKey::derive_from(&[7_u8; 64]),
        ..rocket::Config::debug_default()
    };
    let rocket = linkkeys::web::build_rocket(
        pool.clone(),
        Arc::new(AtomicBool::new(true)),
        common::net::offline_net(),
        config,
    );
    let client = Client::tracked(rocket).await.expect("Rocket client");

    let response = client
        .get(format!("/auth/authorize?signed_request={authorization}"))
        .dispatch()
        .await;
    assert_eq!(response.status(), Status::Found);
    assert_eq!(
        response.headers().get_one("Location"),
        Some(format!("/app/authorize#request={authorization}").as_str()),
        "an off-domain signed callback is not refused"
    );

    let login = rpc(
        &client,
        "Session",
        "login-password",
        liblinkkeys::generated::encode_session_password_login_request(
            &SessionPasswordLoginRequest {
                username: USERNAME.to_string(),
                password: PASSWORD.to_string(),
            },
        )
        .unwrap(),
    )
    .await;
    assert_eq!(login.status, RpcStatus::Ok);

    let inspection = inspect(&client, &authorization).await;
    assert_eq!(inspection.relying_party, TEST_DOMAIN);
    assert_eq!(inspection.already_consented, None, "first consent shows");
    assert_eq!(
        inspection.application.map(|a| a.display_name),
        Some("Home Grafana".to_string())
    );
    assert_eq!(
        inspection.callback_host.as_deref(),
        Some("homegrafana.catalystsquad.com")
    );
    assert_eq!(
        inspection.return_host.as_deref(),
        Some("homegrafana.catalystsquad.com")
    );

    let response = rpc(
        &client,
        "BrowserAuthorization",
        "complete",
        liblinkkeys::generated::encode_browser_authorization_complete_request(
            &BrowserAuthorizationCompleteRequest {
                signed_request: authorization,
                authorized_claims: vec!["email".to_string()],
                claim_types_to_set: Vec::new(),
                claim_values_to_set: Vec::new(),
                use_standing_grant: None,
            },
        )
        .unwrap(),
    )
    .await;
    assert_eq!(response.status, RpcStatus::Ok);
    let completion =
        liblinkkeys::generated::decode_browser_authorization_complete_response(&response.payload)
            .expect("decode completion");
    assert_eq!(
        completion.callback_url,
        "https://homegrafana.catalystsquad.com/login/callback"
    );
    assert!(!completion.encrypted_token.is_empty());

    // The grant is stored for this application, not for the whole domain.
    let grant_app = liblinkkeys::generated::types::ApplicationRef {
        subject_user_id: "00000000-0000-0000-0000-0000000000aa".to_string(),
        subject_domain: TEST_DOMAIN.to_string(),
        application_id: "homegrafana".to_string(),
    };
    assert!(pool
        .find_active_consent_grant(&user.id, TEST_DOMAIN, Some(&grant_app))
        .expect("query")
        .is_some());
    assert!(pool
        .find_active_consent_grant(&user.id, TEST_DOMAIN, None)
        .expect("query")
        .is_none());

    // The same application signs in again silently.
    let again = signed_app_request(
        &signing.id,
        &signing_key_bytes,
        "app-nonce-2",
        "homegrafana",
    );
    assert_eq!(inspect(&client, &again).await.already_consented, Some(true));
    // A sibling application of the same domain must show consent.
    let sibling = signed_app_request(&signing.id, &signing_key_bytes, "app-nonce-3", "wiki");
    assert_eq!(
        inspect(&client, &sibling).await.already_consented,
        None,
        "a sibling application does not inherit the grant"
    );

    // An application that asks for no claims. The first sign-in still asks
    // the user, and the answer is saved as an approval with no claims.
    let plain_app = liblinkkeys::generated::types::ApplicationRef {
        subject_user_id: "00000000-0000-0000-0000-0000000000aa".to_string(),
        subject_domain: TEST_DOMAIN.to_string(),
        application_id: "plain".to_string(),
    };
    let plain =
        |nonce: &str| signed_app_request_for(&signing.id, &signing_key_bytes, nonce, "plain", None);
    let complete = |signed_request: String, use_standing_grant: Option<bool>| {
        let client = &client;
        async move {
            rpc(
                client,
                "BrowserAuthorization",
                "complete",
                liblinkkeys::generated::encode_browser_authorization_complete_request(
                    &BrowserAuthorizationCompleteRequest {
                        signed_request,
                        authorized_claims: Vec::new(),
                        claim_types_to_set: Vec::new(),
                        claim_values_to_set: Vec::new(),
                        use_standing_grant,
                    },
                )
                .unwrap(),
            )
            .await
        }
    };
    let first = plain("plain-nonce-1");
    let inspection = inspect(&client, &first).await;
    assert!(inspection.claims.is_empty());
    assert_eq!(
        inspection.already_consented, None,
        "the first sign-in to an application shows the consent page"
    );
    // A silent completion cannot make the first approval.
    let refused = complete(first.clone(), Some(true)).await;
    assert_ne!(refused.status, RpcStatus::Ok);
    assert!(pool
        .find_active_consent_grant(&user.id, TEST_DOMAIN, Some(&plain_app))
        .expect("query")
        .is_none());
    // The user says yes.
    assert_eq!(complete(first, None).await.status, RpcStatus::Ok);
    let grant = pool
        .find_active_consent_grant(&user.id, TEST_DOMAIN, Some(&plain_app))
        .expect("query")
        .expect("the approval of a sign-in with no claims is saved");
    assert!(grant.claim_types.is_empty());
    // The next sign-in is silent and releases nothing.
    let second = plain("plain-nonce-2");
    let inspection = inspect(&client, &second).await;
    assert_eq!(inspection.already_consented, Some(true));
    assert_eq!(inspection.authorized_claims, Some(Vec::new()));
    assert_eq!(complete(second, Some(true)).await.status, RpcStatus::Ok);
}
