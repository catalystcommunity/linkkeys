//! Browser hand-offs in form POST bodies (docs/post-quantum-migration.md, D8):
//! the POST entry routes, the `/auth/return` page, and the body limits that
//! let post-quantum-size requests through.

use crate::common;

use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use base64ct::{Base64UrlUnpadded, Encoding};
use liblinkkeys::auth_request::{build_auth_request, sign_auth_request};
use liblinkkeys::crypto::{self, SigningAlgorithm};
use liblinkkeys::encoding::signed_auth_request_to_url_param;
use rocket::http::{ContentType, Header, Status};
use rocket::local::asynchronous::{Client, LocalResponse};

const TEST_DOMAIN: &str = "post.test";

/// Larger than every Rocket default limit (8 KiB for bytes and forms).
const LARGE: usize = 20 * 1024;

fn rocket(pool: linkkeys::db::DbPool) -> rocket::Rocket<rocket::Build> {
    std::env::set_var("DOMAIN_NAME", TEST_DOMAIN);
    std::env::set_var("DOMAIN_KEY_PASSPHRASE", "test-passphrase");
    linkkeys::web::build_rocket(
        pool,
        Arc::new(AtomicBool::new(true)),
        common::net::offline_net(),
        rocket::Config {
            secret_key: rocket::config::SecretKey::derive_from(&[21_u8; 64]),
            ..rocket::Config::debug_default()
        },
    )
}

/// A signed request of this domain (the IDP is its own RP, so the RP keys
/// come from the local database).
fn signed_request(pool: &linkkeys::db::DbPool) -> String {
    let (public_key, secret) = crypto::generate_keypair(SigningAlgorithm::MlDsa65);
    let encrypted = crypto::encrypt_private_key(&secret, b"test-passphrase").unwrap();
    let expires = liblinkkeys::timestamp::now_whole_milliseconds() + time::Duration::days(365);
    let key = pool
        .create_domain_key(
            &public_key,
            &encrypted,
            &crypto::fingerprint(&public_key),
            "ml_dsa_65",
            expires,
        )
        .unwrap();
    let request = build_auth_request(
        TEST_DOMAIN,
        &format!("https://{TEST_DOMAIN}/cb"),
        "post-entry-nonce",
        &key.id,
        None,
        None,
        common::data_factory::rp_application(TEST_DOMAIN),
    );
    let signed = sign_auth_request(&request, &key.id, SigningAlgorithm::MlDsa65, &secret).unwrap();
    signed_auth_request_to_url_param(&signed).unwrap()
}

fn act_as_request() -> String {
    use liblinkkeys::generated::types::*;
    let signed = SignedActAsGrantRequest {
        request: vec![0xa0],
        proof: GranteeProof {
            application_instance_id: Some("i".into()),
            local_rp_descriptor: None,
            signature: ApplicationKeySignature {
                signed_by_key_id: "k".into(),
                signature: vec![1, 2, 3],
            },
        },
    };
    Base64UrlUnpadded::encode_string(
        &liblinkkeys::generated::encode_signed_act_as_grant_request(&signed).unwrap(),
    )
}

async fn post_form<'c>(client: &'c Client, path: &str, body: String) -> LocalResponse<'c> {
    client
        .post(path.to_string())
        .header(ContentType::Form)
        .body(body)
        .dispatch()
        .await
}

fn location<'a>(response: &'a LocalResponse<'_>) -> Option<&'a str> {
    response.headers().get_one("Location")
}

/// The JSON data block of a hand-off page, parsed.
fn handoff(html: &str) -> serde_json::Value {
    let start_tag = r#"<script type="application/json" id="linkkeys-handoff">"#;
    let start = html.find(start_tag).expect("hand-off block") + start_tag.len();
    let end = start + html[start..].find("</script>").unwrap();
    serde_json::from_str(&html[start..end]).unwrap()
}

#[rocket::async_test]
async fn post_authorize_hands_the_request_to_the_app_in_the_page() {
    let pool = common::create_test_pool();
    let sr = signed_request(&pool);
    let client = Client::tracked(rocket(pool)).await.unwrap();

    let response = post_form(
        &client,
        "/auth/authorize",
        format!("signed_request={sr}&username=alice%2Bwork&callback_url=ignored"),
    )
    .await;
    assert_eq!(response.status(), Status::Ok);
    assert_eq!(location(&response), None);
    assert_eq!(response.content_type(), Some(ContentType::HTML));
    assert_eq!(
        response.headers().get_one("Cache-Control"),
        Some("no-store")
    );
    let csp = response
        .headers()
        .get_one("Content-Security-Policy")
        .unwrap()
        .to_string();
    assert!(csp.contains("script-src 'self'"), "{csp}");
    assert!(csp.contains("style-src 'self';"), "{csp}");
    assert!(csp.contains("form-action 'self'"), "{csp}");
    let html = response.into_string().await.unwrap();
    let data = handoff(&html);
    assert_eq!(data["request"], sr.as_str());
    assert_eq!(data["path"], "/app/authorize?username=alice%2Bwork");
    // The UI document itself is served around the block.
    assert!(html.contains("<div id=\"root\"></div>"), "{html}");
}

#[rocket::async_test]
async fn post_authorize_refusals_go_to_the_error_page() {
    let client = Client::tracked(rocket(common::create_test_pool()))
        .await
        .unwrap();
    for (body, reason) in [
        (String::new(), "missing"),
        ("signed_request=not-valid".to_string(), "malformed"),
        // Larger than the 8 KiB Rocket default: the form limit lets it in, and
        // the request check refuses it.
        (format!("signed_request={}", "A".repeat(LARGE)), "malformed"),
    ] {
        let response = post_form(&client, "/auth/authorize", body).await;
        assert_eq!(response.status(), Status::Found);
        assert_eq!(
            location(&response),
            Some(format!("/app/error?reason={reason}").as_str())
        );
    }
}

#[rocket::async_test]
async fn post_act_as_hands_the_request_to_the_app_in_the_page() {
    let client = Client::tracked(rocket(common::create_test_pool()))
        .await
        .unwrap();
    let sr = act_as_request();
    let response = post_form(&client, "/auth/act-as", format!("signed_request={sr}")).await;
    assert_eq!(response.status(), Status::Ok);
    let data = handoff(&response.into_string().await.unwrap());
    assert_eq!(data["request"], sr.as_str());
    assert_eq!(data["path"], "/app/act-as");

    for (body, reason) in [
        (String::new(), "missing"),
        ("signed_request=not-cbor!!".to_string(), "malformed"),
    ] {
        let response = post_form(&client, "/auth/act-as", body).await;
        assert_eq!(
            location(&response),
            Some(format!("/app/error?reason={reason}").as_str())
        );
    }
}

#[rocket::async_test]
async fn post_local_rp_refusals_go_to_the_error_page() {
    let client = Client::tracked(rocket(common::create_test_pool()))
        .await
        .unwrap();
    for body in [String::new(), "signed_request=not-valid&username=a".into()] {
        let response = post_form(&client, "/auth/local-rp", body).await;
        assert_eq!(response.status(), Status::Found);
        assert_eq!(location(&response), Some("/app/error?reason=malformed"));
    }
}

const TOKEN: &str = "c2VhbGVk-dG9rZW4_";

fn return_body(callback_url: &str, token: &str) -> String {
    format!(
        "callback_url={}&encrypted_token={}",
        urlencoding::encode(callback_url),
        urlencoding::encode(token)
    )
}

async fn post_return<'c>(
    client: &'c Client,
    headers: &[(&'static str, &'static str)],
    body: String,
) -> LocalResponse<'c> {
    let mut request = client
        .post("/auth/return")
        .header(ContentType::Form)
        .body(body);
    for (name, value) in headers {
        request = request.header(Header::new(*name, *value));
    }
    request.dispatch().await
}

#[rocket::async_test]
async fn return_page_posts_the_token_to_the_callback() {
    let client = Client::tracked(rocket(common::create_test_pool()))
        .await
        .unwrap();
    let response = post_return(
        &client,
        &[("Sec-Fetch-Site", "same-origin")],
        return_body("https://app.test/cb?x=1&y=2", TOKEN),
    )
    .await;
    assert_eq!(response.status(), Status::Ok);
    assert_eq!(
        response.headers().get_one("Cache-Control"),
        Some("no-store")
    );
    let csp = response
        .headers()
        .get_one("Content-Security-Policy")
        .unwrap()
        .to_string();
    assert!(
        csp.starts_with("default-src 'none'; script-src 'nonce-"),
        "{csp}"
    );
    // A form-action would also block a redirect of the callback to another
    // origin.
    assert!(!csp.contains("form-action"), "{csp}");
    let nonce = csp
        .split("'nonce-")
        .nth(1)
        .and_then(|rest| rest.split('\'').next())
        .unwrap()
        .to_string();
    let html = response.into_string().await.unwrap();
    assert!(html.contains(r#"method="post" action="https://app.test/cb?x=1&amp;y=2""#));
    assert!(html.contains(&format!(
        r#"<input type="hidden" name="encrypted_token" value="{TOKEN}">"#
    )));
    assert!(html.contains(&format!(r#"<script nonce="{nonce}">"#)));
    // The no-JavaScript button has catalog text.
    assert!(html.contains("<button type=\"submit\">Continue</button>"));

    // An older browser with no Sec-Fetch-Site: Origin must name the host.
    let response = post_return(
        &client,
        &[("Origin", "https://idp.test"), ("Host", "idp.test")],
        return_body("http://127.0.0.1:8123/cb", TOKEN),
    )
    .await;
    assert_eq!(response.status(), Status::Ok);
}

#[rocket::async_test]
async fn return_page_refuses_other_origins_and_bad_values() {
    let client = Client::tracked(rocket(common::create_test_pool()))
        .await
        .unwrap();
    let good = || return_body("https://app.test/cb", TOKEN);
    for headers in [
        vec![],
        vec![("Sec-Fetch-Site", "cross-site")],
        vec![("Sec-Fetch-Site", "same-site")],
        vec![("Origin", "https://evil.test"), ("Host", "idp.test")],
        // Sec-Fetch-Site wins over a matching Origin.
        vec![
            ("Sec-Fetch-Site", "cross-site"),
            ("Origin", "https://idp.test"),
            ("Host", "idp.test"),
        ],
    ] {
        let response = post_return(&client, &headers, good()).await;
        assert_eq!(response.status(), Status::Forbidden, "{headers:?}");
    }
    for body in [
        return_body("javascript:alert(1)", TOKEN),
        return_body("/relative", TOKEN),
        return_body("https://app.test/cb", "not\"base64"),
        return_body("https://app.test/cb", ""),
    ] {
        let response = post_return(&client, &[("Sec-Fetch-Site", "same-origin")], body).await;
        assert_eq!(response.status(), Status::BadRequest);
    }
}

#[rocket::async_test]
async fn post_quantum_size_bodies_pass_the_body_limits() {
    let client = Client::tracked(rocket(common::create_test_pool()))
        .await
        .unwrap();
    // The return page takes a large token.
    let token = "A".repeat(LARGE);
    let response = post_return(
        &client,
        &[("Sec-Fetch-Site", "same-origin")],
        return_body("https://app.test/cb", &token),
    )
    .await;
    assert_eq!(response.status(), Status::Ok);
    assert!(response.into_string().await.unwrap().contains(&token));

    // Binary bodies: the handler sees the body and refuses its content, not
    // its size.
    for path in ["/hello", "/csil/v1/rpc"] {
        let response = client
            .post(path)
            .header(ContentType::new("application", "cbor"))
            .header(Header::new("Host", TEST_DOMAIN))
            .header(Header::new("Origin", format!("https://{TEST_DOMAIN}")))
            .body(vec![0xff_u8; LARGE])
            .dispatch()
            .await;
        assert_ne!(response.status(), Status::PayloadTooLarge, "{path}");
    }
}
