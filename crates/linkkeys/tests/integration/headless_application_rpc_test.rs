//! A headless server serves no person. With `HEADLESS_APPLICATION_RPC=true`
//! it also serves `/csil/v1/rpc`, but only the services that an application
//! calls. `Admin` stays on TCP only.
//!
//! `HEADLESS` is process-wide, so this file has one test and is its own test
//! binary.

use crate::common;

use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use common::net::{net_with_rpc, CannedRpc, StaticDns};
use csilgen_transport::rpc::{RpcRequest, RpcResponse};
use csilgen_transport::Status as RpcStatus;
use rocket::http::{ContentType, Status};
use rocket::local::asynchronous::Client;

const DOMAIN: &str = "headless-rpc.test";

async fn client() -> Client {
    std::env::set_var("DOMAIN_NAME", DOMAIN);
    std::env::set_var("DOMAIN_KEY_PASSPHRASE", "test-passphrase");
    let config = rocket::Config {
        secret_key: rocket::config::SecretKey::derive_from(&[7_u8; 64]),
        ..rocket::Config::debug_default()
    };
    let rocket = linkkeys::web::build_rocket(
        common::create_test_pool(),
        Arc::new(AtomicBool::new(true)),
        net_with_rpc(StaticDns::new(), CannedRpc::new()),
        config,
    );
    Client::tracked(rocket).await.expect("Rocket client")
}

async fn post(client: &Client, service: &str, op: &str) -> (Status, Option<RpcResponse>) {
    let response = client
        .post("/csil/v1/rpc")
        .header(ContentType::new("application", "cbor"))
        .body(RpcRequest::new(service, op, vec![0xa0]).encode().unwrap())
        .dispatch()
        .await;
    let status = response.status();
    let body = response.into_bytes().await.unwrap_or_default();
    (status, RpcResponse::decode(&body).ok())
}

#[rocket::async_test]
async fn a_headless_server_serves_only_application_services_and_only_on_request() {
    std::env::set_var("HEADLESS", "true");

    // Without the option, the carrier is not there at all.
    std::env::remove_var("HEADLESS_APPLICATION_RPC");
    let off = client().await;
    let (status, _) = post(&off, "Ops", "healthcheck").await;
    assert_eq!(status, Status::NotFound);

    std::env::set_var("HEADLESS_APPLICATION_RPC", "true");
    let on = client().await;

    // An application service reaches the dispatcher.
    let (status, reply) = post(&on, "Ops", "healthcheck").await;
    assert_eq!(status, Status::Ok);
    assert_eq!(reply.unwrap().status, RpcStatus::Ok);

    // `Rp` is served: the refusal is the missing API key, not the carrier.
    let (_, reply) = post(&on, "Rp", "resolve-domain-keys").await;
    let reply = reply.unwrap();
    assert_ne!(reply.status, RpcStatus::Ok);
    assert!(
        !reply.error.clone().unwrap_or_default().contains("headless"),
        "{:?}",
        reply.error
    );

    // Each other service that an application calls reaches its dispatch:
    // whatever the reply to this empty payload is, it is not the headless
    // refusal.
    for (service, op) in [
        ("ApplicationKeys", "get-application-keys"),
        ("ApplicationClaims", "get-claims"),
        ("ActAs", "refresh-grant"),
        ("Handshake", "handshake"),
        ("DomainKeys", "get-domain-keys"),
        ("UserKeys", "get-user-keys"),
    ] {
        let (status, reply) = post(&on, service, op).await;
        assert_eq!(status, Status::Ok, "{service}");
        let reply = reply.unwrap();
        assert_ne!(reply.status, RpcStatus::Forbidden, "{service}");
        assert!(
            !reply.error.clone().unwrap_or_default().contains("headless"),
            "{service}: {:?}",
            reply.error
        );
    }

    // Services for a person, an administrator, or a local application are
    // refused by name.
    for service in [
        "Admin",
        "Account",
        "Session",
        "BrowserAuthorization",
        "Device",
        "LocalRp",
    ] {
        let (status, reply) = post(&on, service, "any").await;
        assert_eq!(status, Status::Ok);
        let reply = reply.unwrap();
        assert_eq!(reply.status, RpcStatus::Forbidden, "{service}");
        assert!(
            reply.error.unwrap_or_default().contains("headless"),
            "{service}"
        );
    }

    std::env::remove_var("HEADLESS");
    std::env::remove_var("HEADLESS_APPLICATION_RPC");
}
