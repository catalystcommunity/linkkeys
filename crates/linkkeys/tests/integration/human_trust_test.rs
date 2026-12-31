use crate::common::{create_test_pool, data_factory};
use csilgen_transport::rpc::{RpcRequest, RpcResponse};
use liblinkkeys::generated::{self as codec, types::*};
use linkkeys::{db::models::User, services::domain_keys};
use std::sync::{atomic::AtomicBool, Arc};

#[test]
fn personal_confirmation_and_admin_preview() {
    std::env::set_var("DOMAIN_NAME", "trust.test");
    std::env::set_var("DOMAIN_KEY_PASSPHRASE", "test-passphrase");
    let pool = create_test_pool();
    data_factory::create_domain_key(&pool);
    let alice = pool.create_user("alice", "Alice").unwrap();
    let bob = pool.create_user("bob", "Bob").unwrap();
    let admin = pool
        .create_admin_account("root", "Admin", "fakehash")
        .unwrap();
    domain_keys::create_user_keys(&pool, "test-passphrase", &alice.id).unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let net = linkkeys::net::Net::production();
    let out = linkkeys::tcp::OutboundCtx {
        net: &net,
        rt: runtime.handle(),
    };
    let call = |user: &User, service: &str, op: &str, payload: Vec<u8>| {
        let env = RpcRequest::new(service, op, payload).encode().unwrap();
        let reply = RpcResponse::decode(&linkkeys::tcp::dispatch_web_envelope(
            &env,
            &Arc::new(AtomicBool::new(true)),
            &pool,
            Some(user),
            "localhost",
            &out,
        ))
        .unwrap();
        if reply.status.code() == 0 {
            Ok(reply.payload)
        } else {
            Err(reply.error)
        }
    };
    let admin_api = "TrustAdministration";
    let personal = "BrowserHuman";
    let empty = codec::encode_empty_request(&EmptyRequest {}).unwrap();
    std::env::remove_var("ENABLE_HUMAN_ENDORSEMENTS");
    assert!(call(&bob, personal, "status", empty.clone()).is_err());
    std::env::set_var("ENABLE_HUMAN_ENDORSEMENTS", "true");
    std::env::remove_var("ENABLE_TRUST_ADMIN");
    assert!(call(&admin, admin_api, "graph", empty.clone()).is_err());
    std::env::set_var("ENABLE_TRUST_ADMIN", "true");
    assert!(call(&admin, personal, "status", empty.clone()).is_err());
    assert!(call(&bob, admin_api, "graph", empty).is_err());
    let change = TrustChange {
        action: "policy".into(),
        reason: "Bootstrap".into(),
        target: String::new(),
        policy: Some(HumanPolicy {
            accounts: vec![format!("{}@trust.test", alice.id)],
            domains: vec![],
            quorum: None,
        }),
    };
    let preview = call(
        &admin,
        admin_api,
        "preview",
        codec::encode_trust_change(&change).unwrap(),
    )
    .unwrap();
    call(&admin, admin_api, "apply", preview.clone()).unwrap();
    assert!(call(&admin, admin_api, "apply", preview).is_err());
    let req = call(
        &bob,
        personal,
        "request",
        codec::encode_human_request_target(&HumanRequestTarget {
            signer_name: "alice@trust.test".into(),
        })
        .unwrap(),
    )
    .unwrap();
    assert!(call(&bob, personal, "confirm", req.clone()).is_err());
    let mut altered = codec::decode_human_request(&req).unwrap();
    altered.subject_name = "different@trust.test".into();
    assert!(call(
        &alice,
        personal,
        "confirm",
        codec::encode_human_request(&altered).unwrap()
    )
    .is_err());
    call(&alice, personal, "confirm", req.clone()).unwrap();
    assert!(call(&alice, personal, "confirm", req).is_err());
    let ticket = HumanTicket {
        domain: "trust.test".into(),
        request_id: altered.request_id,
    };
    let proof = call(
        &admin,
        admin_api,
        "evidence",
        codec::encode_human_ticket(&ticket).unwrap(),
    )
    .unwrap();
    let answer = codec::decode_signed_human_answer(&proof).unwrap().answer;
    assert_eq!(answer.signer, format!("{}@trust.test", alice.id));
    assert_eq!(answer.request.subject, format!("{}@trust.test", bob.id));
    assert!(answer.validated_human);
    let claim = pool.list_active_claims(&bob.id).unwrap().pop().unwrap();
    assert_eq!(claim.claim_type, "is_human");
    assert_eq!(claim.claim_value, b"true");
    assert!(!claim.signatures.is_empty());
    let removal = TrustChange {
        action: "remove".into(),
        target: format!("{}@trust.test", alice.id),
        reason: "Test".into(),
        policy: None,
    };
    let preview = call(
        &admin,
        admin_api,
        "preview",
        codec::encode_trust_change(&removal).unwrap(),
    )
    .unwrap();
    assert_eq!(codec::decode_trust_preview(&preview).unwrap().lost.len(), 2);
    call(&admin, admin_api, "apply", preview.clone()).unwrap();
    assert!(call(&admin, admin_api, "apply", preview).is_err());
    assert!(pool.list_active_claims(&bob.id).unwrap().is_empty());
}

#[test]
fn uniqueness_follows_claim_policy() {
    let pool = create_test_pool();
    let a = pool.create_user("first", "First").unwrap();
    let b = pool.create_user("second", "Second").unwrap();
    let mut policy = data_factory::create_claim_policy(
        &pool,
        &[
            ("claim_type".into(), "membership".into()),
            ("unique_value".into(), true.into()),
        ]
        .into(),
    );
    let insert = |user: &str| {
        pool.create_claim(
            &uuid::Uuid::now_v7().to_string(),
            user,
            "membership",
            b"number",
            &[],
            None,
            liblinkkeys::timestamp::now_whole_seconds(),
        )
    };
    let first = insert(&a.id).unwrap();
    assert!(insert(&b.id).is_err());
    pool.remove_claim(&first.id).unwrap();
    insert(&b.id).unwrap();
    policy.unique_value = false;
    pool.upsert_claim_policy(policy.clone()).unwrap();
    insert(&a.id).unwrap();
    policy.unique_value = true;
    assert!(pool.upsert_claim_policy(policy).is_err());
}

/// A request names its signer as typed. The signer's domain matches the name
/// by fold: a request to `ALICE@Trust.Test` is for the account `Alice`.
#[test]
fn a_request_reaches_its_signer_in_any_case() {
    std::env::set_var("DOMAIN_NAME", "trust.test");
    std::env::set_var("DOMAIN_KEY_PASSPHRASE", "test-passphrase");
    std::env::set_var("ENABLE_HUMAN_ENDORSEMENTS", "true");
    let pool = create_test_pool();
    data_factory::create_domain_key(&pool);
    let alice = pool.create_user("Alice", "Alice").unwrap();
    let bob = pool.create_user("bob", "Bob").unwrap();
    let carol = pool.create_user("carol", "Carol").unwrap();
    domain_keys::create_user_keys(&pool, "test-passphrase", &alice.id).unwrap();
    domain_keys::create_user_keys(&pool, "test-passphrase", &carol.id).unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let net = linkkeys::net::Net::production();
    let out = linkkeys::tcp::OutboundCtx {
        net: &net,
        rt: runtime.handle(),
    };
    let call = |user: &User, op: &str, payload: Vec<u8>| {
        let env = RpcRequest::new("BrowserHuman", op, payload)
            .encode()
            .unwrap();
        let reply = RpcResponse::decode(&linkkeys::tcp::dispatch_web_envelope(
            &env,
            &Arc::new(AtomicBool::new(true)),
            &pool,
            Some(user),
            "localhost",
            &out,
        ))
        .unwrap();
        if reply.status.code() == 0 {
            Ok(reply.payload)
        } else {
            Err(reply.error)
        }
    };
    let target = |name: &str| {
        codec::encode_human_request_target(&HumanRequestTarget {
            signer_name: name.into(),
        })
        .unwrap()
    };
    // Bob cannot ask himself in another case.
    assert!(call(&bob, "request", target("BOB@trust.test")).is_err());

    let req = call(&bob, "request", target("aLICE@Trust.Test")).unwrap();
    let request = codec::decode_human_request(&req).unwrap();
    assert_eq!(request.signer_name, "aLICE@trust.test");
    assert!(call(&carol, "confirm", req.clone()).is_err());
    call(&alice, "confirm", req).unwrap();
}
