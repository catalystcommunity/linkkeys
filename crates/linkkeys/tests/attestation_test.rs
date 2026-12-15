// Attested (lane-C) claims: a third-party issuer signs a claim about one of our
// accounts; we keep & store the issuer's signature and can verify it against the
// issuer's (cached) public key. Exercises the FK-relaxed claim_signatures +
// peer-key cache + the attestation service, against a real DB.

mod common;

use common::data_factory::{create_domain_key, create_relation, create_user, DataMap};
use liblinkkeys::generated::types::{Claim, SignedSigningRequest};
use linkkeys::db::models::PeerKey;
use linkkeys::services::attestation::{self, VerifiedDepositRequest};
use std::sync::{Mutex, MutexGuard};

const OUR_DOMAIN: &str = "test.com";
const ISSUER: &str = "dmv.test";

static ENV_LOCK: Mutex<()> = Mutex::new(());

fn lock_env() -> MutexGuard<'static, ()> {
    ENV_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Mint an issuer keypair + an issuer-signed claim about `subject_id`, and return
/// the claim plus the issuer's public key (to cache as a peer key).
fn issuer_signed_claim(
    subject_id: &str,
    claim_type: &str,
    value: &[u8],
) -> (liblinkkeys::generated::types::Claim, PeerKey) {
    let (vk, sk) = liblinkkeys::crypto::generate_ed25519_keypair();
    let pk_bytes = vk.as_bytes().to_vec();
    let key_id = format!("issuer-key-{}", uuid::Uuid::now_v7());
    let claim_id = uuid::Uuid::now_v7().to_string();

    let claim = liblinkkeys::claims::sign_claim(
        &liblinkkeys::claims::ClaimSpec {
            claim_id: &claim_id,
            claim_type,
            claim_value: value,
            user_id: subject_id,
            subject_domain: OUR_DOMAIN,
            expires_at: None,
            attested_at: liblinkkeys::timestamp::parse_rfc3339("2026-07-01T00:00:00+00:00")
                .unwrap(),
        },
        &[liblinkkeys::claims::ClaimSigner {
            domain: ISSUER,
            key_id: &key_id,
            algorithm: liblinkkeys::crypto::SigningAlgorithm::Ed25519,
            private_key_bytes: &sk.to_bytes(),
        }],
    )
    .expect("sign issuer claim");

    let peer = PeerKey {
        domain: ISSUER.to_string(),
        key_id,
        public_key: pk_bytes.clone(),
        algorithm: "ed25519".to_string(),
        fingerprint: liblinkkeys::crypto::fingerprint(&pk_bytes),
        key_usage: "sign".to_string(),
        expires_at: liblinkkeys::timestamp::now_whole_milliseconds() + time::Duration::days(365),
        revoked_at: None,
    };
    (claim, peer)
}

/// A signing request that our domain signed: `subject` asks ISSUER for
/// `types`. It expires `expires_in` from now.
fn signed_request(
    pool: &linkkeys::db::DbPool,
    subject: &str,
    types: &[&str],
    expires_in: time::Duration,
) -> SignedSigningRequest {
    let key = pool
        .list_active_domain_keys()
        .unwrap()
        .into_iter()
        .find(|k| k.key_usage == "sign")
        .expect("a domain signing key");
    let private_key =
        liblinkkeys::crypto::decrypt_private_key(&key.private_key_encrypted, b"test-passphrase")
            .unwrap();
    let types: Vec<String> = types.iter().map(|t| t.to_string()).collect();
    let now = liblinkkeys::timestamp::now_whole_seconds();
    liblinkkeys::signing_request::sign_signing_request(
        &liblinkkeys::signing_request::SigningRequestSpec {
            request_id: &uuid::Uuid::now_v7().to_string(),
            subject_user_id: subject,
            subject_domain: OUR_DOMAIN,
            issuer_domain: ISSUER,
            requested_claim_types: &types,
            nonce: &uuid::Uuid::now_v7().to_string(),
            issued_at: now - time::Duration::minutes(1),
            expires_at: now + expires_in,
            callback: None,
        },
        &[liblinkkeys::claims::ClaimSigner {
            domain: OUR_DOMAIN,
            key_id: &key.id,
            algorithm: liblinkkeys::crypto::SigningAlgorithm::Ed25519,
            private_key_bytes: &private_key,
        }],
    )
    .unwrap()
}

/// The checked request for `claim`, from a live request of its subject for
/// its claim type.
fn verified_request(pool: &linkkeys::db::DbPool, claim: &Claim) -> VerifiedDepositRequest {
    let signed = signed_request(
        pool,
        &claim.user_id,
        &[&claim.claim_type],
        time::Duration::hours(1),
    );
    attestation::verify_deposit_request(pool, claim, &signed).expect("request verifies")
}

fn setup() -> (MutexGuard<'static, ()>, linkkeys::db::DbPool, String) {
    let env_guard = lock_env();
    std::env::set_var("DOMAIN_NAME", OUR_DOMAIN);
    let pool = common::create_test_pool();
    create_domain_key(&pool);
    let user = create_user(&pool, &DataMap::new());
    (env_guard, pool, user.id)
}

#[test]
fn trusted_issuer_claim_is_stored_and_verifies() {
    let (_env_guard, pool, uid) = setup();
    let (claim, peer) = issuer_signed_claim(&uid, "age_over_21", b"true");

    pool.cache_peer_key(&peer).expect("cache issuer key");
    pool.add_trusted_issuer("age_over_21", ISSUER)
        .expect("trust issuer");

    let request = verified_request(&pool, &claim);
    attestation::verify_and_store_attested(&pool, &claim, &request).expect("accept attested claim");

    // Stored verbatim, with the EXTERNAL signature (issuer domain + key id) intact.
    let stored = pool.list_active_claims(&uid).unwrap();
    let c = stored
        .iter()
        .find(|c| c.claim_type == "age_over_21")
        .expect("claim stored");
    assert_eq!(c.claim_value, b"true");
    assert_eq!(c.signatures.len(), 1);
    assert_eq!(c.signatures[0].domain, ISSUER);

    // One-click verify resolves the issuer's cached key and checks out.
    let v = attestation::verify_stored_claim(&pool, &claim);
    assert!(v.verified, "should verify against the cached issuer key");
    assert_eq!(v.signed_by, vec![ISSUER.to_string()]);
}

#[test]
fn deposit_via_rpc_dispatch_stores_claim() {
    let (_env_guard, pool, uid) = setup();
    let (claim, peer) = issuer_signed_claim(&uid, "age_over_21", b"true");
    pool.cache_peer_key(&peer).unwrap();
    pool.add_trusted_issuer("age_over_21", ISSUER).unwrap();

    // Deposit over the CBOR-RPC dispatch (the server-to-server API), not a REST
    // route — issuer's server -> subject's domain.
    let signing_request = signed_request(&pool, &uid, &["age_over_21"], time::Duration::hours(1));
    let req = liblinkkeys::generated::types::DepositClaimRequest {
        claim,
        signing_request,
    };
    let payload = liblinkkeys::generated::encode_deposit_claim_request(&req).unwrap();
    let (status, resp) =
        linkkeys::tcp::dispatch_for_test("Attestation", "deposit-claim", payload, &pool, None);
    assert_eq!(status, 0, "deposit should succeed");
    let r = liblinkkeys::generated::decode_deposit_claim_response(&resp).unwrap();
    assert!(r.stored);
    assert!(pool
        .list_active_claims(&uid)
        .unwrap()
        .iter()
        .any(|c| c.claim_type == "age_over_21"));
}

#[test]
fn untrusted_issuer_is_rejected() {
    let (_env_guard, pool, uid) = setup();
    let (claim, peer) = issuer_signed_claim(&uid, "age_over_21", b"true");
    pool.cache_peer_key(&peer).unwrap();
    // No add_trusted_issuer → the signature is valid but the issuer isn't trusted.
    let request = verified_request(&pool, &claim);
    let err = attestation::verify_and_store_attested(&pool, &claim, &request).unwrap_err();
    assert_eq!(err.code, 403);
}

#[test]
fn tampered_value_fails_verification() {
    let (_env_guard, pool, uid) = setup();
    let (mut claim, peer) = issuer_signed_claim(&uid, "age_over_21", b"true");
    pool.cache_peer_key(&peer).unwrap();
    pool.add_trusted_issuer("age_over_21", ISSUER).unwrap();
    // Flip the value after signing — signature no longer matches.
    claim.claim_value = b"false".to_vec();

    let request = verified_request(&pool, &claim);
    let err = attestation::verify_and_store_attested(&pool, &claim, &request).unwrap_err();
    assert_eq!(err.code, 400);
    assert!(!attestation::verify_stored_claim(&pool, &claim).verified);
}

#[test]
fn minted_signing_request_verifies_against_domain_keys() {
    let _env_guard = lock_env();
    std::env::set_var("DOMAIN_NAME", OUR_DOMAIN);
    std::env::set_var("DOMAIN_KEY_PASSPHRASE", "test-passphrase");
    let pool = common::create_test_pool();
    common::data_factory::create_domain_key(&pool);
    let user = create_user(&pool, &DataMap::new());

    let types = vec!["age_over_21".to_string()];
    let signed =
        linkkeys::services::attestation::mint_signing_request(&pool, &user.id, ISSUER, &types)
            .expect("mint signing request");

    // An issuer would verify it against our DNS-pinned domain keys.
    let keys: Vec<liblinkkeys::generated::types::DomainPublicKey> = pool
        .list_active_domain_keys()
        .unwrap()
        .iter()
        .map(Into::into)
        .collect();
    let keysets = vec![liblinkkeys::claims::DomainKeySet {
        domain: OUR_DOMAIN.to_string(),
        keys,
    }];
    let req =
        liblinkkeys::signing_request::verify_signing_request(&signed, OUR_DOMAIN, ISSUER, &keysets)
            .expect("issuer verifies the request");
    assert_eq!(req.subject_user_id, user.id);
    assert_eq!(req.issuer_domain, ISSUER);
    assert_eq!(req.requested_claim_types, types);
    assert!(req.callback.is_some());
}

#[test]
fn verify_without_cached_key_is_unverified() {
    let (_env_guard, pool, uid) = setup();
    let (claim, _peer) = issuer_signed_claim(&uid, "age_over_21", b"true");
    // Issuer key never cached → cannot resolve → unverified (fail closed).
    assert!(!attestation::verify_stored_claim(&pool, &claim).verified);
}

#[test]
fn issuer_policy_denies_subject_tld_and_issued_claims_expire() {
    let _env_guard = lock_env();
    std::env::set_var("DOMAIN_NAME", "issuer.test");
    std::env::set_var("DOMAIN_KEY_PASSPHRASE", "test-passphrase");
    std::env::set_var("ATTESTATION_DENY_SUBJECT_TLDS", "ru");
    let pool = common::create_test_pool();
    create_domain_key(&pool);

    let denied = attestation::issue_attested_claim(
        &pool,
        "remote-user",
        "example.ru",
        "linkidspec_signed",
        b"2026-06-30",
    )
    .unwrap_err();
    assert_eq!(denied.code, 403);

    std::env::remove_var("ATTESTATION_DENY_SUBJECT_TLDS");
    let claim = attestation::issue_attested_claim(
        &pool,
        "remote-user",
        "home.test",
        "linkidspec_signed",
        b"2026-06-30",
    )
    .expect("claim issued");
    assert_eq!(claim.claim_type, "linkidspec_signed");
    assert!(claim.expires_at.is_some(), "issued attestations expire");
}

#[test]
fn subject_domain_policy_can_be_evaluated_with_temporary_denies() {
    let exact = attestation::subject_domain_policy_decision_with_denies(
        "Blocked.Example.",
        &["blocked.example".to_string()],
        &[],
    );
    assert!(!exact.allowed);
    assert!(exact.reason.contains("explicitly denied"));

    let tld =
        attestation::subject_domain_policy_decision_with_denies("news.ru", &[], &[".ru".into()]);
    assert!(!tld.allowed);
    assert!(tld.reason.contains(".ru"));

    let allowed =
        attestation::subject_domain_policy_decision_with_denies("partner.example", &[], &[]);
    assert!(allowed.allowed);
}

#[test]
fn per_claim_issue_relation_authorizes_without_manage_claims() {
    let _env_guard = lock_env();
    std::env::set_var("DOMAIN_NAME", OUR_DOMAIN);
    let pool = common::create_test_pool();
    let user = create_user(&pool, &DataMap::new());

    assert!(!attestation::user_can_issue_claim(
        &pool,
        &user.id,
        "linkidspec_signed"
    ));
    create_relation(
        &pool,
        "user",
        &user.id,
        "issue_claims",
        "claim_type",
        "linkidspec_signed",
    );
    assert!(attestation::user_can_issue_claim(
        &pool,
        &user.id,
        "linkidspec_signed"
    ));
    assert!(!attestation::user_can_issue_claim(
        &pool,
        &user.id,
        "age_over_21"
    ));
}

#[test]
fn a_checked_request_stores_one_claim_of_its_claim_type() {
    let (_env_guard, pool, uid) = setup();
    pool.add_trusted_issuer("age_over_21", ISSUER).unwrap();
    let (claim, peer) = issuer_signed_claim(&uid, "age_over_21", b"true");
    pool.cache_peer_key(&peer).unwrap();
    let request = verified_request(&pool, &claim);
    assert!(!attestation::deposit_request_used(&pool, &request).unwrap());

    attestation::verify_and_store_attested(&pool, &claim, &request).expect("first claim");
    assert!(attestation::deposit_request_used(&pool, &request).unwrap());

    // The store itself refuses a second claim for the same request and type,
    // also when the caller skips the peek.
    let (second, second_peer) = issuer_signed_claim(&uid, "age_over_21", b"true");
    pool.cache_peer_key(&second_peer).unwrap();
    let err = attestation::verify_and_store_attested(&pool, &second, &request).unwrap_err();
    assert_eq!(err.code, 409);
    assert_eq!(err.message, attestation::DEPOSIT_REQUEST_USED);
    let stored = pool.list_active_claims(&uid).unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].id, claim.claim_id);
}

#[test]
fn a_checked_request_is_bound_to_its_claim() {
    let (_env_guard, pool, uid) = setup();
    pool.add_trusted_issuer("age_over_21", ISSUER).unwrap();
    pool.add_trusted_issuer("email_verified", ISSUER).unwrap();
    let other = create_user(&pool, &DataMap::new()).id;
    let (claim, peer) = issuer_signed_claim(&uid, "age_over_21", b"true");
    pool.cache_peer_key(&peer).unwrap();
    let request = verified_request(&pool, &claim);

    // The same checked request with a claim of another subject or type.
    for (subject, claim_type) in [(other.as_str(), "age_over_21"), (&uid, "email_verified")] {
        let (wrong, wrong_peer) = issuer_signed_claim(subject, claim_type, b"true");
        pool.cache_peer_key(&wrong_peer).unwrap();
        let err = attestation::verify_and_store_attested(&pool, &wrong, &request).unwrap_err();
        assert_eq!(err.message, attestation::DEPOSIT_REFUSED);
    }
    assert!(pool.list_active_claims(&other).unwrap().is_empty());
    assert!(pool.list_active_claims(&uid).unwrap().is_empty());
}

#[test]
fn a_used_row_of_an_expired_request_is_deleted_on_the_next_store() {
    let (_env_guard, pool, uid) = setup();
    let (old_claim, _) = issuer_signed_claim(&uid, "age_over_21", b"true");
    let expired = liblinkkeys::timestamp::now_whole_seconds() - time::Duration::hours(1);
    assert!(pool
        .store_claim_for_signing_request("old-request", expired, &old_claim)
        .unwrap());
    assert!(pool
        .signing_request_claim_type_used("old-request", "age_over_21")
        .unwrap());

    let (new_claim, _) = issuer_signed_claim(&uid, "age_over_21", b"true");
    let live = liblinkkeys::timestamp::now_whole_seconds() + time::Duration::hours(1);
    assert!(pool
        .store_claim_for_signing_request("new-request", live, &new_claim)
        .unwrap());

    assert!(!pool
        .signing_request_claim_type_used("old-request", "age_over_21")
        .unwrap());
    assert!(pool
        .signing_request_claim_type_used("new-request", "age_over_21")
        .unwrap());
    // Only the used row goes; the claim stays.
    assert_eq!(pool.list_active_claims(&uid).unwrap().len(), 2);
}

#[test]
fn a_failed_claim_store_leaves_no_used_row() {
    let (_env_guard, pool, uid) = setup();
    let (claim, _) = issuer_signed_claim(&uid, "age_over_21", b"true");
    let live = liblinkkeys::timestamp::now_whole_seconds() + time::Duration::hours(1);
    assert!(pool
        .store_claim_for_signing_request("request-a", live, &claim)
        .unwrap());
    // The same claim id again: the claim insert fails, so the used row of
    // the second request rolls back with it.
    assert!(pool
        .store_claim_for_signing_request("request-b", live, &claim)
        .is_err());
    assert!(!pool
        .signing_request_claim_type_used("request-b", "age_over_21")
        .unwrap());
}

/// The used rows survive a backup and restore, so a restore does not let a
/// live request give a second claim of the same type. Restore supports the
/// SQLite backend only.
#[test]
fn used_signing_requests_survive_backup_and_restore() {
    let (_env_guard, pool, uid) = setup();
    if !matches!(pool, linkkeys::db::DbPool::Sqlite(_)) {
        return;
    }
    let live = liblinkkeys::timestamp::now_whole_seconds() + time::Duration::hours(1);
    let (kept, _) = issuer_signed_claim(&uid, "age_over_21", b"true");
    assert!(pool
        .store_claim_for_signing_request("kept-request", live, &kept)
        .unwrap());

    let backup = linkkeys::backup::create_backup(
        &pool,
        "test-passphrase",
        linkkeys::backup::BackupOptions {
            rotate: false,
            include_passphrase: false,
        },
    )
    .expect("backup");
    let key = backup.new_key.expect("first backup generates a key");

    let (later, _) = issuer_signed_claim(&uid, "age_over_21", b"true");
    assert!(pool
        .store_claim_for_signing_request("later-request", live, &later)
        .unwrap());

    linkkeys::backup::restore_backup(
        &pool,
        &backup.ciphertext,
        linkkeys::backup::RestoreOptions { key, force: true },
    )
    .expect("restore");

    assert!(pool
        .signing_request_claim_type_used("kept-request", "age_over_21")
        .unwrap());
    assert!(!pool
        .signing_request_claim_type_used("later-request", "age_over_21")
        .unwrap());
}
