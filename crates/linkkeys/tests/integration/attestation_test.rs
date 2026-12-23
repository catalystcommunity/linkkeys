// Attested (lane-C) claims: a third-party issuer signs a claim about one of our
// accounts; we keep & store the issuer's signature and can verify it against the
// issuer's (cached) public key. Exercises the FK-relaxed claim_signatures +
// peer-key cache + the attestation service, against a real DB.

use crate::common;

use common::data_factory::{create_domain_key, create_relation, create_user, DataMap};
use liblinkkeys::generated::types::{Claim, SignedSigningRequest};
use linkkeys::db::models::PeerKey;
use linkkeys::db::used_signing_requests::{DepositStore, USED_ROW_GRACE};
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
    issuer_signed_claim_at(
        subject_id,
        claim_type,
        value,
        liblinkkeys::timestamp::now_whole_seconds(),
    )
}

/// [`issuer_signed_claim`] with the given attestation time.
fn issuer_signed_claim_at(
    subject_id: &str,
    claim_type: &str,
    value: &[u8],
    attested_at: time::OffsetDateTime,
) -> (liblinkkeys::generated::types::Claim, PeerKey) {
    let (pk_bytes, sk) =
        liblinkkeys::crypto::generate_keypair(liblinkkeys::crypto::SigningAlgorithm::MlDsa65);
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
            attested_at,
        },
        &[liblinkkeys::claims::ClaimSigner {
            domain: ISSUER,
            key_id: &key_id,
            algorithm: liblinkkeys::crypto::SigningAlgorithm::MlDsa65,
            private_key_bytes: &sk,
        }],
    )
    .expect("sign issuer claim");

    let peer = PeerKey {
        domain: ISSUER.to_string(),
        key_id,
        public_key: pk_bytes.clone(),
        algorithm: "ml_dsa_65".to_string(),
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
            algorithm: liblinkkeys::crypto::SigningAlgorithm::MlDsa65,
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
fn a_used_row_is_deleted_only_after_the_grace_period() {
    let (_env_guard, pool, uid) = setup();
    let now = liblinkkeys::timestamp::now_whole_seconds();
    let hour = time::Duration::hours(1);
    // Stored while live. One request expired more than the grace period
    // ago, the other expired inside the grace period.
    let old_expiry = now - USED_ROW_GRACE - hour;
    let (old_claim, _) = issuer_signed_claim(&uid, "age_over_21", b"true");
    assert_eq!(
        pool.store_claim_for_signing_request_at(
            "old-request",
            old_expiry,
            &old_claim,
            old_expiry - hour
        )
        .unwrap(),
        DepositStore::Stored
    );
    let recent_expiry = now - hour;
    let (recent_claim, _) = issuer_signed_claim(&uid, "age_over_21", b"true");
    assert_eq!(
        pool.store_claim_for_signing_request_at(
            "recent-request",
            recent_expiry,
            &recent_claim,
            recent_expiry - hour
        )
        .unwrap(),
        DepositStore::Stored
    );

    let (new_claim, _) = issuer_signed_claim(&uid, "age_over_21", b"true");
    assert_eq!(
        pool.store_claim_for_signing_request("new-request", now + hour, &new_claim)
            .unwrap(),
        DepositStore::Stored
    );

    assert!(!pool
        .signing_request_claim_type_used("old-request", "age_over_21")
        .unwrap());
    assert!(
        pool.signing_request_claim_type_used("recent-request", "age_over_21")
            .unwrap(),
        "a row inside the grace period stays"
    );
    assert!(pool
        .signing_request_claim_type_used("new-request", "age_over_21")
        .unwrap());
    // Only the used row goes; the claims stay.
    assert_eq!(pool.list_active_claims(&uid).unwrap().len(), 3);
}

/// The store refuses an expired request in its own transaction, also when
/// the request was live at `verify_deposit_request` (a slow key fetch came
/// between). It stores nothing and does not use the request.
#[test]
fn the_store_refuses_a_request_that_expired_after_the_check() {
    let (_env_guard, pool, uid) = setup();
    let (claim, _) = issuer_signed_claim(&uid, "age_over_21", b"true");
    let expired = liblinkkeys::timestamp::now_whole_seconds() - time::Duration::seconds(1);
    assert_eq!(
        pool.store_claim_for_signing_request("late-request", expired, &claim)
            .unwrap(),
        DepositStore::RequestExpired
    );
    assert!(!pool
        .signing_request_claim_type_used("late-request", "age_over_21")
        .unwrap());
    assert!(pool.list_active_claims(&uid).unwrap().is_empty());
}

/// The same through the service: a request checked while live, then held
/// past its expiry before the store, gets the general refusal.
#[test]
fn a_deposit_held_past_the_request_expiry_is_refused() {
    let (_env_guard, pool, uid) = setup();
    pool.add_trusted_issuer("age_over_21", ISSUER).unwrap();
    let (claim, peer) = issuer_signed_claim(&uid, "age_over_21", b"true");
    pool.cache_peer_key(&peer).unwrap();
    // Long enough to be still live at the first check on a busy CI runner.
    let signed = signed_request(&pool, &uid, &["age_over_21"], time::Duration::seconds(5));
    let request = attestation::verify_deposit_request(&pool, &claim, &signed).expect("live");
    // The store reads the real clock (it takes no `now`, on purpose), so
    // wait until the request is just past its expiry.
    let wait = request.expires_at() - liblinkkeys::timestamp::now_whole_milliseconds()
        + time::Duration::milliseconds(20);
    if wait.is_positive() {
        std::thread::sleep(wait.unsigned_abs());
    }
    let err = attestation::verify_and_store_attested(&pool, &claim, &request).unwrap_err();
    assert_eq!(err.code, 403);
    assert_eq!(err.message, attestation::DEPOSIT_REFUSED);
    assert!(!attestation::deposit_request_used(&pool, &request).unwrap());
    assert!(pool.list_active_claims(&uid).unwrap().is_empty());
}

/// A claim attested before the window of the request (an OLDER claim of
/// the same issuer) is refused and does not use the request, so the real,
/// fresh deposit of the issuer still stores.
#[test]
fn an_older_claim_does_not_use_the_request() {
    let (_env_guard, pool, uid) = setup();
    pool.add_trusted_issuer("age_over_21", ISSUER).unwrap();
    let signed = signed_request(&pool, &uid, &["age_over_21"], time::Duration::hours(1));
    // The request is issued one minute ago; the skew is 5 minutes.
    let before = liblinkkeys::timestamp::now_whole_seconds()
        - time::Duration::minutes(1)
        - time::Duration::seconds(attestation::DEPOSIT_CLOCK_SKEW_SECONDS + 1);
    let (old, old_peer) = issuer_signed_claim_at(&uid, "age_over_21", b"true", before);
    pool.cache_peer_key(&old_peer).unwrap();
    let err = attestation::verify_deposit_request(&pool, &old, &signed).unwrap_err();
    assert_eq!(err.code, 403);
    assert_eq!(err.message, attestation::DEPOSIT_REFUSED);

    // Over the dispatch too.
    let payload = liblinkkeys::generated::encode_deposit_claim_request(
        &liblinkkeys::generated::types::DepositClaimRequest {
            claim: old,
            signing_request: signed.clone(),
        },
    )
    .unwrap();
    let (status, _) =
        linkkeys::tcp::dispatch_for_test("Attestation", "deposit-claim", payload, &pool, None);
    assert_ne!(status, 0);
    assert!(pool.list_active_claims(&uid).unwrap().is_empty());

    let (fresh, fresh_peer) = issuer_signed_claim(&uid, "age_over_21", b"true");
    pool.cache_peer_key(&fresh_peer).unwrap();
    let request = attestation::verify_deposit_request(&pool, &fresh, &signed).expect("fresh claim");
    assert!(!attestation::deposit_request_used(&pool, &request).unwrap());
    attestation::verify_and_store_attested(&pool, &fresh, &request).expect("fresh claim stores");
}

/// A claim attested after the window (after the request expired, beyond
/// the skew) is refused.
#[test]
fn a_claim_attested_after_the_window_is_refused() {
    let (_env_guard, pool, uid) = setup();
    pool.add_trusted_issuer("age_over_21", ISSUER).unwrap();
    let signed = signed_request(&pool, &uid, &["age_over_21"], time::Duration::hours(1));
    let after = liblinkkeys::timestamp::now_whole_seconds()
        + time::Duration::hours(1)
        + time::Duration::seconds(attestation::DEPOSIT_CLOCK_SKEW_SECONDS + 1);
    let (late, peer) = issuer_signed_claim_at(&uid, "age_over_21", b"true", after);
    pool.cache_peer_key(&peer).unwrap();
    let err = attestation::verify_deposit_request(&pool, &late, &signed).unwrap_err();
    assert_eq!(err.message, attestation::DEPOSIT_REFUSED);

    // Inside the skew on each side is accepted.
    for attested_at in [
        liblinkkeys::timestamp::now_whole_seconds()
            - time::Duration::minutes(1)
            - time::Duration::seconds(attestation::DEPOSIT_CLOCK_SKEW_SECONDS - 5),
        liblinkkeys::timestamp::now_whole_seconds()
            + time::Duration::hours(1)
            + time::Duration::seconds(attestation::DEPOSIT_CLOCK_SKEW_SECONDS - 5),
    ] {
        let (claim, _) = issuer_signed_claim_at(&uid, "age_over_21", b"true", attested_at);
        attestation::verify_deposit_request(&pool, &claim, &signed).expect("inside the skew");
    }
}

/// The service-level store re-checks the window, so a checked request
/// cannot store a claim of another time.
#[test]
fn the_store_rechecks_the_window() {
    let (_env_guard, pool, uid) = setup();
    pool.add_trusted_issuer("age_over_21", ISSUER).unwrap();
    let (fresh, _) = issuer_signed_claim(&uid, "age_over_21", b"true");
    let request = verified_request(&pool, &fresh);
    let (old, old_peer) = issuer_signed_claim_at(
        &uid,
        "age_over_21",
        b"true",
        liblinkkeys::timestamp::now_whole_seconds() - time::Duration::days(30),
    );
    pool.cache_peer_key(&old_peer).unwrap();
    let err = attestation::verify_and_store_attested(&pool, &old, &request).unwrap_err();
    assert_eq!(err.message, attestation::DEPOSIT_REFUSED);
    assert!(!attestation::deposit_request_used(&pool, &request).unwrap());
}

/// A claim id that is not a UUID in canonical form gets 400 before any
/// other work, on both backends.
#[test]
fn a_claim_id_that_is_not_a_canonical_uuid_is_refused() {
    let (_env_guard, pool, uid) = setup();
    pool.add_trusted_issuer("age_over_21", ISSUER).unwrap();
    let (good, _) = issuer_signed_claim(&uid, "age_over_21", b"true");
    for bad_id in [
        "not-a-uuid".to_string(),
        good.claim_id.to_uppercase(),
        good.claim_id.replace('-', ""),
        format!("{{{}}}", good.claim_id),
    ] {
        let mut claim = good.clone();
        claim.claim_id = bad_id;
        let err = attestation::check_deposit_shape(&claim).unwrap_err();
        assert_eq!(err.code, 400);

        let signing_request =
            signed_request(&pool, &uid, &["age_over_21"], time::Duration::hours(1));
        let payload = liblinkkeys::generated::encode_deposit_claim_request(
            &liblinkkeys::generated::types::DepositClaimRequest {
                claim,
                signing_request,
            },
        )
        .unwrap();
        let (status, _) =
            linkkeys::tcp::dispatch_for_test("Attestation", "deposit-claim", payload, &pool, None);
        // A 400 is the wire status MalformedEnvelope (1).
        assert_eq!(status, 1);
    }
    assert!(attestation::check_deposit_shape(&good).is_ok());
    assert!(pool.list_active_claims(&uid).unwrap().is_empty());
}

#[test]
fn a_failed_claim_store_leaves_no_used_row() {
    let (_env_guard, pool, uid) = setup();
    let (claim, _) = issuer_signed_claim(&uid, "age_over_21", b"true");
    let live = liblinkkeys::timestamp::now_whole_seconds() + time::Duration::hours(1);
    assert_eq!(
        pool.store_claim_for_signing_request("request-a", live, &claim)
            .unwrap(),
        DepositStore::Stored
    );
    // The same claim id again: refused as taken, and the used row of the
    // second request rolls back with the failed claim insert.
    assert_eq!(
        pool.store_claim_for_signing_request("request-b", live, &claim)
            .unwrap(),
        DepositStore::ClaimIdTaken
    );
    // The connection is still usable. On PostgreSQL a unique violation
    // outside a savepoint aborts the transaction, and this read would fail.
    assert!(!pool
        .signing_request_claim_type_used("request-b", "age_over_21")
        .unwrap());
    assert_eq!(pool.list_active_claims(&uid).unwrap().len(), 1);
}

/// A second live signing request with a claim whose id is already stored:
/// a client refusal with a plain message, not an internal error. Nothing of
/// the second deposit is kept, and the next deposit still works.
#[test]
fn a_deposit_with_a_stored_claim_id_is_refused_as_a_client_error() {
    let (_env_guard, pool, uid) = setup();
    pool.add_trusted_issuer("age_over_21", ISSUER).unwrap();
    let (claim, peer) = issuer_signed_claim(&uid, "age_over_21", b"true");
    pool.cache_peer_key(&peer).unwrap();
    let first = verified_request(&pool, &claim);
    attestation::verify_and_store_attested(&pool, &claim, &first).expect("first claim");

    let second = verified_request(&pool, &claim);
    let err = attestation::verify_and_store_attested(&pool, &claim, &second).unwrap_err();
    assert_eq!(err.code, 409);
    assert_eq!(err.message, attestation::DEPOSIT_CLAIM_ID_TAKEN);
    assert!(!attestation::deposit_request_used(&pool, &second).unwrap());

    // The transaction rolled back cleanly: a new claim for the second
    // request is stored.
    let (other, other_peer) = issuer_signed_claim(&uid, "age_over_21", b"true");
    pool.cache_peer_key(&other_peer).unwrap();
    attestation::verify_and_store_attested(&pool, &other, &second).expect("a new claim id");
    assert_eq!(pool.list_active_claims(&uid).unwrap().len(), 2);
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
    assert_eq!(
        pool.store_claim_for_signing_request("kept-request", live, &kept)
            .unwrap(),
        DepositStore::Stored
    );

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
    assert_eq!(
        pool.store_claim_for_signing_request("later-request", live, &later)
            .unwrap(),
        DepositStore::Stored
    );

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
