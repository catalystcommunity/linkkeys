//! The post-quantum key migration (`services::pq_migration`): a classical
//! domain goes to pending (new ML-DSA keys that do not sign yet, a signed
//! succession chain, an X-Wing encryption key), then to active (the classical
//! signing keys are revoked, users are re-keyed, stored records are
//! re-signed). A peer that pinned the classical keys follows the chain.

use crate::common;

use std::collections::HashMap;

use liblinkkeys::claims::{sign_claim, verify_claim, ClaimSigner, ClaimSpec, DomainKeySet};
use liblinkkeys::crypto::{self, SigningAlgorithm};
use liblinkkeys::generated::types::{DomainPublicKey, KeyAlgorithm};
use linkkeys::db::models::DomainKey;
use linkkeys::db::DbPool;
use linkkeys::services::pins::{self, PinOutcome, SuccessionEvidence};
use linkkeys::services::pq_migration::{self, PqState};

const PASSPHRASE: &str = "test-passphrase";
const PEER: &str = "peer.example";

fn domain() -> String {
    linkkeys::conversions::get_domain_name()
}

/// One classical (Ed25519) domain signing key. Returns the row and its seed.
fn classical_key(pool: &DbPool) -> (DomainKey, Vec<u8>) {
    let (public_key, seed) = crypto::generate_keypair(SigningAlgorithm::Ed25519);
    let encrypted = crypto::encrypt_private_key(&seed, PASSPHRASE.as_bytes()).unwrap();
    let expires = liblinkkeys::timestamp::now_whole_milliseconds() + time::Duration::days(365);
    let key = pool
        .create_domain_key(
            &public_key,
            &encrypted,
            &crypto::fingerprint(&public_key),
            "ed25519",
            expires,
        )
        .unwrap();
    (key, seed)
}

fn classical_domain(pool: &DbPool) -> Vec<(DomainKey, Vec<u8>)> {
    (0..3).map(|_| classical_key(pool)).collect()
}

fn active_sign_keys(pool: &DbPool) -> Vec<DomainKey> {
    pool.list_active_domain_keys()
        .unwrap()
        .into_iter()
        .filter(|k| k.key_usage == "sign")
        .collect()
}

fn fingerprints(keys: &[DomainKey]) -> Vec<String> {
    keys.iter().map(|k| k.fingerprint.clone()).collect()
}

fn keysets(pool: &DbPool) -> Vec<DomainKeySet> {
    vec![DomainKeySet {
        domain: domain(),
        keys: pool
            .list_active_domain_keys()
            .unwrap()
            .iter()
            .map(Into::into)
            .collect(),
    }]
}

/// A claim signed by every classical key, stored.
fn classical_claim(
    pool: &DbPool,
    user_id: &str,
    keys: &[(DomainKey, Vec<u8>)],
) -> liblinkkeys::generated::types::Claim {
    let id = uuid::Uuid::now_v7().to_string();
    let attested_at = liblinkkeys::timestamp::now_whole_seconds();
    let row = pool
        .create_claim(
            &id,
            user_id,
            "email",
            b"user@example.com",
            &[],
            None,
            attested_at,
        )
        .unwrap();
    let bare: liblinkkeys::generated::types::Claim = (&row).into();
    let d = domain();
    let signers: Vec<ClaimSigner<'_>> = keys
        .iter()
        .map(|(k, seed)| ClaimSigner {
            domain: &d,
            key_id: &k.id,
            algorithm: SigningAlgorithm::Ed25519,
            private_key_bytes: seed,
        })
        .collect();
    let signed = sign_claim(
        &ClaimSpec {
            claim_id: &bare.claim_id,
            claim_type: &bare.claim_type,
            claim_value: &bare.claim_value,
            user_id: &bare.user_id,
            subject_domain: &d,
            expires_at: None,
            attested_at: bare.attested_at,
        },
        &signers,
    )
    .unwrap();
    pool.resign_claim(&signed.claim_id, None, None, &signed.signatures)
        .unwrap();
    (&pool.find_claim_by_id(&signed.claim_id).unwrap()).into()
}

fn classical_user_keys(pool: &DbPool, user_id: &str) {
    for _ in 0..3 {
        let (public_key, seed) = crypto::generate_keypair(SigningAlgorithm::Ed25519);
        let encrypted = crypto::encrypt_private_key(&seed, PASSPHRASE.as_bytes()).unwrap();
        pool.create_user_key(
            user_id,
            &public_key,
            &encrypted,
            &crypto::fingerprint(&public_key),
            "ed25519",
            liblinkkeys::timestamp::now_whole_milliseconds() + time::Duration::days(365),
        )
        .unwrap();
    }
}

/// The migration starts from Ed25519 keys, and Ed25519 verification uses the
/// wall clock. After the classical sunset no classical domain can migrate (a
/// cleanup removes the classical paths), so these tests stop there.
fn before_the_sunset() -> bool {
    crypto::classical_accepted_at(&liblinkkeys::timestamp::now_whole_milliseconds())
}

#[test]
fn a_classical_domain_migrates_through_pending_to_active() {
    if !before_the_sunset() {
        return;
    }
    let pool = common::create_test_pool();
    let old = classical_domain(&pool);
    let old_fps: Vec<String> = old.iter().map(|(k, _)| k.fingerprint.clone()).collect();
    let user = common::data_factory::create_user(&pool, &HashMap::new());
    classical_user_keys(&pool, &user.id);
    let claim = classical_claim(&pool, &user.id, &old);
    verify_claim(&claim, &domain(), &keysets(&pool)).expect("the classical claim verifies");

    assert_eq!(pq_migration::state(&pool).unwrap(), PqState::Classical);

    // Begin: 3 pending ML-DSA keys, nothing signs with them yet.
    let pending = pq_migration::begin(&pool, PASSPHRASE)
        .unwrap()
        .expect("the migration starts");
    assert_eq!(pending.len(), 3);
    assert!(pending.iter().all(|fp| !old_fps.contains(fp)));
    assert_eq!(
        pq_migration::state(&pool).unwrap(),
        PqState::Pending {
            pending_fingerprints: pending.clone()
        }
    );
    let signing = active_sign_keys(&pool);
    assert_eq!(fingerprints(&signing).len(), 3);
    assert!(signing.iter().all(|k| k.algorithm == "ed25519"));
    // A second begin changes nothing.
    assert_eq!(pq_migration::begin(&pool, PASSPHRASE).unwrap(), None);

    // The encryption key is X-Wing now, vouched by an active signing key.
    let encrypt: Vec<DomainKey> = pool
        .list_active_domain_keys()
        .unwrap()
        .into_iter()
        .filter(|k| k.key_usage == "encrypt")
        .collect();
    assert_eq!(encrypt.len(), 1);
    assert_eq!(encrypt[0].algorithm, KeyAlgorithm::XWing.as_str());

    // The served set carries the pending keys and a chain that a peer that
    // pinned the old keys follows to the new set.
    let (served, successions) = pq_migration::served_keys_and_successions(&pool).unwrap();
    let successions = successions.expect("the chain is served while pending");
    assert_eq!(successions.len(), 3);
    let reached = liblinkkeys::succession::walk_succession(
        &domain(),
        &old_fps,
        &successions,
        &served,
        &liblinkkeys::timestamp::now_whole_milliseconds(),
    );
    for fp in &pending {
        assert!(reached.contains(fp), "the chain reaches {fp}");
    }

    // Activate: the ML-DSA keys sign, the classical keys are revoked, users
    // are re-keyed, the claim is re-signed.
    assert!(pq_migration::activate(&pool, PASSPHRASE).unwrap());
    assert_eq!(pq_migration::state(&pool).unwrap(), PqState::Active);
    assert!(!pq_migration::activate(&pool, PASSPHRASE).unwrap());
    let signing = active_sign_keys(&pool);
    let mut active_fps = fingerprints(&signing);
    active_fps.sort();
    let mut want = pending.clone();
    want.sort();
    assert_eq!(active_fps, want);
    assert!(signing
        .iter()
        .all(|k| k.algorithm == KeyAlgorithm::MlDsa65.as_str()));

    let user_keys = pool.list_active_user_keys(&user.id).unwrap();
    assert_eq!(user_keys.len(), 3);
    assert!(user_keys
        .iter()
        .all(|k| k.algorithm == KeyAlgorithm::MlDsa65.as_str()));

    let after: liblinkkeys::generated::types::Claim =
        (&pool.find_claim_by_id(&claim.claim_id).unwrap()).into();
    assert_eq!(after.signatures.len(), 3);
    assert!(after
        .signatures
        .iter()
        .all(|s| signing.iter().any(|k| k.id == s.signed_by_key_id)));
    verify_claim(&after, &domain(), &keysets(&pool)).expect("the re-signed claim verifies");
    assert_eq!(after.claim_value, claim.claim_value);

    // After activation the retired keys are still served with the chain, so
    // a peer that pinned them before the switch can still follow it.
    let (served, successions) = pq_migration::served_keys_and_successions(&pool).unwrap();
    let successions = successions.expect("the chain is served while classical is accepted");
    let reached = liblinkkeys::succession::walk_succession(
        &domain(),
        &old_fps,
        &successions,
        &served,
        &liblinkkeys::timestamp::now_whole_milliseconds(),
    );
    assert!(pending.iter().all(|fp| reached.contains(fp)));
}

#[test]
fn a_domain_with_post_quantum_keys_does_not_migrate() {
    let pool = common::create_test_pool();
    for _ in 0..3 {
        common::data_factory::create_domain_key(&pool);
    }
    assert_eq!(pq_migration::state(&pool).unwrap(), PqState::Active);
    assert_eq!(pq_migration::begin(&pool, PASSPHRASE).unwrap(), None);
    let (_, successions) = pq_migration::served_keys_and_successions(&pool).unwrap();
    assert!(successions.is_none());
}

/// The pin of a peer follows the served chain from the classical set to the
/// post-quantum set; without the chain (or with a chain that does not start at
/// the pin) the full replacement is a mismatch.
#[test]
fn a_pin_follows_the_served_succession_chain() {
    if !before_the_sunset() {
        return;
    }
    let pool = common::create_test_pool();
    let old = classical_domain(&pool);
    let old_fps: Vec<String> = old.iter().map(|(k, _)| k.fingerprint.clone()).collect();
    let pending = pq_migration::begin(&pool, PASSPHRASE).unwrap().unwrap();
    let (served, successions) = pq_migration::served_keys_and_successions(&pool).unwrap();
    let successions = successions.unwrap();

    // The chain is signed for this domain; a pin of `PEER` would need the
    // chain of `PEER`. Pin this domain's own name as a peer to test the walk.
    let me = domain();
    assert_eq!(
        pins::check_and_update_pin(&pool, &me, &old_fps),
        PinOutcome::FirstSeen
    );

    // Without evidence: mismatch, and the pin is unchanged.
    assert_eq!(
        pins::check_and_update_pin(&pool, &me, &pending),
        PinOutcome::Mismatch
    );

    // Evidence that does not come from the pinned set: mismatch.
    let stranger: Vec<DomainPublicKey> = served
        .iter()
        .filter(|k| !old_fps.contains(&k.fingerprint))
        .cloned()
        .collect();
    assert_eq!(
        pins::check_and_update_pin_with(
            &pool,
            &me,
            &pending,
            Some(SuccessionEvidence {
                keys: &stranger,
                successions: &successions,
            }),
        ),
        PinOutcome::Mismatch
    );

    // The real chain: followed.
    assert_eq!(
        pins::check_and_update_pin_with(
            &pool,
            &me,
            &pending,
            Some(SuccessionEvidence {
                keys: &served,
                successions: &successions,
            }),
        ),
        PinOutcome::Succeeded
    );
    assert_eq!(
        pins::check_and_update_pin(&pool, &me, &pending),
        PinOutcome::Unchanged
    );

    // A chain for this domain does not move the pin of another domain.
    assert_eq!(
        pins::check_and_update_pin(&pool, PEER, &old_fps),
        PinOutcome::FirstSeen
    );
    assert_eq!(
        pins::check_and_update_pin_with(
            &pool,
            PEER,
            &pending,
            Some(SuccessionEvidence {
                keys: &served,
                successions: &successions,
            }),
        ),
        PinOutcome::Mismatch
    );
}

#[test]
fn a_pin_follows_the_two_step_dns_edit() {
    if !before_the_sunset() {
        return;
    }
    let pool = common::create_test_pool();
    let old = classical_domain(&pool);
    let old_fps: Vec<String> = old.iter().map(|(k, _)| k.fingerprint.clone()).collect();
    let pending = pq_migration::begin(&pool, PASSPHRASE).unwrap().unwrap();
    let transition = pq_migration::transition_fingerprints(&pool, &pending);
    assert_eq!(transition.len(), old_fps.len() + pending.len());
    let me = domain();
    assert_eq!(
        pins::check_and_update_pin(&pool, &me, &old_fps),
        PinOutcome::FirstSeen
    );

    // Step 1: the transition record only adds keys, so the pin moves to it.
    assert_eq!(
        pins::check_and_update_pin(&pool, &me, &transition),
        PinOutcome::Rotated
    );

    // The switch, then step 2: the record lists only the new keys. Three
    // pinned keys go at once, so only the served chain moves the pin.
    // `advance` is this under the migration lock; the test pool has one
    // connection, which the Postgres lock would hold.
    assert!(pq_migration::activate(&pool, PASSPHRASE).unwrap());
    let (served, successions) = pq_migration::served_keys_and_successions(&pool).unwrap();
    let successions = successions.unwrap();
    assert_eq!(
        pins::check_and_update_pin(&pool, &me, &pending),
        PinOutcome::Mismatch
    );
    assert_eq!(
        pins::check_and_update_pin_with(
            &pool,
            &me,
            &pending,
            Some(SuccessionEvidence {
                keys: &served,
                successions: &successions,
            }),
        ),
        PinOutcome::Succeeded
    );
}

#[test]
fn the_dns_record_decides_when_the_server_switches() {
    use pq_migration::{dns_decision, DnsDecision};
    let old = vec!["aa".to_string(), "bb".to_string()];
    let new = vec!["cc".to_string(), "dd".to_string()];
    let both: Vec<String> = old.iter().chain(new.iter()).cloned().collect();
    assert_eq!(dns_decision(&old, &new, &old), DnsDecision::Wait);
    assert_eq!(
        dns_decision(&["aa".into(), "cc".into()], &new, &old),
        DnsDecision::Wait
    );
    assert_eq!(dns_decision(&both, &new, &old), DnsDecision::TransitionSeen);
    assert_eq!(
        dns_decision(&["CC".into(), "dd".into()], &new, &old),
        DnsDecision::SwitchNow
    );
}

#[test]
fn a_failed_lookup_does_not_restart_the_wait() {
    use pq_migration::{advance_transition, DnsDecision, ACTIVATION_DELAY};
    use std::time::{Duration, Instant};
    let start = Instant::now();
    let mut since = None;
    let seen = Ok(DnsDecision::TransitionSeen);
    assert!(!advance_transition(&mut since, &seen, start));
    assert_eq!(since, Some(start));

    // A lookup error keeps the time the record was first seen.
    let later = start + Duration::from_secs(600);
    assert!(!advance_transition(
        &mut since,
        &Err("timeout".into()),
        later
    ));
    assert_eq!(since, Some(start));

    // So the switch comes ACTIVATION_DELAY after the first sight.
    assert!(!advance_transition(
        &mut since,
        &seen,
        start + ACTIVATION_DELAY - Duration::from_secs(1)
    ));
    assert!(advance_transition(
        &mut since,
        &seen,
        start + ACTIVATION_DELAY
    ));

    // A record without all new keys stops the wait; the next sight starts it again.
    assert!(!advance_transition(
        &mut since,
        &Ok(DnsDecision::Wait),
        later
    ));
    assert_eq!(since, None);
    assert!(!advance_transition(
        &mut since,
        &seen,
        start + ACTIVATION_DELAY
    ));
    assert_eq!(since, Some(start + ACTIVATION_DELAY));

    assert!(advance_transition(
        &mut None,
        &Ok(DnsDecision::SwitchNow),
        later
    ));
}

#[test]
fn a_second_user_rekey_makes_no_new_keys() {
    if !before_the_sunset() {
        return;
    }
    let pool = common::create_test_pool();
    classical_domain(&pool);
    let rekeyed = common::data_factory::create_user(&pool, &HashMap::new());
    classical_user_keys(&pool, &rekeyed.id);
    // A user whose re-key stopped after the new keys were made: the
    // classical keys are still active next to post-quantum ones.
    let partial = common::data_factory::create_user(&pool, &HashMap::new());
    classical_user_keys(&pool, &partial.id);
    pq_migration::begin(&pool, PASSPHRASE).unwrap().unwrap();
    // `advance` is this under the migration lock; the test pool has one
    // connection, which the Postgres lock would hold.
    assert!(pq_migration::activate(&pool, PASSPHRASE).unwrap());
    classical_user_keys(&pool, &partial.id);
    let before: Vec<String> = pool
        .list_active_user_keys(&partial.id)
        .unwrap()
        .into_iter()
        .filter(|k| k.algorithm != "ed25519")
        .map(|k| k.id)
        .collect();
    assert_eq!(before.len(), 3);

    assert_eq!(pq_migration::rekey_users(&pool, PASSPHRASE).unwrap(), 1);
    let after: Vec<String> = pool
        .list_active_user_keys(&partial.id)
        .unwrap()
        .into_iter()
        .map(|k| k.id)
        .collect();
    assert_eq!(after, before, "only the classical keys were revoked");
    assert_eq!(pq_migration::rekey_users(&pool, PASSPHRASE).unwrap(), 0);
    assert_eq!(pool.list_active_user_keys(&rekeyed.id).unwrap().len(), 3);
}

#[test]
fn a_pending_domain_without_an_encryption_key_gets_one_again() {
    if !before_the_sunset() {
        return;
    }
    let pool = common::create_test_pool();
    let old = classical_domain(&pool);
    pq_migration::begin(&pool, PASSPHRASE).unwrap().unwrap();
    // As if `begin` had stored the pending keys without the encryption key.
    for k in pool.list_all_domain_keys().unwrap() {
        if k.key_usage == "encrypt" && k.revoked_at.is_none() {
            pool.revoke_domain_key(&k.id).unwrap();
        }
    }
    // `run_on_startup` runs this under the migration lock in the pending and
    // active states.
    pq_migration::replace_encryption_key(&pool, PASSPHRASE).unwrap();
    let kem: Vec<DomainKey> = pool
        .list_active_domain_keys()
        .unwrap()
        .into_iter()
        .filter(|k| k.key_usage == "encrypt")
        .collect();
    assert_eq!(kem.len(), 1);
    assert_eq!(kem[0].algorithm, crypto::CURRENT_KEM_ALGORITHM.as_str());
    assert!(old
        .iter()
        .any(|(k, _)| Some(&k.id) == kem[0].signed_by_key_id.as_ref()));
}
