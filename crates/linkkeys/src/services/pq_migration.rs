// LINKKEYS-TRUST-CRITICAL: a change to this file needs a trust approval. See docs/trust-change-control.md.
//! The automatic post-quantum key migration (docs/post-quantum-migration.md).
//!
//! A domain is in one of three states, read from its keys:
//!
//! - **classical**: its active signing keys are Ed25519 and nothing is
//!   pending. Startup [`begin`]s the migration.
//! - **pending**: new ML-DSA-65 signing keys wait in `pending_domain_keys`.
//!   They do not sign; the Ed25519 keys that DNS publishes still do. The
//!   server logs the DNS record to publish, and watches its own `_linkkeys`
//!   record ([`spawn_watcher`]).
//! - **active**: nothing is pending and no active signing key is classical.
//!
//! [`begin`] makes one new key for each classical signing key (at least
//! three), signs the succession chain with the current keys, and replaces the
//! X25519 encryption key with an X-Wing key that a DNS-pinned key vouches for.
//! [`activate`] runs when the domain's DNS record lists every pending
//! fingerprint: at once when the record lists only the new keys, and
//! [`ACTIVATION_DELAY`] after it first lists the old and new keys together
//! (the transition record, the first of the two DNS edits), or when the
//! operator runs `domain pq-status --advance`. It
//! moves the pending keys into `domain_keys`, revokes the classical signing
//! keys, re-vouches the encryption key, gives users ML-DSA keys, and re-signs
//! every stored record with the new keys.
//!
//! Peers that pinned the classical set accept the new set through the signed
//! succession chain that [`served_successions`] serves with the domain keys.

use crate::conversions::get_domain_name;
use crate::db::models::DomainKey;
use crate::db::pq_migration::{PendingDomainKey, StoredSuccession};
use crate::db::DbPool;
use liblinkkeys::crypto::{self, SigningAlgorithm};
use liblinkkeys::generated::types::{DomainPublicKey, KeySuccession};
use liblinkkeys::succession::{build_succession, SuccessionSigner};
use std::time::Duration;

/// How often a pending server checks its own DNS record.
const DNS_CHECK_INTERVAL: Duration = Duration::from_secs(60);

/// How often a pending server logs the DNS record to publish again.
const REMINDER_INTERVAL: Duration = Duration::from_secs(3600);

/// How long the transition record (old and new fingerprints) must be visible
/// before the server switches to the new keys. A peer can hold an older DNS
/// view (resolver cache plus its own 300 s pin cache) in which only the
/// classical keys are listed; it must see the new keys before the bind proof
/// changes to one of them. Publish the record with a TTL below this, or wait
/// for the old TTL and then run `domain pq-status --advance`.
pub const ACTIVATION_DELAY: Duration = Duration::from_secs(3600);

/// The minimum number of signing keys a migrated domain has.
const MIN_SIGNING_KEYS: usize = 3;

/// The migration state of this domain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PqState {
    /// No signing keys at all (before `domain init`).
    NoKeys,
    /// Active signing keys are classical; nothing is pending.
    Classical,
    /// New keys wait for DNS.
    Pending {
        /// Fingerprints of the pending keys: the new DNS record.
        pending_fingerprints: Vec<String>,
    },
    /// Every active signing key is post-quantum.
    Active,
}

fn active_signing_keys(keys: &[DomainKey]) -> Vec<&DomainKey> {
    keys.iter()
        .filter(|k| {
            k.key_usage == "sign"
                && crypto::signing_key_validity(&k.expires_at, k.revoked_at.as_ref())
                    == crypto::KeyValidity::Valid
        })
        .collect()
}

fn is_classical(key: &DomainKey) -> bool {
    crate::conversions::stored_signing_algorithm(&key.algorithm)
        .is_some_and(SigningAlgorithm::is_classical)
}

/// Read the migration state from the stored keys.
pub fn state(pool: &DbPool) -> Result<PqState, String> {
    let pending = pool
        .list_pending_domain_keys()
        .map_err(|e| format!("could not list pending keys: {e}"))?;
    if !pending.is_empty() {
        return Ok(PqState::Pending {
            pending_fingerprints: pending.into_iter().map(|k| k.fingerprint).collect(),
        });
    }
    let keys = pool
        .list_all_domain_keys()
        .map_err(|e| format!("could not list domain keys: {e}"))?;
    let active = active_signing_keys(&keys);
    if active.is_empty() {
        Ok(PqState::NoKeys)
    } else if active.iter().any(|k| is_classical(k)) {
        Ok(PqState::Classical)
    } else {
        Ok(PqState::Active)
    }
}

/// The `_linkkeys` TXT value that publishes `fingerprints`.
pub fn dns_record(fingerprints: &[String]) -> String {
    liblinkkeys::dns::build_linkkeys_txt(fingerprints)
}

/// Fingerprints of the active classical signing keys (the ones DNS lists
/// before the migration).
pub fn classical_fingerprints(pool: &DbPool) -> Result<Vec<String>, String> {
    let keys = pool
        .list_all_domain_keys()
        .map_err(|e| format!("could not list domain keys: {e}"))?;
    Ok(active_signing_keys(&keys)
        .into_iter()
        .filter(|k| is_classical(k))
        .map(|k| crypto::fingerprint(&k.public_key))
        .collect())
}

/// The transition record: the classical fingerprints and the pending ones.
/// While DNS publishes it, a peer accepts a bind proof by either set, so the
/// switch does not depend on when each peer's DNS view changes.
pub fn transition_fingerprints(pool: &DbPool, pending: &[String]) -> Vec<String> {
    let mut fps = classical_fingerprints(pool).unwrap_or_default();
    fps.extend(pending.iter().cloned());
    fps
}

fn log_dns_instructions(pool: &DbPool, pending_fingerprints: &[String]) {
    let domain = get_domain_name();
    log::warn!(
        "POST-QUANTUM MIGRATION PENDING for {domain}.\n\
         Step 1: set the TXT record of {} to (old and new keys):\n  {}\n\
         The server switches to the new keys {} minutes after it first sees all new keys in \
         this record. To switch sooner, wait until the old record's TTL has passed and run \
         `linkkeys domain pq-status --advance`.\n\
         Step 2, after the switch: set the record to the new keys only:\n  {}",
        liblinkkeys::dns::linkkeys_dns_name(&domain),
        dns_record(&transition_fingerprints(pool, pending_fingerprints)),
        ACTIVATION_DELAY.as_secs() / 60,
        dns_record(pending_fingerprints)
    );
}

fn log_final_dns_instructions(pool: &DbPool) {
    let domain = get_domain_name();
    let fps: Vec<String> = pool
        .list_active_domain_keys()
        .unwrap_or_default()
        .iter()
        .filter(|k| k.key_usage == "sign")
        .map(|k| k.fingerprint.clone())
        .collect();
    log::warn!(
        "POST-QUANTUM MIGRATION ACTIVE for {domain}. Step 2: set the TXT record of {} to:\n  {}",
        liblinkkeys::dns::linkkeys_dns_name(&domain),
        dns_record(&fps)
    );
}

/// Start the migration: make the new signing keys, sign the succession chain,
/// and replace the encryption key. Does nothing unless the state is
/// [`PqState::Classical`]. Returns the pending fingerprints when it started.
pub fn begin(pool: &DbPool, passphrase: &str) -> Result<Option<Vec<String>>, String> {
    if state(pool)? != PqState::Classical {
        return Ok(None);
    }
    let domain = get_domain_name();
    let keys = pool
        .list_all_domain_keys()
        .map_err(|e| format!("could not list domain keys: {e}"))?;
    // The current set: every active signing key. The chain retires the
    // classical keys one at a time.
    let current: Vec<&DomainKey> = active_signing_keys(&keys);
    let classical: Vec<&DomainKey> = current
        .iter()
        .copied()
        .filter(|k| is_classical(k))
        .collect();
    if current.len() < MIN_SIGNING_KEYS {
        log::warn!(
            "post-quantum migration: {domain} has only {} active signing key(s); peers that \
             pinned them cannot follow the succession chain (it needs 2 signatures of the \
             current set) and will queue a key-mismatch review",
            current.len()
        );
    }

    let mut decrypted: Vec<(SigningAlgorithm, Vec<u8>, zeroize::Zeroizing<Vec<u8>>)> = Vec::new();
    for k in &current {
        let algorithm = crate::conversions::stored_signing_algorithm(&k.algorithm)
            .ok_or_else(|| format!("signing key {} has algorithm {}", k.id, k.algorithm))?;
        let private = crypto::decrypt_private_key(&k.private_key_encrypted, passphrase.as_bytes())
            .map_err(|e| format!("could not decrypt signing key {}: {e}", k.id))?;
        decrypted.push((algorithm, k.public_key.clone(), private));
    }

    let new_count = classical.len().max(MIN_SIGNING_KEYS);
    let algorithm = crypto::CURRENT_SIGNING_ALGORITHM;
    let mut pending: Vec<PendingDomainKey> = Vec::new();
    let mut new_private: Vec<zeroize::Zeroizing<Vec<u8>>> = Vec::new();
    for i in 0..new_count {
        let years = crate::services::domain_keys::SIGNING_KEY_YEARS
            [i % crate::services::domain_keys::SIGNING_KEY_YEARS.len()];
        let (public_key, private_key) = crypto::generate_keypair(algorithm);
        let private_key = zeroize::Zeroizing::new(private_key);
        let private_key_encrypted =
            crypto::encrypt_private_key(&private_key, passphrase.as_bytes())
                .map_err(|e| format!("could not encrypt a new signing key: {e}"))?;
        pending.push(PendingDomainKey {
            id: uuid::Uuid::now_v7().to_string(),
            fingerprint: crypto::fingerprint(&public_key),
            public_key,
            private_key_encrypted,
            algorithm: algorithm.key_algorithm().as_str().to_string(),
            expires_at: liblinkkeys::timestamp::now_whole_milliseconds()
                + time::Duration::days(365 * years),
        });
        new_private.push(private_key);
    }

    // Step i retires classical[i] and adds pending[i]. Every key of the set
    // current at that step signs it: the classical keys not yet retired
    // (including the one it retires; verifiers do not count that one) and
    // the new keys of the earlier steps.
    let at = liblinkkeys::timestamp::now_whole_seconds();
    let mut successions: Vec<StoredSuccession> = Vec::new();
    for (step, retired) in classical.iter().enumerate() {
        let mut signers: Vec<SuccessionSigner<'_>> = Vec::new();
        for (k, (alg, public, private)) in current.iter().zip(decrypted.iter()) {
            let already_retired = classical[..step].iter().any(|r| r.id == k.id);
            if !already_retired {
                signers.push(SuccessionSigner {
                    algorithm: *alg,
                    public_key: public,
                    private_key_bytes: private,
                });
            }
        }
        for (new, private) in pending[..step].iter().zip(new_private.iter()) {
            signers.push(SuccessionSigner {
                algorithm,
                public_key: &new.public_key,
                private_key_bytes: private,
            });
        }
        let record = build_succession(
            &domain,
            &pending[step].fingerprint,
            &retired.fingerprint,
            at,
            &signers,
        )
        .map_err(|e| format!("could not sign succession step {step}: {e}"))?;
        let bytes = liblinkkeys::generated::encode_key_succession(&record)
            .map_err(|e| format!("could not encode succession step {step}: {e}"))?;
        successions.push(StoredSuccession {
            step: step as i32,
            new_fingerprint: record.new_fingerprint,
            retired_fingerprint: record.retired_fingerprint,
            record: bytes,
        });
    }

    // First the encryption key: it is idempotent, so when a later step fails
    // the next start (still classical) does it again. Every start in the
    // pending and active states also runs it.
    replace_encryption_key(pool, passphrase)?;
    pool.begin_pq_migration(&pending, &successions)
        .map_err(|e| format!("could not store the pending keys: {e}"))?;
    log::warn!(
        "post-quantum migration: made {} ML-DSA-65 signing keys and {} succession steps for {domain}",
        pending.len(),
        successions.len()
    );
    crate::services::pubkey_cache::DOMAIN_SNAPSHOT_CACHE.invalidate_all();

    Ok(Some(pending.into_iter().map(|k| k.fingerprint).collect()))
}

/// Make an X-Wing encryption key when there is none, vouched for by an active
/// signing key (the ones DNS publishes now), and revoke every other active
/// encryption key. There is no grace period for the X25519 key (D9).
pub fn replace_encryption_key(pool: &DbPool, passphrase: &str) -> Result<(), String> {
    let keys = pool
        .list_all_domain_keys()
        .map_err(|e| format!("could not list domain keys: {e}"))?;
    let has_kem_key = keys.iter().any(|k| {
        k.key_usage == "encrypt"
            && k.revoked_at.is_none()
            && k.algorithm == crypto::CURRENT_KEM_ALGORITHM.as_str()
    });
    if !has_kem_key {
        let signer = active_signing_keys(&keys)
            .into_iter()
            .next()
            .ok_or("no active signing key to vouch for the new encryption key")?
            .clone();
        let key = crate::services::domain_keys::create_encryption_key(pool, passphrase, &signer)?;
        log::info!(
            "post-quantum migration: new X-Wing encryption key {} (vouched by {})",
            key.id,
            signer.id
        );
    }
    for k in keys.iter().filter(|k| {
        k.key_usage == "encrypt"
            && k.revoked_at.is_none()
            && k.algorithm != crypto::CURRENT_KEM_ALGORITHM.as_str()
    }) {
        pool.revoke_domain_key(&k.id)
            .map_err(|e| format!("could not revoke encryption key {}: {e}", k.id))?;
        log::info!(
            "post-quantum migration: revoked {} encryption key {}",
            k.algorithm,
            k.id
        );
    }
    Ok(())
}

/// Finish the migration: the pending keys sign from now on. Does nothing
/// unless the state is pending. Returns true when it switched.
pub fn activate(pool: &DbPool, passphrase: &str) -> Result<bool, String> {
    let moved = pool
        .activate_pending_domain_keys()
        .map_err(|e| format!("could not activate the pending keys: {e}"))?;
    if moved == 0 {
        return Ok(false);
    }
    log::warn!(
        "post-quantum migration: {moved} ML-DSA-65 signing keys are active for {}; the \
         classical signing keys are revoked",
        get_domain_name()
    );
    after_activation(pool, Some(passphrase));
    log_final_dns_instructions(pool);
    Ok(true)
}

/// [`activate`] under the cross-replica migration lock (the CLI
/// `domain pq-status --advance`).
pub fn advance(pool: &DbPool, passphrase: &str) -> Result<bool, String> {
    with_migration_lock(pool, || activate(pool, passphrase))
}

/// The work after the signing keys change, in this process: drop cached keys,
/// re-vouch the encryption key, re-key users, re-sign stored records. Each
/// step is idempotent and also runs at every startup.
fn after_activation(pool: &DbPool, passphrase: Option<&str>) {
    crate::services::warm_signer::invalidate();
    crate::services::pubkey_cache::DOMAIN_SNAPSHOT_CACHE.invalidate_all();
    let Some(passphrase) = passphrase else {
        log::warn!(
            "post-quantum migration: DOMAIN_KEY_PASSPHRASE is not set; the re-vouch, user \
             re-key and re-sign run at the next start with the passphrase"
        );
        return;
    };
    if let Err(e) = replace_encryption_key(pool, passphrase) {
        log::error!("post-quantum migration: encryption key: {e}");
    }
    match crate::services::domain_keys::revouch_encryption_keys(pool, passphrase) {
        Ok(_) => {}
        Err(e) => log::error!("post-quantum migration: re-vouch failed: {e}"),
    }
    if let Err(e) = rekey_users(pool, passphrase) {
        log::error!("post-quantum migration: user re-key failed: {e}");
    }
    crate::services::signature_upgrade::upgrade_with_passphrase(pool, Some(passphrase));
    crate::services::pubkey_cache::DOMAIN_SNAPSHOT_CACHE.invalidate_all();
}

/// Give every user that has an active classical user key a set of keys in the
/// domain's algorithm, and revoke the classical ones (D7). Only when the
/// domain itself is post-quantum.
///
/// It works one user at a time and is idempotent: a user who already has an
/// active post-quantum key gets no new keys (only the classical ones are
/// revoked), and each user's classical keys are revoked right after that
/// user's new keys exist. So a run that stops part way, or a second process
/// that runs at the same time, makes no extra keys. Callers hold the
/// migration lock so that replicas do not do the same work twice.
pub fn rekey_users(pool: &DbPool, passphrase: &str) -> Result<usize, String> {
    if state(pool)? != PqState::Active {
        return Ok(0);
    }
    let active = pool
        .list_all_active_user_keys()
        .map_err(|e| format!("could not list user keys: {e}"))?;
    let key_is_classical = |algorithm: &str| {
        crate::conversions::stored_signing_algorithm(algorithm)
            .is_some_and(SigningAlgorithm::is_classical)
    };
    let mut users: Vec<String> = active
        .iter()
        .filter(|k| key_is_classical(&k.algorithm))
        .map(|k| k.user_id.clone())
        .collect();
    users.sort();
    users.dedup();
    for user_id in &users {
        let mine = || active.iter().filter(|k| &k.user_id == user_id);
        if !mine().any(|k| !key_is_classical(&k.algorithm)) {
            crate::services::domain_keys::create_user_keys(pool, passphrase, user_id)?;
        }
        for k in mine().filter(|k| key_is_classical(&k.algorithm)) {
            pool.revoke_user_key(&k.id)
                .map_err(|e| format!("could not revoke user key {}: {e}", k.id))?;
        }
    }
    if !users.is_empty() {
        log::info!(
            "post-quantum migration: re-keyed {} user(s) to ML-DSA-65",
            users.len()
        );
    }
    Ok(users.len())
}

/// Startup step: begin the migration when the domain is classical, log the
/// DNS record when it is pending, and re-key users after activation (also
/// when another process activated). Never fatal.
pub fn run_on_startup(pool: &DbPool) {
    let passphrase = std::env::var("DOMAIN_KEY_PASSPHRASE").ok();
    let current = match state(pool) {
        Ok(s) => s,
        Err(e) => {
            log::error!("post-quantum migration: {e}");
            return;
        }
    };
    match current {
        PqState::NoKeys => {}
        PqState::Classical => {
            let Some(passphrase) = passphrase.as_deref() else {
                log::warn!(
                    "post-quantum migration: DOMAIN_KEY_PASSPHRASE is not set; the migration \
                     starts at the next start with the passphrase"
                );
                return;
            };
            match with_migration_lock(pool, || begin(pool, passphrase)) {
                Ok(Some(fps)) => log_dns_instructions(pool, &fps),
                Ok(None) => {
                    if let Ok(PqState::Pending {
                        pending_fingerprints,
                    }) = state(pool)
                    {
                        log_dns_instructions(pool, &pending_fingerprints);
                    }
                }
                Err(e) => log::error!("post-quantum migration could not start: {e}"),
            }
        }
        PqState::Pending {
            pending_fingerprints,
        } => {
            if let Some(passphrase) = passphrase.as_deref() {
                if let Err(e) =
                    with_migration_lock(pool, || replace_encryption_key(pool, passphrase))
                {
                    log::error!("post-quantum migration: encryption key: {e}");
                }
            }
            log_dns_instructions(pool, &pending_fingerprints);
        }
        PqState::Active => {
            if let Some(passphrase) = passphrase.as_deref() {
                with_migration_lock(pool, || {
                    if let Err(e) = replace_encryption_key(pool, passphrase) {
                        log::error!("post-quantum migration: encryption key: {e}");
                    }
                    if let Err(e) = rekey_users(pool, passphrase) {
                        log::error!("post-quantum migration: user re-key failed: {e}");
                    }
                });
            }
        }
    }
}

/// Run `f` under the cross-replica migration lock (Postgres advisory lock;
/// SQLite has one writer process).
fn with_migration_lock<T>(pool: &DbPool, f: impl FnOnce() -> T) -> T {
    let _guard = pool.advisory_lock(PQ_MIGRATION_LOCK);
    f()
}

/// Advisory lock key of the migration ("lkpqmig\0" as an i64).
const PQ_MIGRATION_LOCK: i64 = 0x6c6b_7071_6d69_6700;

/// The fingerprints that the domain's own DNS record lists.
pub async fn published_fingerprints(net: &crate::net::Net) -> Result<Vec<String>, String> {
    crate::web::rp::fetch_dns_fingerprints(net, &get_domain_name())
        .await
        .map_err(|e| format!("could not read the domain's own _linkkeys record: {e}"))
}

fn lists_all(published: &[String], wanted: &[String]) -> bool {
    wanted
        .iter()
        .all(|w| published.iter().any(|p| p.eq_ignore_ascii_case(w)))
}

fn lists_any(published: &[String], wanted: &[String]) -> bool {
    wanted
        .iter()
        .any(|w| published.iter().any(|p| p.eq_ignore_ascii_case(w)))
}

/// What a pending server does after a look at its own DNS record.
#[derive(Debug, PartialEq, Eq)]
pub enum DnsDecision {
    /// The record does not list every pending key yet.
    Wait,
    /// The record lists the old and new keys; switch when it has been
    /// visible for [`ACTIVATION_DELAY`].
    TransitionSeen,
    /// The record lists the new keys and no old key: peers that see it can
    /// verify only a new key, so switch now.
    SwitchNow,
}

/// One step of the watcher's transition timer. `since` is when this process
/// first saw the transition record. Returns true when the server must switch.
///
/// Only a record that does not list every pending key stops the wait. A
/// failed lookup (`Err`) keeps the timer: it says nothing about the record,
/// and a reset would add a full [`ACTIVATION_DELAY`] for each failure.
pub fn advance_transition(
    since: &mut Option<std::time::Instant>,
    decision: &Result<DnsDecision, String>,
    now: std::time::Instant,
) -> bool {
    match decision {
        Ok(DnsDecision::SwitchNow) => true,
        Ok(DnsDecision::TransitionSeen) => {
            let first = *since.get_or_insert_with(|| {
                log::warn!(
                    "post-quantum migration: the DNS record lists the old and new keys; \
                     the switch is in {} minutes",
                    ACTIVATION_DELAY.as_secs() / 60
                );
                now
            });
            now.saturating_duration_since(first) >= ACTIVATION_DELAY
        }
        Ok(DnsDecision::Wait) => {
            *since = None;
            false
        }
        Err(_) => false,
    }
}

/// Decide from the published record, the pending keys and the classical keys.
pub fn dns_decision(published: &[String], pending: &[String], classical: &[String]) -> DnsDecision {
    if !lists_all(published, pending) {
        DnsDecision::Wait
    } else if lists_any(published, classical) {
        DnsDecision::TransitionSeen
    } else {
        DnsDecision::SwitchNow
    }
}

/// Watch the domain's own DNS while the migration is pending, and activate
/// when the record lists the new keys. Also notices an activation by another
/// process (the CLI `--advance`) and drops this process's cached keys. Ends
/// when the migration is active.
pub fn spawn_watcher(pool: DbPool, net: crate::net::Net) {
    tokio::spawn(async move {
        let mut last_reminder = std::time::Instant::now();
        let mut was_pending = false;
        // When this process first saw the transition record (reset when the
        // record changes back, kept when a lookup fails). A restart starts the
        // wait again.
        let mut transition_since: Option<std::time::Instant> = None;
        loop {
            let current = {
                let pool = pool.clone();
                tokio::task::spawn_blocking(move || state(&pool)).await
            };
            match current {
                Ok(Ok(PqState::Pending {
                    pending_fingerprints,
                })) => {
                    was_pending = true;
                    let classical = {
                        let pool = pool.clone();
                        tokio::task::spawn_blocking(move || classical_fingerprints(&pool))
                            .await
                            .unwrap_or_else(|e| Err(e.to_string()))
                            .unwrap_or_default()
                    };
                    let decision = published_fingerprints(&net)
                        .await
                        .map(|p| dns_decision(&p, &pending_fingerprints, &classical));
                    let switch = advance_transition(
                        &mut transition_since,
                        &decision,
                        std::time::Instant::now(),
                    );
                    match decision {
                        Ok(_) if switch => {
                            let pool2 = pool.clone();
                            let result = tokio::task::spawn_blocking(move || {
                                let passphrase = std::env::var("DOMAIN_KEY_PASSPHRASE")
                                    .map_err(|_| "DOMAIN_KEY_PASSPHRASE is not set".to_string())?;
                                with_migration_lock(&pool2, || activate(&pool2, &passphrase))
                            })
                            .await;
                            match result {
                                Ok(Ok(_)) => {}
                                Ok(Err(e)) => log::error!("post-quantum migration: {e}"),
                                Err(e) => log::error!("post-quantum migration task failed: {e}"),
                            }
                        }
                        Ok(_) => {
                            if last_reminder.elapsed() >= REMINDER_INTERVAL {
                                let pool = pool.clone();
                                let fps = pending_fingerprints.clone();
                                let _ = tokio::task::spawn_blocking(move || {
                                    log_dns_instructions(&pool, &fps)
                                })
                                .await;
                                last_reminder = std::time::Instant::now();
                            }
                        }
                        Err(e) => log::debug!("post-quantum migration: {e}"),
                    }
                }
                Ok(Ok(PqState::Active)) => {
                    if was_pending {
                        // Another process activated the keys.
                        let pool2 = pool.clone();
                        let passphrase = std::env::var("DOMAIN_KEY_PASSPHRASE").ok();
                        let _ = tokio::task::spawn_blocking(move || {
                            with_migration_lock(&pool2, || {
                                after_activation(&pool2, passphrase.as_deref())
                            })
                        })
                        .await;
                    }
                    return;
                }
                Ok(Ok(PqState::NoKeys | PqState::Classical)) => {}
                Ok(Err(e)) => log::error!("post-quantum migration: {e}"),
                Err(e) => log::error!("post-quantum migration task failed: {e}"),
            }
            tokio::time::sleep(DNS_CHECK_INTERVAL).await;
        }
    });
}

/// The keys and succession steps to serve with `get-domain-keys`.
///
/// The keys are the active keys, the pending keys (they do not sign yet, but a
/// peer whose DNS view already shows them needs their public keys to follow
/// the succession chain), and the retired keys that a served succession step
/// names (a peer needs their public keys to check the first steps). Peers
/// trust only the keys whose fingerprints their DNS lists, so serving more
/// keys trusts nothing more. Steps are served until the classical sunset;
/// after it their classical signatures cannot verify.
pub fn served_keys_and_successions(
    pool: &DbPool,
) -> diesel::QueryResult<(Vec<DomainPublicKey>, Option<Vec<KeySuccession>>)> {
    let mut keys: Vec<DomainPublicKey> = pool
        .list_active_domain_keys()?
        .iter()
        .map(Into::into)
        .collect();
    if !crypto::classical_accepted_at(&liblinkkeys::timestamp::now_whole_milliseconds()) {
        return Ok((keys, None));
    }
    let stored = pool.list_key_successions()?;
    if stored.is_empty() {
        return Ok((keys, None));
    }
    let successions: Vec<KeySuccession> = stored
        .iter()
        .filter_map(
            |s| match liblinkkeys::generated::decode_key_succession(&s.record) {
                Ok(r) => Some(r),
                Err(e) => {
                    log::error!("stored succession step {} does not decode: {e}", s.step);
                    None
                }
            },
        )
        .collect();
    for p in pool.list_pending_domain_keys()? {
        keys.push(DomainPublicKey {
            key_id: p.id,
            fingerprint: crypto::fingerprint(&p.public_key),
            public_key: p.public_key,
            algorithm: crate::conversions::stored_key_algorithm(&p.algorithm),
            key_usage: liblinkkeys::generated::types::KeyUsage::Sign,
            created_at: liblinkkeys::timestamp::now_whole_milliseconds(),
            expires_at: p.expires_at,
            revoked_at: None,
            signed_by_key_id: None,
            key_signature: None,
        });
    }
    let named: Vec<&str> = successions
        .iter()
        .map(|s| s.retired_fingerprint.as_str())
        .collect();
    for k in pool.list_all_domain_keys()? {
        let fp = crypto::fingerprint(&k.public_key);
        if named.iter().any(|n| n.eq_ignore_ascii_case(&fp))
            && !keys.iter().any(|served| served.key_id == k.id)
        {
            keys.push((&k).into());
        }
    }
    Ok((keys, Some(successions)))
}
