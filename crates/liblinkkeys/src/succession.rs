// LINKKEYS-TRUST-CRITICAL: a change to this file needs a trust approval. See docs/trust-change-control.md.
//! Signed key succession (spec `trust-and-anchors.md` §4.3).
//!
//! The pin rule refuses a domain when more than one pinned fingerprint leaves
//! DNS in one step. A succession chain lets a domain replace all of its
//! signing keys with one DNS edit: each step retires one key of the current
//! set and adds one new key, and at least [`SUCCESSION_QUORUM`] distinct keys
//! of the set current at that step sign it. The retired key never counts.
//!
//! A verifier walks the chain from its own pinned set ([`walk_succession`]).
//! Every step it accepts is signed by keys that it already trusted (the pin,
//! or keys that earlier accepted steps added), so continuity always comes from
//! a quorum of keys the verifier knew.

use crate::crypto::{self, CryptoError, SigningAlgorithm};
use crate::generated::types::{DomainPublicKey, KeySuccession, KeySuccessionSignature};
use crate::timestamp::SignedTime;
use std::collections::BTreeSet;
use time::OffsetDateTime;

/// Domain-separation tag of a succession step signature.
pub const SUCCESSION_TAG: &str = "linkkeys-key-succession-v1alpha";

/// Distinct signatures of the current set that a step needs. The same as the
/// revocation quorum.
pub const SUCCESSION_QUORUM: usize = 2;

/// Canonical bytes a succession step signature covers:
/// `(tag, domain, new_fingerprint, retired_fingerprint, at)` as deterministic
/// CBOR. Fingerprints are lowercase hex.
pub fn succession_payload(
    domain: &str,
    new_fingerprint: &str,
    retired_fingerprint: &str,
    at: SignedTime,
) -> Vec<u8> {
    let payload = (
        SUCCESSION_TAG,
        domain,
        new_fingerprint.to_ascii_lowercase(),
        retired_fingerprint.to_ascii_lowercase(),
        at,
    );
    let mut out = Vec::new();
    ciborium::ser::into_writer(&payload, &mut out)
        .expect("CBOR serialization of a succession payload cannot fail");
    out
}

/// One key that signs a succession step.
pub struct SuccessionSigner<'a> {
    pub algorithm: SigningAlgorithm,
    pub public_key: &'a [u8],
    pub private_key_bytes: &'a [u8],
}

/// Build one succession step, signed by every key in `signers`.
pub fn build_succession(
    domain: &str,
    new_fingerprint: &str,
    retired_fingerprint: &str,
    at: OffsetDateTime,
    signers: &[SuccessionSigner<'_>],
) -> Result<KeySuccession, CryptoError> {
    let signed_at = SignedTime::new(&at).map_err(|e| CryptoError::SigningFailed(e.to_string()))?;
    let payload = succession_payload(domain, new_fingerprint, retired_fingerprint, signed_at);
    let mut signatures = Vec::with_capacity(signers.len());
    for signer in signers {
        signatures.push(KeySuccessionSignature {
            signed_by_fingerprint: crypto::fingerprint(signer.public_key),
            signature: crypto::sign_with_algorithm(
                signer.algorithm,
                &payload,
                signer.private_key_bytes,
            )?,
        });
    }
    Ok(KeySuccession {
        domain: domain.to_string(),
        new_fingerprint: new_fingerprint.to_ascii_lowercase(),
        retired_fingerprint: retired_fingerprint.to_ascii_lowercase(),
        at,
        signatures,
    })
}

/// Count the distinct keys of `current` (excluding the retired key) whose
/// signature over `step` verifies at `now`. Public keys come from `keys`,
/// matched by RECOMPUTED fingerprint, never by a wire field.
fn step_quorum(
    step: &KeySuccession,
    domain: &str,
    current: &BTreeSet<String>,
    keys: &[DomainPublicKey],
    now: &OffsetDateTime,
) -> usize {
    let Ok(at) = SignedTime::new(&step.at) else {
        return 0;
    };
    let retired = step.retired_fingerprint.to_ascii_lowercase();
    let payload = succession_payload(domain, &step.new_fingerprint, &retired, at);
    let mut signers: BTreeSet<String> = BTreeSet::new();
    for sig in &step.signatures {
        let fp = sig.signed_by_fingerprint.to_ascii_lowercase();
        if fp == retired || !current.contains(&fp) || signers.contains(&fp) {
            continue;
        }
        let Some(key) = keys
            .iter()
            .find(|k| crypto::fingerprint(&k.public_key).eq_ignore_ascii_case(&fp))
        else {
            continue;
        };
        let Some(alg) = SigningAlgorithm::from_key_algorithm(&key.algorithm) else {
            continue;
        };
        if crypto::verify_with_algorithm_at(alg, &payload, &sig.signature, &key.public_key, now)
            .is_ok()
        {
            signers.insert(fp);
        }
    }
    signers.len()
}

/// Walk the succession chain of `domain` from the verifier's `pinned` set.
///
/// Returns the set reached after every step that the verifier can accept, in
/// chain order: a step is accepted when its retired key is in the current set,
/// its new key is not, and at least [`SUCCESSION_QUORUM`] distinct keys of the
/// current set other than the retired key signed it. The caller then applies
/// the normal pin rule (at most one removal) between the returned set and the
/// fresh DNS set. Steps for another domain, or that do not link, are ignored.
pub fn walk_succession(
    domain: &str,
    pinned: &[String],
    successions: &[KeySuccession],
    keys: &[DomainPublicKey],
    now: &OffsetDateTime,
) -> BTreeSet<String> {
    let mut current: BTreeSet<String> = pinned.iter().map(|f| f.to_ascii_lowercase()).collect();
    let mut used = vec![false; successions.len()];
    loop {
        let mut progressed = false;
        for (i, step) in successions.iter().enumerate() {
            if used[i] || step.domain != domain {
                continue;
            }
            let retired = step.retired_fingerprint.to_ascii_lowercase();
            let new = step.new_fingerprint.to_ascii_lowercase();
            if !current.contains(&retired) || current.contains(&new) {
                continue;
            }
            if step_quorum(step, domain, &current, keys, now) >= SUCCESSION_QUORUM {
                current.remove(&retired);
                current.insert(new);
                used[i] = true;
                progressed = true;
            }
        }
        if !progressed {
            return current;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::generated::types::{KeyAlgorithm, KeyUsage};
    use time::Duration;

    struct Key {
        alg: SigningAlgorithm,
        public: Vec<u8>,
        private: Vec<u8>,
    }

    impl Key {
        fn new(alg: SigningAlgorithm, seed: u8) -> Self {
            let (public, private) = crypto::keypair_from_seed(alg, &[seed; 32]);
            Key {
                alg,
                public,
                private,
            }
        }
        fn fp(&self) -> String {
            crypto::fingerprint(&self.public)
        }
        fn signer(&self) -> SuccessionSigner<'_> {
            SuccessionSigner {
                algorithm: self.alg,
                public_key: &self.public,
                private_key_bytes: &self.private,
            }
        }
        fn record(&self) -> DomainPublicKey {
            DomainPublicKey {
                key_id: self.fp(),
                public_key: self.public.clone(),
                fingerprint: self.fp(),
                algorithm: self.alg.key_algorithm(),
                key_usage: KeyUsage::Sign,
                created_at: at(),
                expires_at: at() + Duration::days(365),
                revoked_at: None,
                signed_by_key_id: None,
                key_signature: None,
            }
        }
    }

    fn at() -> OffsetDateTime {
        OffsetDateTime::from_unix_timestamp(1_798_000_000).unwrap()
    }

    /// The migration chain: three Ed25519 keys replaced by three ML-DSA keys.
    fn migration() -> (Vec<Key>, Vec<Key>, Vec<KeySuccession>) {
        let old: Vec<Key> = (1..=3)
            .map(|s| Key::new(SigningAlgorithm::Ed25519, s))
            .collect();
        let new: Vec<Key> = (11..=13)
            .map(|s| Key::new(SigningAlgorithm::MlDsa65, s))
            .collect();
        let s1 = build_succession(
            "d.example",
            &new[0].fp(),
            &old[0].fp(),
            at(),
            &[old[0].signer(), old[1].signer(), old[2].signer()],
        )
        .unwrap();
        let s2 = build_succession(
            "d.example",
            &new[1].fp(),
            &old[1].fp(),
            at(),
            &[old[1].signer(), old[2].signer(), new[0].signer()],
        )
        .unwrap();
        let s3 = build_succession(
            "d.example",
            &new[2].fp(),
            &old[2].fp(),
            at(),
            &[old[2].signer(), new[0].signer(), new[1].signer()],
        )
        .unwrap();
        (old, new, vec![s3, s1, s2]) // out of order on purpose
    }

    fn all_records(old: &[Key], new: &[Key]) -> Vec<DomainPublicKey> {
        old.iter().chain(new.iter()).map(Key::record).collect()
    }

    fn fps(keys: &[Key]) -> BTreeSet<String> {
        keys.iter().map(Key::fp).collect()
    }

    #[test]
    fn full_chain_reaches_the_new_set() {
        let (old, new, chain) = migration();
        let pinned: Vec<String> = old.iter().map(Key::fp).collect();
        let reached = walk_succession(
            "d.example",
            &pinned,
            &chain,
            &all_records(&old, &new),
            &at(),
        );
        assert_eq!(reached, fps(&new));
    }

    #[test]
    fn a_step_signed_by_one_current_key_is_refused() {
        let (old, new, _) = migration();
        // Only the retired key and one other: one countable signature.
        let weak = build_succession(
            "d.example",
            &new[0].fp(),
            &old[0].fp(),
            at(),
            &[old[0].signer(), old[1].signer()],
        )
        .unwrap();
        let pinned: Vec<String> = old.iter().map(Key::fp).collect();
        let reached = walk_succession(
            "d.example",
            &pinned,
            &[weak],
            &all_records(&old, &new),
            &at(),
        );
        assert_eq!(reached, fps(&old));
    }

    #[test]
    fn signatures_by_keys_outside_the_pin_do_not_count() {
        let (old, new, _) = migration();
        let attacker: Vec<Key> = (21..=22)
            .map(|s| Key::new(SigningAlgorithm::MlDsa65, s))
            .collect();
        let forged = build_succession(
            "d.example",
            &new[0].fp(),
            &old[0].fp(),
            at(),
            &[attacker[0].signer(), attacker[1].signer()],
        )
        .unwrap();
        let mut records = all_records(&old, &new);
        records.extend(attacker.iter().map(Key::record));
        let pinned: Vec<String> = old.iter().map(Key::fp).collect();
        let reached = walk_succession("d.example", &pinned, &[forged], &records, &at());
        assert_eq!(reached, fps(&old));
    }

    #[test]
    fn a_step_for_another_domain_is_ignored() {
        let (old, new, chain) = migration();
        let pinned: Vec<String> = old.iter().map(Key::fp).collect();
        let reached = walk_succession(
            "other.example",
            &pinned,
            &chain,
            &all_records(&old, &new),
            &at(),
        );
        assert_eq!(reached, fps(&old));
    }

    #[test]
    fn a_tampered_step_is_refused() {
        let (old, new, mut chain) = migration();
        // Point the first step (s1 is index 1) at an attacker key.
        let attacker = Key::new(SigningAlgorithm::MlDsa65, 99);
        chain[1].new_fingerprint = attacker.fp();
        let pinned: Vec<String> = old.iter().map(Key::fp).collect();
        let reached = walk_succession(
            "d.example",
            &pinned,
            &chain,
            &all_records(&old, &new),
            &at(),
        );
        assert!(!reached.contains(&attacker.fp()));
        assert!(!reached.contains(&new[0].fp()));
    }

    #[test]
    fn classical_steps_stop_at_the_sunset() {
        let (old, new, chain) = migration();
        let pinned: Vec<String> = old.iter().map(Key::fp).collect();
        let after = OffsetDateTime::from_unix_timestamp(crypto::CLASSICAL_SUNSET_UNIX).unwrap();
        let reached = walk_succession(
            "d.example",
            &pinned,
            &chain,
            &all_records(&old, &new),
            &after,
        );
        assert_eq!(reached, fps(&old));
        let _ = KeyAlgorithm::MlDsa65;
    }
}
