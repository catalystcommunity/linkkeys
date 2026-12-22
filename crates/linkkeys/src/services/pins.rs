// LINKKEYS-TRUST-CRITICAL: a change to this file needs a trust approval. See docs/trust-change-control.md.
//! TOFU pin policy (SEC-01/02): compare a peer domain's freshly-resolved DNS
//! fingerprint set against the pinned set and apply the rotation / mismatch
//! rules. Because the trust anchor is unauthenticated DNS (no DNSSEC by design),
//! this is what turns "any attacker who wins DNS at any moment" into "an attacker
//! must win first contact and sustain it": once a domain is pinned, an unexpected
//! change is refused.
//!
//! Rules (per design):
//! - No pin yet -> pin now (first-seen) and trust.
//! - Fresh set == pinned set -> trust (touch last-checked).
//! - Exactly one pinned fingerprint gone (single-key rotation) -> accept: re-pin
//!   to the new set, retire the old cached key, audit it, and trust.
//! - More than one pinned fingerprint gone, but the domain serves a signed
//!   succession chain that leads from the pinned set to the fresh set (each
//!   step signed by 2 keys of the set current at that step; see
//!   `liblinkkeys::succession`) -> accept: re-pin, audit `pin.succession`, and
//!   trust. This is how a peer follows a full key replacement (the
//!   post-quantum migration) that the domain made with one DNS edit.
//! - Else more than one pinned fingerprint gone -> refuse (fail closed),
//!   enqueue an admin review item, and audit it. A human decides.
//!
//! This is the OUTBOUND pin table (this server resolving a peer's DNS). It is
//! kept in step with `tcp::dns_pin_cache::MTLS_DNS_PIN_CACHE` — the INBOUND
//! channel binding's in-memory cache of client-domain fingerprints (the name
//! is from the time of mTLS) — at every write below,
//! so a rotated or disputed fingerprint cannot keep authenticating an inbound
//! connection from a stale cache entry for up to its TTL, and so an accepted
//! rotation is immediately reflected for inbound verification too (not just
//! outbound calls). This runs for both the periodic/CLI recheck path and the
//! `Admin/recheck-pins` RPC, since both call this function.

use crate::db::DbPool;
use crate::tcp::dns_pin_cache::MTLS_DNS_PIN_CACHE;

/// Outcome of a pin check. `is_trusted()` tells the caller whether it may go on
/// to trust the freshly-fetched keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinOutcome {
    /// No prior pin; the set was pinned now.
    FirstSeen,
    /// Fresh set matches the pin.
    Unchanged,
    /// A single-key rotation was accepted and re-pinned.
    Rotated,
    /// More than one key changed, and a signed succession chain from the
    /// pinned set leads to the fresh set; accepted and re-pinned.
    Succeeded,
    /// More than one key changed — refused; a review item was enqueued.
    Mismatch,
}

/// What a domain served with its keys, to let a pin follow a key succession.
/// The keys are untrusted: a step counts only signatures by fingerprints
/// already in the pinned set (or added by an accepted earlier step), and
/// fingerprints are recomputed from the public keys.
pub struct SuccessionEvidence<'a> {
    pub keys: &'a [liblinkkeys::generated::types::DomainPublicKey],
    pub successions: &'a [liblinkkeys::generated::types::KeySuccession],
}

impl PinOutcome {
    pub fn is_trusted(self) -> bool {
        !matches!(self, PinOutcome::Mismatch)
    }
}

/// Normalize a fingerprint list into the canonical pinned form: unique, sorted,
/// comma-joined. Order/duplication in DNS must not change the pin identity.
fn canonicalize(fingerprints: &[String]) -> (Vec<String>, String) {
    let mut set: Vec<String> = fingerprints.to_vec();
    set.sort();
    set.dedup();
    let joined = set.join(",");
    (set, joined)
}

/// Compare `fresh` against the stored pin for `domain` and apply the policy,
/// writing pin/audit/review rows as needed. `fresh` is the DNS-resolved `fp=`
/// set. Never returns an error for a policy decision — a DB error is logged and
/// treated as Unchanged-trust only when there was already a matching pin;
/// otherwise it fails closed to Mismatch.
pub fn check_and_update_pin(pool: &DbPool, domain: &str, fresh: &[String]) -> PinOutcome {
    check_and_update_pin_with(pool, domain, fresh, None)
}

/// [`check_and_update_pin`] that can follow a signed key succession that the
/// domain served (`evidence`).
pub fn check_and_update_pin_with(
    pool: &DbPool,
    domain: &str,
    fresh: &[String],
    evidence: Option<SuccessionEvidence<'_>>,
) -> PinOutcome {
    let (fresh_set, fresh_joined) = canonicalize(fresh);

    let existing = match pool.find_domain_pin(domain) {
        Ok(p) => p,
        Err(e) => {
            log::error!("pin lookup for {domain} failed: {e}");
            // Fail-closed: don't leave a possibly-stale inbound cache entry
            // standing in for an answer we could not actually verify.
            MTLS_DNS_PIN_CACHE.invalidate(domain);
            return PinOutcome::Mismatch; // fail closed
        }
    };

    let Some(pin) = existing else {
        // First contact: trust-on-first-use.
        if let Err(e) = pool.create_domain_pin(domain, &fresh_joined) {
            log::error!("pinning {domain} failed: {e}");
            MTLS_DNS_PIN_CACHE.invalidate(domain);
            return PinOutcome::Mismatch;
        }
        let _ = pool.write_audit(
            "pin.first_seen",
            Some(domain),
            Some("system"),
            Some(&fresh_joined),
        );
        // Warm the inbound channel-binding cache with the same set we just
        // pinned outbound — a peer we resolve outbound is very often one
        // that also connects to us inbound.
        MTLS_DNS_PIN_CACHE.insert_positive(domain, fresh_set);
        return PinOutcome::FirstSeen;
    };

    let pinned_set: Vec<String> = pin
        .fingerprints
        .split(',')
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();

    if pinned_set == fresh_set {
        let _ = pool.touch_domain_pin(domain);
        // Keep the inbound cache entry warm too (extends its TTL) rather
        // than letting it expire and force a fallback lookup we already
        // just did the outbound equivalent of.
        MTLS_DNS_PIN_CACHE.insert_positive(domain, fresh_set);
        return PinOutcome::Unchanged;
    }

    // Which pinned fingerprints are no longer advertised? That is the dangerous
    // direction — additions alone are harmless key introductions.
    let removed: Vec<&String> = pinned_set
        .iter()
        .filter(|f| !fresh_set.contains(f))
        .collect();

    if removed.len() <= 1 {
        // Single-key rotation (or pure addition): accept and re-pin.
        if let Err(e) = pool.rotate_domain_pin(domain, &fresh_joined) {
            log::error!("re-pinning {domain} failed: {e}");
            MTLS_DNS_PIN_CACHE.invalidate(domain);
            return PinOutcome::Mismatch;
        }
        for fp in &removed {
            // Best-effort: retire any cached copy of the rotated-away key so it
            // is no longer honored for attested-claim verification (SEC-02).
            let _ = pool.revoke_peer_key_by_fingerprint(domain, fp);
        }
        let detail = format!("pinned=[{}] observed=[{}]", pin.fingerprints, fresh_joined);
        let _ = pool.write_audit("pin.rotated", Some(domain), Some("system"), Some(&detail));
        // Replace the inbound cache entry with the NEW accepted set — a
        // retired fingerprint must not keep authenticating inbound
        // connections from a stale cache entry for up to its TTL.
        MTLS_DNS_PIN_CACHE.insert_positive(domain, fresh_set);
        return PinOutcome::Rotated;
    }

    // More than one pinned key vanished at once. Follow a signed succession
    // chain from the pinned set when the domain served one.
    if let Some(ev) = evidence {
        if succession_reaches(domain, &pinned_set, &fresh_set, &ev) {
            if let Err(e) = pool.rotate_domain_pin(domain, &fresh_joined) {
                log::error!("re-pinning {domain} failed: {e}");
                MTLS_DNS_PIN_CACHE.invalidate(domain);
                return PinOutcome::Mismatch;
            }
            for fp in &removed {
                let _ = pool.revoke_peer_key_by_fingerprint(domain, fp);
            }
            let detail = format!("pinned=[{}] observed=[{}]", pin.fingerprints, fresh_joined);
            let _ = pool.write_audit(
                "pin.succession",
                Some(domain),
                Some("system"),
                Some(&detail),
            );
            MTLS_DNS_PIN_CACHE.insert_positive(domain, fresh_set);
            log::info!("pin for {domain} followed a signed key succession to the new key set");
            return PinOutcome::Succeeded;
        }
    }

    // Refuse and escalate to a human.
    let detail = format!("pinned=[{}] observed=[{}]", pin.fingerprints, fresh_joined);
    let _ = pool.enqueue_review("key_mismatch", Some(domain), Some(&detail));
    let _ = pool.write_audit("pin.mismatch", Some(domain), Some("system"), Some(&detail));
    // Ambiguous: neither the old pinned set nor the newly-observed one is
    // trusted right now. Drop any cached entry rather than serve either —
    // the next inbound attempt fails closed and re-derives via the bounded
    // fallback/background refresh once a human resolves the review item.
    MTLS_DNS_PIN_CACHE.invalidate(domain);
    log::warn!(
        "pin MISMATCH for {domain}: {} pinned fingerprints changed; refusing and queuing review",
        removed.len()
    );
    PinOutcome::Mismatch
}

/// True when the served succession chain leads from `pinned` to a set that
/// differs from `fresh` by at most one removed fingerprint (the normal
/// single-rotation rule, applied after the chain).
fn succession_reaches(
    domain: &str,
    pinned: &[String],
    fresh: &[String],
    evidence: &SuccessionEvidence<'_>,
) -> bool {
    let now = liblinkkeys::timestamp::now_whole_milliseconds();
    let fresh_lower: Vec<String> = fresh.iter().map(|f| f.to_ascii_lowercase()).collect();
    let reaches = |start: &[String]| {
        let reached = liblinkkeys::succession::walk_succession(
            domain,
            start,
            evidence.successions,
            evidence.keys,
            &now,
        );
        reached.iter().filter(|f| !fresh_lower.contains(f)).count() <= 1
            && reached.iter().any(|f| fresh_lower.contains(f))
    };
    if reaches(pinned) {
        return true;
    }
    // A peer that pinned the transition record (the old and the new keys,
    // docs/post-quantum-migration.md §8) already holds the keys that the
    // chain adds. Walk again from the pinned keys without them: that is the
    // set before the migration. A smaller start set can only trust less.
    let added: Vec<String> = evidence
        .successions
        .iter()
        .filter(|s| s.domain == domain)
        .map(|s| s.new_fingerprint.to_ascii_lowercase())
        .collect();
    let before: Vec<String> = pinned
        .iter()
        .filter(|f| !added.contains(&f.to_ascii_lowercase()))
        .cloned()
        .collect();
    before.len() < pinned.len() && !before.is_empty() && reaches(&before)
}

/// Resolve a domain's current DNS `fp=` set and run the pin policy against it.
/// This is the reusable recheck entry point behind the lazy fetch-time hook, the
/// `linkkeys pins recheck` CLI command (cron-friendly), and the admin RPC op.
pub async fn recheck_domain(
    pool: &DbPool,
    net: &crate::net::Net,
    domain: &str,
) -> Result<PinOutcome, String> {
    let fps = crate::web::rp::fetch_dns_fingerprints(net, domain)
        .await
        .map_err(|e| format!("resolving _linkkeys for {domain} failed: {e}"))?;
    // A full key replacement is accepted only along the signed succession
    // chain that the domain serves, so fetch it when the set changed by more
    // than one key.
    let response = if needs_succession(pool, domain, &fps) {
        crate::web::rp::fetch_succession_response(net, domain, &fps).await
    } else {
        None
    };
    let evidence = response.as_ref().and_then(|r| {
        r.successions
            .as_deref()
            .map(|successions| SuccessionEvidence {
                keys: &r.keys,
                successions,
            })
    });
    Ok(check_and_update_pin_with(pool, domain, &fps, evidence))
}

/// True when more than one pinned fingerprint of `domain` is missing from
/// `fresh` (so only a succession chain can make the change trusted). A lookup
/// error is `false`: the pin check then fails closed by itself.
fn needs_succession(pool: &DbPool, domain: &str, fresh: &[String]) -> bool {
    let Ok(Some(pin)) = pool.find_domain_pin(domain) else {
        return false;
    };
    let (fresh_set, _) = canonicalize(fresh);
    pin.fingerprints
        .split(',')
        .filter(|f| !f.is_empty() && !fresh_set.iter().any(|x| x == f))
        .count()
        > 1
}

/// Recheck every currently-pinned domain. Returns per-domain outcomes (or the
/// resolution error). Intended to be driven on an interval (e.g. a 14-day cron).
pub async fn recheck_all(
    pool: &DbPool,
    net: &crate::net::Net,
) -> Vec<(String, Result<PinOutcome, String>)> {
    let domains: Vec<String> = match pool.list_domain_pins() {
        Ok(pins) => pins.into_iter().map(|p| p.domain).collect(),
        Err(e) => {
            log::error!("listing domain pins failed: {e}");
            return Vec::new();
        }
    };
    let mut out = Vec::with_capacity(domains.len());
    for d in domains {
        let r = recheck_domain(pool, net, &d).await;
        out.push((d, r));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use liblinkkeys::crypto::SigningAlgorithm;
    use liblinkkeys::generated::types::{DomainPublicKey, KeyUsage};
    use liblinkkeys::succession::{build_succession, SuccessionSigner};

    struct Key {
        alg: SigningAlgorithm,
        public: Vec<u8>,
        private: Vec<u8>,
    }

    impl Key {
        fn new(alg: SigningAlgorithm) -> Self {
            let (public, private) = liblinkkeys::crypto::generate_keypair(alg);
            Key {
                alg,
                public,
                private,
            }
        }
        fn fp(&self) -> String {
            liblinkkeys::crypto::fingerprint(&self.public)
        }
        fn signer(&self) -> SuccessionSigner<'_> {
            SuccessionSigner {
                algorithm: self.alg,
                public_key: &self.public,
                private_key_bytes: &self.private,
            }
        }
        fn record(&self) -> DomainPublicKey {
            let now = liblinkkeys::timestamp::now_whole_milliseconds();
            DomainPublicKey {
                key_id: self.fp(),
                public_key: self.public.clone(),
                fingerprint: self.fp(),
                algorithm: self.alg.key_algorithm(),
                key_usage: KeyUsage::Sign,
                created_at: now,
                expires_at: now + time::Duration::days(30),
                revoked_at: None,
                signed_by_key_id: None,
                key_signature: None,
            }
        }
    }

    /// The chain the migration serves: three keys replaced, one per step.
    fn chain(old: &[Key], new: &[Key]) -> Vec<liblinkkeys::generated::types::KeySuccession> {
        let at = liblinkkeys::timestamp::now_whole_seconds();
        (0..3)
            .map(|step| {
                let mut signers: Vec<SuccessionSigner<'_>> =
                    old[step..].iter().map(Key::signer).collect();
                signers.extend(new[..step].iter().map(Key::signer));
                build_succession("d.example", &new[step].fp(), &old[step].fp(), at, &signers)
                    .unwrap()
            })
            .collect()
    }

    fn sets() -> (Vec<Key>, Vec<Key>) {
        // Classical pins are only followed before the sunset; this test pins
        // ML-DSA keys on both sides so it does not depend on the date.
        let old = (0..3)
            .map(|_| Key::new(SigningAlgorithm::MlDsa65))
            .collect();
        let new = (0..3)
            .map(|_| Key::new(SigningAlgorithm::MlDsa65))
            .collect();
        (old, new)
    }

    #[test]
    fn a_full_succession_chain_reaches_the_fresh_set() {
        let (old, new) = sets();
        let steps = chain(&old, &new);
        let keys: Vec<DomainPublicKey> = old.iter().chain(new.iter()).map(Key::record).collect();
        let pinned: Vec<String> = old.iter().map(Key::fp).collect();
        let fresh: Vec<String> = new.iter().map(Key::fp).collect();
        let ev = SuccessionEvidence {
            keys: &keys,
            successions: &steps,
        };
        assert!(succession_reaches("d.example", &pinned, &fresh, &ev));
        // The same chain does not vouch for a set with an unknown key.
        let mut other = fresh.clone();
        other[2] = Key::new(SigningAlgorithm::MlDsa65).fp();
        other.push(Key::new(SigningAlgorithm::MlDsa65).fp());
        assert!(!succession_reaches("d.example", &pinned, &other[1..], &ev));
    }

    #[test]
    fn no_chain_reaches_nothing() {
        let (old, new) = sets();
        let pinned: Vec<String> = old.iter().map(Key::fp).collect();
        let fresh: Vec<String> = new.iter().map(Key::fp).collect();
        let ev = SuccessionEvidence {
            keys: &[],
            successions: &[],
        };
        assert!(!succession_reaches("d.example", &pinned, &fresh, &ev));
    }

    #[test]
    fn canonicalize_is_order_and_dup_independent() {
        let (_, a) = canonicalize(&["b".into(), "a".into(), "b".into()]);
        let (_, b) = canonicalize(&["a".into(), "b".into()]);
        assert_eq!(a, b);
        assert_eq!(a, "a,b");
    }
}
