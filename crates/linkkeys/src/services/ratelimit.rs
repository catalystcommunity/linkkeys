//! Bounded, in-process rate limiting (SEC-05).
//!
//! A token-bucket keyed by an arbitrary string (e.g. a username or an email
//! address), held in a single `Mutex<HashMap>`. Designed for the project's
//! low-CPU / low-memory target: memory is capped by `max_entries` with
//! opportunistic idle and oldest-entry eviction. A global bucket prevents key
//! rotation from bypassing the limit. This is a best-effort abuse/DoS brake,
//! not a distributed quota. It is per-process and does not survive restarts.
//!
//! It is deliberately NOT a security boundary on its own: authorization and
//! credential checks still run. It only slows online brute force and blunts
//! spam amplification.

use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::Instant;

struct Bucket {
    tokens: f64,
    last: Instant,
}

pub struct RateLimiter {
    inner: Mutex<LimiterState>,
    /// Burst size — the maximum number of tokens a bucket can hold.
    capacity: f64,
    /// Tokens replenished per second.
    refill_per_sec: f64,
    /// Hard cap on tracked keys, bounding memory.
    max_entries: usize,
    global_capacity: f64,
    global_refill_per_sec: f64,
}

struct LimiterState {
    buckets: HashMap<[u8; 32], Bucket>,
    global: Bucket,
}

impl RateLimiter {
    pub fn new(
        capacity: f64,
        refill_per_sec: f64,
        max_entries: usize,
        global_capacity: f64,
        global_refill_per_sec: f64,
    ) -> Self {
        RateLimiter {
            inner: Mutex::new(LimiterState {
                buckets: HashMap::new(),
                global: Bucket {
                    tokens: global_capacity,
                    last: Instant::now(),
                },
            }),
            capacity,
            refill_per_sec,
            max_entries,
            global_capacity,
            global_refill_per_sec,
        }
    }

    /// True when `key` (and the global bucket) still has a token, without
    /// consuming one. Use with [`RateLimiter::check`] to charge only some
    /// outcomes: test with `allows` before the work, charge with `check`
    /// after a failure. A poisoned lock fails open, like `check`.
    pub fn allows(&self, key: &str) -> bool {
        let state = match self.inner.lock() {
            Ok(g) => g,
            Err(_) => return true,
        };
        let now = Instant::now();
        let global_elapsed = now.duration_since(state.global.last).as_secs_f64();
        let global = (state.global.tokens + global_elapsed * self.global_refill_per_sec)
            .min(self.global_capacity);
        if global < 1.0 {
            return false;
        }
        let key: [u8; 32] = Sha256::digest(key.as_bytes()).into();
        match state.buckets.get(&key) {
            None => true,
            Some(bucket) => {
                let elapsed = now.duration_since(bucket.last).as_secs_f64();
                (bucket.tokens + elapsed * self.refill_per_sec).min(self.capacity) >= 1.0
            }
        }
    }

    /// Consume one token for `key`. Returns true if allowed, false if the caller
    /// is currently rate limited. A poisoned lock fails open (returns true): the
    /// limiter must never wedge a legitimate login.
    pub fn check(&self, key: &str) -> bool {
        let mut state = match self.inner.lock() {
            Ok(g) => g,
            Err(_) => return true,
        };
        let now = Instant::now();
        let key: [u8; 32] = Sha256::digest(key.as_bytes()).into();
        let global_elapsed = now.duration_since(state.global.last).as_secs_f64();
        state.global.tokens = (state.global.tokens + global_elapsed * self.global_refill_per_sec)
            .min(self.global_capacity);
        state.global.last = now;
        if state.global.tokens < 1.0 {
            return false;
        }

        if !state.buckets.contains_key(&key) && state.buckets.len() >= self.max_entries {
            // Drop buckets that have fully refilled. If all buckets are active,
            // evict the oldest one. The independent global bucket prevents key
            // rotation from resetting the total request quota.
            let full_refill_secs = self.capacity / self.refill_per_sec;
            state
                .buckets
                .retain(|_, b| now.duration_since(b.last).as_secs_f64() < full_refill_secs);
            if state.buckets.len() >= self.max_entries {
                let oldest = state
                    .buckets
                    .iter()
                    .min_by_key(|(_, bucket)| bucket.last)
                    .map(|(key, _)| *key);
                if let Some(oldest) = oldest {
                    state.buckets.remove(&oldest);
                }
            }
        }

        let bucket = state.buckets.entry(key).or_insert(Bucket {
            tokens: self.capacity,
            last: now,
        });
        let elapsed = now.duration_since(bucket.last).as_secs_f64();
        bucket.tokens = (bucket.tokens + elapsed * self.refill_per_sec).min(self.capacity);
        bucket.last = now;

        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            state.global.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Give back one token that [`RateLimiter::check`] took for `key`. Use it
    /// when the charged work did not happen: `check` before the work makes
    /// the limit exact for concurrent callers, and `refund` after a refusal
    /// keeps a refused call free of charge. Never raises a bucket above its
    /// capacity. A key that was evicted in the meantime is already full.
    pub fn refund(&self, key: &str) {
        let mut state = match self.inner.lock() {
            Ok(g) => g,
            Err(_) => return,
        };
        state.global.tokens = (state.global.tokens + 1.0).min(self.global_capacity);
        let key: [u8; 32] = Sha256::digest(key.as_bytes()).into();
        if let Some(bucket) = state.buckets.get_mut(&key) {
            bucket.tokens = (bucket.tokens + 1.0).min(self.capacity);
        }
    }
}

/// Password-login attempts, keyed by (lowercased) username. ~5 rapid attempts,
/// then one every 6 seconds. Blunts online brute force per account.
pub static LOGIN: LazyLock<RateLimiter> =
    LazyLock::new(|| RateLimiter::new(5.0, 1.0 / 6.0, 4096, 100.0, 10.0));
/// Password work by network source. This bound protects the shared Argon2 work
/// slots when an attacker rotates usernames.
pub static LOGIN_SOURCE: LazyLock<RateLimiter> =
    LazyLock::new(|| RateLimiter::new(20.0, 1.0, 4096, 100.0, 10.0));
/// Failed API-key checks by network source. Only a failure is charged (see
/// `ApiKeyAuthenticator::authenticate_from_source`), so a busy application
/// with a valid key is never throttled here; a source that guesses keys is.
pub static API_KEY_SOURCE: LazyLock<RateLimiter> =
    LazyLock::new(|| RateLimiter::new(10.0, 2.0, 4096, 100.0, 20.0));
/// Expensive legacy API-key checks by the old eight-character user prefix.
/// A successful check upgrades the stored digest and leaves this path.
pub static LEGACY_API_PREFIX: LazyLock<RateLimiter> =
    LazyLock::new(|| RateLimiter::new(1.0, 1.0 / 60.0, 4096, 20.0, 1.0));
/// Current-password checks for an authenticated account.
pub static STEP_UP: LazyLock<RateLimiter> =
    LazyLock::new(|| RateLimiter::new(5.0, 1.0 / 6.0, 4096, 100.0, 10.0));

/// Verification-email sends, keyed by recipient/user. 3 quick sends, then one
/// per minute — enough for a genuine retry, not for spamming.
pub static EMAIL: LazyLock<RateLimiter> =
    LazyLock::new(|| RateLimiter::new(3.0, 1.0 / 60.0, 4096, 100.0, 5.0));

/// Public recovery requests. Separate source, account, and destination keys
/// prevent one caller from flooding the service, one account, or one contact.
pub static RECOVERY_SOURCE: LazyLock<RateLimiter> =
    LazyLock::new(|| RateLimiter::new(5.0, 1.0 / 60.0, 4096, 100.0, 5.0));
pub static RECOVERY_ACCOUNT: LazyLock<RateLimiter> =
    LazyLock::new(|| RateLimiter::new(3.0, 1.0 / 300.0, 4096, 100.0, 5.0));
pub static RECOVERY_DESTINATION: LazyLock<RateLimiter> =
    LazyLock::new(|| RateLimiter::new(3.0, 1.0 / 300.0, 4096, 100.0, 5.0));
/// Public recovery-token checks. This protects indexed database lookups without
/// consuming the smaller quota that controls outbound recovery messages.
pub static RECOVERY_TOKEN_SOURCE: LazyLock<RateLimiter> =
    LazyLock::new(|| RateLimiter::new(30.0, 5.0, 4096, 500.0, 50.0));

/// Local RP claim-ticket redemption attempts over TCP (`LocalRp/redeem-claim-
/// ticket`), keyed by the local RP fingerprint. Tickets are deliberately
/// multi-use within their validity window (design doc: "the app can retry or
/// refresh"), so this is more generous than `LOGIN`: ~20 quick attempts, then
/// one every 3 seconds.
///
/// This bucket meters POSSESSION-PROVEN requests only: the dispatch debits it
/// after the redemption signature has verified against the stored signing
/// key, never before. The fingerprint in a redemption request is
/// attacker-chosen, so debiting on the unverified value would let anyone who
/// can reach the TCP port spam a victim RP's fingerprint and exhaust the
/// legitimate app's bucket — a cheap remote DoS of a specific local RP.
/// Post-proof, only the actual key holder can ever consume its own bucket;
/// unverified garbage costs the server one indexed lookup plus one signature
/// verify and never touches the limiter.
pub static TICKET_REDEMPTION: LazyLock<RateLimiter> =
    LazyLock::new(|| RateLimiter::new(20.0, 1.0 / 3.0, 4096, 200.0, 20.0));

/// Stored `Attestation/deposit-claim` claims, keyed by the subject account
/// UUID. ~20 quickly, then one each minute. This stops a caller that changes
/// its address from adding an unlimited number of claims to one account.
///
/// The subject in a deposit is chosen by the caller, so only a STORED claim
/// is charged: the dispatch tests with `allows` before the key fetch, takes
/// a token with `check` immediately before the signature check and the
/// store, and gives it back with `refund` if the claim is refused. The
/// charge before the store makes the limit exact for concurrent deposits.
/// A stored claim needs a valid signature of a trusted issuer, so a caller
/// without one holds a token only for the time of one signature check and
/// cannot drain the bucket of an account.
pub static DEPOSIT_CLAIM_SUBJECT: LazyLock<RateLimiter> =
    LazyLock::new(deposit_claim_subject_limiter);

/// A new limiter with the settings of [`DEPOSIT_CLAIM_SUBJECT`]. Tests use
/// their own instance, so that one test cannot use the tokens of another.
#[doc(hidden)]
pub fn deposit_claim_subject_limiter() -> RateLimiter {
    RateLimiter::new(20.0, 1.0 / 60.0, 4096, 500.0, 50.0)
}

#[cfg(test)]
mod tests {
    use super::RateLimiter;

    #[test]
    fn allows_peeks_without_charging() {
        let rl = RateLimiter::new(2.0, 0.0001, 16, 16.0, 0.0001);
        for _ in 0..10 {
            assert!(rl.allows("a"), "allows never consumes a token");
        }
        assert!(rl.check("a"));
        assert!(rl.check("a"));
        assert!(!rl.allows("a"), "an empty bucket is reported");
        assert!(rl.allows("b"), "other keys are not affected");
    }

    #[test]
    fn refund_gives_back_one_token_and_stops_at_the_capacity() {
        let rl = RateLimiter::new(2.0, 0.0001, 16, 16.0, 0.0001);
        assert!(rl.check("a"));
        assert!(rl.check("a"));
        assert!(!rl.check("a"));
        rl.refund("a");
        assert!(rl.check("a"));
        assert!(!rl.check("a"));
        // More refunds than charges do not raise the bucket above capacity.
        for _ in 0..10 {
            rl.refund("a");
        }
        assert!(rl.check("a"));
        assert!(rl.check("a"));
        assert!(!rl.check("a"));
        // A refund for a key with no bucket adds no bucket.
        rl.refund("never-seen");
        assert_eq!(rl.inner.lock().unwrap().buckets.len(), 1);
    }

    #[test]
    fn allows_reports_an_empty_global_bucket() {
        let rl = RateLimiter::new(5.0, 0.0001, 16, 1.0, 0.0001);
        assert!(rl.check("a"));
        assert!(!rl.allows("b"));
    }

    #[test]
    fn allows_burst_then_blocks() {
        let rl = RateLimiter::new(3.0, 0.0001, 16, 16.0, 0.0001);
        assert!(rl.check("a"));
        assert!(rl.check("a"));
        assert!(rl.check("a"));
        // Bucket exhausted, negligible refill -> blocked.
        assert!(!rl.check("a"));
        // A different key has its own bucket.
        assert!(rl.check("b"));
    }

    #[test]
    fn memory_is_bounded() {
        let rl = RateLimiter::new(1.0, 1000.0, 8, 1000.0, 1000.0);
        for i in 0..100 {
            rl.check(&format!("key-{i}"));
        }
        assert!(rl.inner.lock().unwrap().buckets.len() <= 8);
    }

    #[test]
    fn new_keys_do_not_bypass_the_global_limit_or_block_admission_forever() {
        let rl = RateLimiter::new(1.0, 0.0001, 2, 3.0, 0.0001);
        assert!(rl.check("victim"));
        assert!(rl.check("other"));
        assert!(rl.check("attacker"));
        assert!(!rl.check("new-source"));
        assert!(!rl.check("victim"));
        assert!(rl.inner.lock().unwrap().buckets.len() <= 2);
    }
}
