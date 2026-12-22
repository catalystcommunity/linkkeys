// LINKKEYS-TRUST-CRITICAL: a change to this file needs a trust approval. See docs/trust-change-control.md.
//! Domain-key maintenance: creating the domain's keys, and re-vouching
//! encryption keys after a vouch-tag epoch change or a signing-key change.
//!
//! A signing key vouches for an encryption key exactly once, at creation, under
//! the then-current domain-separation tag (`KEY_VOUCH_TAG`). When the tag's
//! epoch changes (e.g. `-v1` → `-v1alpha`), every stored vouch stops verifying
//! on current peers and cross-domain logins fail at the encryption step. The
//! alpha policy is to re-sign, not to accept old tags — this module re-signs.
//! It re-signs only a vouch that verifies, under the current or a known older
//! tag, with a signing key of this domain (see
//! `liblinkkeys::legacy_signatures`). Any other vouch is reported and left as
//! it is: re-signing it would vouch for a key this domain never vouched for.

use crate::db::models::DomainKey;
use crate::db::DbPool;
use liblinkkeys::generated::types::DomainPublicKey;

/// Lifetimes, in years, of the three signing keys a domain gets. Staggered so
/// that the keys do not expire together.
pub const SIGNING_KEY_YEARS: [i64; 3] = [2, 3, 4];

/// Lifetime of an encryption key, in years.
const ENCRYPTION_KEY_YEARS: i64 = 2;

/// A new signing key of the current algorithm (ML-DSA-65), not yet stored:
/// the public key, the private key encrypted under `passphrase`, the
/// fingerprint, and the expiry.
pub struct NewSigningKey {
    pub public_key: Vec<u8>,
    pub private_key_encrypted: Vec<u8>,
    pub fingerprint: String,
    pub expires_at: time::OffsetDateTime,
}

/// Make one new signing key that expires after `years`.
pub fn new_signing_key(passphrase: &str, years: i64) -> Result<NewSigningKey, String> {
    let (public_key, private_key) = liblinkkeys::crypto::generate_signing_keypair();
    let private_key = zeroize::Zeroizing::new(private_key);
    let private_key_encrypted =
        liblinkkeys::crypto::encrypt_private_key(&private_key, passphrase.as_bytes())
            .map_err(|e| format!("could not encrypt a new signing key: {e}"))?;
    Ok(NewSigningKey {
        fingerprint: liblinkkeys::crypto::fingerprint(&public_key),
        public_key,
        private_key_encrypted,
        expires_at: liblinkkeys::timestamp::now_whole_milliseconds()
            + time::Duration::days(365 * years),
    })
}

/// Make and store the domain's three signing keys (ML-DSA-65).
pub fn create_signing_keys(pool: &DbPool, passphrase: &str) -> Result<Vec<DomainKey>, String> {
    let algorithm = liblinkkeys::crypto::CURRENT_SIGNING_ALGORITHM.key_algorithm();
    let mut out = Vec::new();
    for years in SIGNING_KEY_YEARS {
        let key = new_signing_key(passphrase, years)?;
        let stored = pool
            .create_domain_key(
                &key.public_key,
                &key.private_key_encrypted,
                &key.fingerprint,
                algorithm.as_str(),
                key.expires_at,
            )
            .map_err(|e| format!("could not store a signing key: {e}"))?;
        out.push(stored);
    }
    Ok(out)
}

/// Make and store a new encryption key (X-Wing), vouched for by `signer`, a
/// signing key of this domain that peers can verify (it is in the domain's
/// DNS record).
pub fn create_encryption_key(
    pool: &DbPool,
    passphrase: &str,
    signer: &DomainKey,
) -> Result<DomainKey, String> {
    let signer_sk = liblinkkeys::crypto::decrypt_private_key(
        &signer.private_key_encrypted,
        passphrase.as_bytes(),
    )
    .map_err(|e| format!("could not decrypt signing key {}: {e}", signer.id))?;
    let signer_alg =
        crate::conversions::stored_signing_algorithm(&signer.algorithm).ok_or_else(|| {
            format!(
                "signing key {} cannot sign ({})",
                signer.id, signer.algorithm
            )
        })?;
    let (enc_pub, enc_priv) = liblinkkeys::crypto::generate_kem_keypair();
    let enc_priv = zeroize::Zeroizing::new(enc_priv);
    let enc_fp = liblinkkeys::crypto::fingerprint(&enc_pub);
    let enc_priv_encrypted =
        liblinkkeys::crypto::encrypt_private_key(&enc_priv, passphrase.as_bytes())
            .map_err(|e| format!("could not encrypt the new encryption key: {e}"))?;
    // Whole seconds: the vouch signs the expiry.
    let expires = liblinkkeys::timestamp::now_whole_seconds()
        + time::Duration::days(365 * ENCRYPTION_KEY_YEARS);
    let vouch = liblinkkeys::dns::sign_key_vouch(&enc_fp, &expires, signer_alg, &signer_sk)
        .map_err(|e| format!("could not sign the encryption-key vouch: {e}"))?;
    pool.create_domain_encryption_key(
        &enc_pub,
        &enc_priv_encrypted,
        &enc_fp,
        &signer.id,
        &vouch,
        expires,
    )
    .map_err(|e| format!("could not store the encryption key: {e}"))
}

/// Make and store a user's three signing keys in the domain's signing
/// algorithm (ML-DSA-65), with staggered expiry.
pub fn create_user_keys(pool: &DbPool, passphrase: &str, user_id: &str) -> Result<(), String> {
    let algorithm = liblinkkeys::crypto::CURRENT_SIGNING_ALGORITHM.key_algorithm();
    for years in SIGNING_KEY_YEARS {
        let key = new_signing_key(passphrase, years)?;
        pool.create_user_key(
            user_id,
            &key.public_key,
            &key.private_key_encrypted,
            &key.fingerprint,
            algorithm.as_str(),
            key.expires_at,
        )
        .map_err(|e| format!("could not store a user key: {e}"))?;
    }
    Ok(())
}

/// What happened to one encryption key during a re-vouch pass.
#[derive(Debug, PartialEq, Eq)]
pub enum RevouchOutcome {
    /// The stored vouch already verifies under the current tag.
    AlreadyValid,
    /// A new vouch was signed and stored, by the named signing key.
    Revouched { signed_by_key_id: String },
    /// The stored vouch is missing, or no signing key of this domain made it
    /// in a known format. It was not re-signed.
    Unverifiable,
}

/// Verify every non-revoked encryption key's stored vouch under the current
/// tag and re-sign any that fail, storing the new signature. Idempotent: a
/// second run finds every vouch valid and changes nothing.
///
/// The vouch covers the exact `expires_at` string the key is served with, so
/// the payload is rebuilt from the model's string fields — the same values
/// `DomainPublicKey` carries to verifiers.
///
/// Returns one `(key_id, outcome)` per encryption key, or an error message
/// when a key cannot be re-vouched (no active signing key, wrong passphrase,
/// storage failure). Signing keys need no vouch; they are DNS-pinned.
pub fn revouch_encryption_keys(
    pool: &DbPool,
    passphrase: &str,
) -> Result<Vec<(String, RevouchOutcome)>, String> {
    let all_keys = pool
        .list_all_domain_keys()
        .map_err(|e| format!("could not list domain keys: {e}"))?;

    let signing_keys: Vec<&DomainKey> = all_keys
        .iter()
        .filter(|k| {
            k.key_usage == "sign"
                && liblinkkeys::crypto::signing_key_validity(&k.expires_at, k.revoked_at.as_ref())
                    == liblinkkeys::crypto::KeyValidity::Valid
        })
        .collect();

    let mut results = Vec::new();
    for enc in all_keys
        .iter()
        .filter(|k| k.key_usage == "encrypt" && k.revoked_at.is_none())
    {
        let enc_pub: DomainPublicKey = enc.into();

        // Valid under the current tag when the named signer still vouches.
        let named_signer = enc
            .signed_by_key_id
            .as_deref()
            .and_then(|id| signing_keys.iter().find(|s| s.id == id));
        if let Some(signer) = named_signer {
            let signer_pub: DomainPublicKey = (*signer).into();
            if liblinkkeys::dns::verify_key_vouch(&enc_pub, &signer_pub) {
                results.push((enc.id.clone(), RevouchOutcome::AlreadyValid));
                continue;
            }
        }

        // Re-sign only a vouch this domain made: the named signer, active or
        // retired, signed it under the current or a known older tag.
        let made_here = enc
            .signed_by_key_id
            .as_deref()
            .and_then(|id| all_keys.iter().find(|k| k.id == id))
            .is_some_and(|signer| {
                liblinkkeys::legacy_signatures::vouch_provenance(&enc_pub, &signer.into()).is_some()
            });
        if !made_here {
            log::warn!(
                "encryption key {} has a vouch that no signing key of this domain made; \
                 not re-vouching it (revoke the key, or create a new one with `domain init`)",
                enc.id
            );
            results.push((enc.id.clone(), RevouchOutcome::Unverifiable));
            continue;
        }

        // Re-sign: prefer the originally named signer when it is still active,
        // else any active signing key.
        let signer = named_signer
            .copied()
            .or_else(|| signing_keys.first().copied())
            .ok_or_else(|| {
                format!(
                    "encryption key {} needs a re-vouch but no active signing key exists",
                    enc.id
                )
            })?;
        let signer_sk = liblinkkeys::crypto::decrypt_private_key(
            &signer.private_key_encrypted,
            passphrase.as_bytes(),
        )
        .map_err(|e| format!("could not decrypt signing key {}: {e}", signer.id))?;
        let signer_alg = crate::conversions::stored_signing_algorithm(&signer.algorithm)
            .ok_or_else(|| {
                format!(
                    "signing key {} has unsupported algorithm {}",
                    signer.id, signer.algorithm
                )
            })?;
        // Sign over the recomputed fingerprint, exactly as verifiers recompute it.
        // The vouch signs the expiry, which must be whole seconds; an older key
        // can have a fraction, which the re-vouch drops (less than a second).
        let fp = liblinkkeys::crypto::fingerprint(&enc.public_key);
        let expires_at = liblinkkeys::timestamp::whole_seconds(enc.expires_at);
        let vouch = liblinkkeys::dns::sign_key_vouch(&fp, &expires_at, signer_alg, &signer_sk)
            .map_err(|e| format!("could not sign vouch for key {}: {e}", enc.id))?;
        pool.update_domain_key_vouch(&enc.id, &signer.id, &vouch, expires_at)
            .map_err(|e| format!("could not store new vouch for key {}: {e}", enc.id))?;
        results.push((
            enc.id.clone(),
            RevouchOutcome::Revouched {
                signed_by_key_id: signer.id.clone(),
            },
        ));
    }
    Ok(results)
}

/// Startup self-heal: run a re-vouch pass and log the outcome. Never fatal —
/// a domain that cannot re-vouch (e.g. no passphrase in the environment) still
/// serves; same-instance flows do not need the vouch.
pub fn revouch_on_startup(pool: &DbPool) {
    let passphrase = match std::env::var("DOMAIN_KEY_PASSPHRASE") {
        Ok(p) => p,
        Err(_) => {
            log::warn!(
                "DOMAIN_KEY_PASSPHRASE not set; skipping encryption-key vouch check at startup"
            );
            return;
        }
    };
    match revouch_encryption_keys(pool, &passphrase) {
        Ok(results) => {
            for (key_id, outcome) in results {
                if let RevouchOutcome::Revouched { signed_by_key_id } = outcome {
                    log::info!(
                        "re-vouched encryption key {key_id} under the current vouch tag \
                         (signed by {signed_by_key_id})"
                    );
                }
            }
        }
        Err(e) => log::error!("encryption-key vouch check failed at startup: {e}"),
    }
}
