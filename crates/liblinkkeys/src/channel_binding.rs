// LINKKEYS-TRUST-CRITICAL: a change to this file needs a trust approval. See docs/trust-change-control.md.
//! TCP channel binding (spec `trust-and-anchors.md` §5).
//!
//! The TCP TLS certificate is a throwaway: it carries no trust, and no party
//! pins it. A side that speaks for a domain proves it after the handshake by
//! signing the TLS 1.3 exporter value of that session with one of the
//! domain's DNS-pinned signing keys. A man in the middle has two sessions with
//! two different exporter values, so it cannot relay a proof. The proof is an
//! ML-DSA-65 signature, so the authentication is post-quantum also when the
//! TLS certificate is classical.
//!
//! This module is pure: the caller reads the exporter value from its TLS
//! library and passes it in.

use crate::crypto::{self, CryptoError, SigningAlgorithm};
use crate::generated::types::{ChannelBindingProof, ChannelBindingRole, KeyAlgorithm};
use std::fmt;

/// Domain-separation tag of a channel binding signature.
pub const CHANNEL_BINDING_TAG: &str = "linkkeys-tls-binding-v1alpha";

/// TLS exporter label (RFC 8446 §7.5). The context is empty.
pub const EXPORTER_LABEL: &[u8] = b"EXPORTER-linkkeys-binding";

/// Bytes of exporter output that a proof covers.
pub const EXPORTER_LEN: usize = 32;

#[derive(Debug)]
pub enum ChannelBindingError {
    /// The proof is for another role (a server proof sent as a client proof).
    WrongRole,
    /// The proof names another domain than the one the caller expects.
    WrongDomain,
    /// The key is not in the DNS-pinned fingerprint set of the domain.
    KeyNotPinned,
    /// The key algorithm cannot sign, or the classical sunset has passed.
    UnsupportedAlgorithm(String),
    /// The signature does not verify.
    BadSignature,
    Crypto(CryptoError),
}

impl fmt::Display for ChannelBindingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongRole => write!(f, "channel binding proof has the wrong role"),
            Self::WrongDomain => write!(f, "channel binding proof names another domain"),
            Self::KeyNotPinned => write!(f, "channel binding key is not DNS-pinned"),
            Self::UnsupportedAlgorithm(a) => write!(f, "channel binding algorithm {a} refused"),
            Self::BadSignature => write!(f, "channel binding signature does not verify"),
            Self::Crypto(e) => write!(f, "channel binding: {e}"),
        }
    }
}

impl std::error::Error for ChannelBindingError {}

impl From<CryptoError> for ChannelBindingError {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}

/// Canonical bytes a binding signature covers: `(tag, domain, role number,
/// exporter)` as deterministic CBOR.
pub fn binding_payload(
    domain: &str,
    role: &ChannelBindingRole,
    exporter: &[u8; EXPORTER_LEN],
) -> Vec<u8> {
    let payload = (
        CHANNEL_BINDING_TAG,
        domain,
        role.to_number(),
        serde_bytes::Bytes::new(exporter),
    );
    let mut out = Vec::new();
    ciborium::ser::into_writer(&payload, &mut out)
        .expect("CBOR serialization of a channel binding payload cannot fail");
    out
}

/// Make the proof of `domain` for `role` over `exporter`, with one of the
/// domain's signing keys.
pub fn make_proof(
    domain: &str,
    role: ChannelBindingRole,
    exporter: &[u8; EXPORTER_LEN],
    algorithm: SigningAlgorithm,
    public_key: &[u8],
    private_key: &[u8],
) -> Result<ChannelBindingProof, CryptoError> {
    let signature = crypto::sign_with_algorithm(
        algorithm,
        &binding_payload(domain, &role, exporter),
        private_key,
    )?;
    Ok(ChannelBindingProof {
        domain: domain.to_string(),
        role,
        algorithm: algorithm.key_algorithm(),
        public_key: public_key.to_vec(),
        signature,
    })
}

/// Verify a proof for `expected_role` over this session's `exporter`.
///
/// `pinned_fingerprints` is the DNS-pinned fingerprint set of `proof.domain`.
/// The caller resolves it (the pin store, or DNS) for the domain the proof
/// names, and passes `expected_domain` when it already knows which domain it
/// connected to. The fingerprint is RECOMPUTED from `proof.public_key`.
/// Returns the verified domain.
pub fn verify_proof(
    proof: &ChannelBindingProof,
    expected_role: ChannelBindingRole,
    expected_domain: Option<&str>,
    exporter: &[u8; EXPORTER_LEN],
    pinned_fingerprints: &[String],
) -> Result<String, ChannelBindingError> {
    if proof.role != expected_role {
        return Err(ChannelBindingError::WrongRole);
    }
    if let Some(expected) = expected_domain {
        if !proof.domain.eq_ignore_ascii_case(expected) {
            return Err(ChannelBindingError::WrongDomain);
        }
    }
    let fingerprint = crypto::fingerprint(&proof.public_key);
    if !pinned_fingerprints
        .iter()
        .any(|f| f.eq_ignore_ascii_case(&fingerprint))
    {
        return Err(ChannelBindingError::KeyNotPinned);
    }
    let algorithm = signing_algorithm(&proof.algorithm)?;
    crypto::verify_with_algorithm(
        algorithm,
        &binding_payload(&proof.domain, &proof.role, exporter),
        &proof.signature,
        &proof.public_key,
    )
    .map_err(|e| match e {
        CryptoError::UnsupportedAlgorithm(a) => ChannelBindingError::UnsupportedAlgorithm(a),
        _ => ChannelBindingError::BadSignature,
    })?;
    Ok(proof.domain.clone())
}

fn signing_algorithm(algorithm: &KeyAlgorithm) -> Result<SigningAlgorithm, ChannelBindingError> {
    SigningAlgorithm::from_key_algorithm(algorithm)
        .ok_or_else(|| ChannelBindingError::UnsupportedAlgorithm(algorithm.as_str().to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> (Vec<u8>, Vec<u8>) {
        crypto::keypair_from_seed(SigningAlgorithm::MlDsa65, &[seed; 32])
    }

    #[test]
    fn a_proof_verifies_over_its_own_exporter_only() {
        let (public, private) = key(1);
        let pinned = vec![crypto::fingerprint(&public)];
        let exporter = [7u8; 32];
        let proof = make_proof(
            "d.example",
            ChannelBindingRole::Server,
            &exporter,
            SigningAlgorithm::MlDsa65,
            &public,
            &private,
        )
        .unwrap();
        assert_eq!(
            verify_proof(
                &proof,
                ChannelBindingRole::Server,
                Some("d.example"),
                &exporter,
                &pinned
            )
            .unwrap(),
            "d.example"
        );
        // A relayed proof: the attacker's session has another exporter value.
        assert!(matches!(
            verify_proof(
                &proof,
                ChannelBindingRole::Server,
                None,
                &[8u8; 32],
                &pinned
            ),
            Err(ChannelBindingError::BadSignature)
        ));
    }

    #[test]
    fn role_domain_and_pin_are_checked() {
        let (public, private) = key(2);
        let exporter = [1u8; 32];
        let proof = make_proof(
            "d.example",
            ChannelBindingRole::Client,
            &exporter,
            SigningAlgorithm::MlDsa65,
            &public,
            &private,
        )
        .unwrap();
        let pinned = vec![crypto::fingerprint(&public)];
        assert!(matches!(
            verify_proof(&proof, ChannelBindingRole::Server, None, &exporter, &pinned),
            Err(ChannelBindingError::WrongRole)
        ));
        assert!(matches!(
            verify_proof(
                &proof,
                ChannelBindingRole::Client,
                Some("e.example"),
                &exporter,
                &pinned
            ),
            Err(ChannelBindingError::WrongDomain)
        ));
        let (other, _) = key(3);
        assert!(matches!(
            verify_proof(
                &proof,
                ChannelBindingRole::Client,
                None,
                &exporter,
                &[crypto::fingerprint(&other)]
            ),
            Err(ChannelBindingError::KeyNotPinned)
        ));
    }

    #[test]
    fn a_kem_key_cannot_prove() {
        let (public, private) = key(4);
        let exporter = [2u8; 32];
        let mut proof = make_proof(
            "d.example",
            ChannelBindingRole::Server,
            &exporter,
            SigningAlgorithm::MlDsa65,
            &public,
            &private,
        )
        .unwrap();
        proof.algorithm = KeyAlgorithm::XWing;
        assert!(matches!(
            verify_proof(
                &proof,
                ChannelBindingRole::Server,
                None,
                &exporter,
                &[crypto::fingerprint(&public)]
            ),
            Err(ChannelBindingError::UnsupportedAlgorithm(_))
        ));
    }
}
