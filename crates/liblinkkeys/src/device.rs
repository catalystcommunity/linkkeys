// LINKKEYS-TRUST-CRITICAL: a change to this file needs a trust approval. See docs/trust-change-control.md.
//! Device enrollment: sign in without a browser.
//!
//! A device makes a key pair and enrolls the public key for one account at the
//! home domain of the account. The private key stays on the device. The home
//! domain signs one enrollment record. After enrollment the device signs short
//! device proofs.
//!
//! This module is the pure half of the design in
//! `docs/device-enrollment-and-attestation.md`: encoding, signing, and
//! verification. It has no database, no network, and no clock. Each check that
//! needs the time takes `now` as a parameter.
//!
//! # The four signed structures
//!
//! | Structure | Signed by | Tag |
//! | --- | --- | --- |
//! | `DeviceEnrollmentRequest` | the new device key | [`ENROLLMENT_REQUEST_TAG`] |
//! | `DeviceEnrollment` | the home domain | [`ENROLLMENT_TAG`] |
//! | `DeviceProof` | the enrolled device key | [`PROOF_TAG`] |
//! | `DeviceEnrollmentStatus` | the home domain | [`ENROLLMENT_STATUS_TAG`] |
//!
//! Each signature covers `CBOR([tag, payload-bytes])`, the same envelope as
//! [`crate::application_keys`]. The payload bytes are the exact deterministic
//! CBOR encoding of the structure. A signature for one structure never
//! verifies as another.
//!
//! # What a device proof shows
//!
//! A device proof shows where a request came from: the device that holds the
//! enrolled key. It does NOT show that the device is still enrolled. The home
//! domain checks its own enrollment table. Another verifier asks the home
//! domain for a signed status ([`verify_enrollment_status`]).
//!
//! A device proof gives no authority by itself (invariant I-6). The
//! enrollment record is a fact, not a permission.
//!
//! # Scope of this version
//!
//! - Enrollment uses a one-time token that an authenticated party makes.
//! - A new device key must be `ml_dsa_65`. An existing `ed25519` key still
//!   signs proofs until the classical sunset, so that the device can re-key.
//!   Other algorithms get [`DeviceError::UnsupportedAlgorithm`]. To add an
//!   algorithm, change [`device_signing_algorithm`] and
//!   [`check_device_public_key`].
//! - No evidence checks. `evidence_verified` is always false.

use crate::claims::{ClaimSigner, DomainKeySet};
use crate::crypto::{self, SigningAlgorithm};
use crate::generated::types::{
    ClaimSignature, DeviceEnrollment, DeviceEnrollmentRequest, DeviceEnrollmentState,
    DeviceEnrollmentStatus, DeviceKeyProtection, DeviceProof, DomainPublicKey, KeyAlgorithm,
    KeyUsage, SignedDeviceEnrollment, SignedDeviceEnrollmentRequest, SignedDeviceEnrollmentStatus,
    SignedDeviceProof,
};
use crate::local_rp::envelope_signature_input;
use sha2::{Digest, Sha256};
use std::fmt;
use time::{Duration, OffsetDateTime};

// ---------------------------------------------------------------------------
// Domain-separation tags
// ---------------------------------------------------------------------------

/// Signature context for the possession signature of a new device key over
/// its enrollment request.
///
/// The `-v1alpha` suffix is an epoch marker, not a version counter. Within an
/// epoch the tag of a structure does not change.
pub const ENROLLMENT_REQUEST_TAG: &str = "linkkeys-device-enrollment-request-v1alpha";

/// Signature context for the home domain signature over an enrollment record.
pub const ENROLLMENT_TAG: &str = "linkkeys-device-enrollment-v1alpha";

/// Signature context for the device signature over a device proof.
pub const PROOF_TAG: &str = "linkkeys-device-proof-v1alpha";

/// Signature context for the home domain signature over an enrollment status.
pub const ENROLLMENT_STATUS_TAG: &str = "linkkeys-device-enrollment-status-v1alpha";

/// The first element of the CBOR array that [`device_operation_challenge`]
/// hashes: the name of the CSIL service.
pub const CHALLENGE_SERVICE: &str = "Device";

/// The default life of a device proof, in seconds.
pub const DEFAULT_PROOF_LIFETIME_SECONDS: i64 = 120;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

/// Why a device structure was refused. The text never contains key material,
/// tokens, or signatures, so it is safe to log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceError {
    /// A CBOR payload did not decode.
    Decode(String),
    /// A structure did not encode.
    Encode(String),
    /// The device key algorithm is not accepted for device keys.
    UnsupportedAlgorithm(String),
    /// The device public key is not a well-formed key of its algorithm.
    MalformedPublicKey,
    /// The private key given to a signing function is not usable, or does not
    /// match the enrolled public key.
    BadPrivateKey,
    /// The device signature (possession or proof) did not verify.
    BadSignature,
    /// A field names a different subject, domain, or device than expected.
    IdentityMismatch { field: &'static str },
    /// The enrollment token does not match the token digest in the request.
    TokenMismatch,
    /// `requested_at` is not within the permitted skew of `now`.
    RequestTimeOutOfWindow,
    /// No signature of a signing key of the home domain verified. The key was
    /// unknown, not a signing key, not valid at the signed time, or the
    /// signature was bad.
    UntrustedRecord,
    /// `device_key_id` is not the fingerprint of the public key.
    DeviceKeyIdMismatch,
    /// The proof is for a different audience.
    AudienceMismatch,
    /// The proof is bound to a different challenge.
    ChallengeMismatch,
    /// `issued_at` is in the future by more than the permitted skew.
    ProofNotYetValid,
    /// `expires_at` is not after `issued_at`.
    BadProofWindow,
    /// The proof life is longer than the permitted maximum.
    ProofLifetimeTooLong,
    /// The proof has expired.
    ProofExpired,
    /// The state and `revoked_at` of a status do not agree.
    InconsistentStatus,
}

impl fmt::Display for DeviceError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use DeviceError::*;
        match self {
            Decode(e) => write!(f, "could not decode device payload: {e}"),
            Encode(e) => write!(f, "could not encode device payload: {e}"),
            UnsupportedAlgorithm(a) => {
                write!(
                    f,
                    "device key algorithm {a} is not supported; use ml_dsa_65"
                )
            }
            MalformedPublicKey => write!(f, "device public key is not well formed"),
            BadPrivateKey => write!(f, "device private key is not usable for this enrollment"),
            BadSignature => write!(f, "device signature did not verify"),
            IdentityMismatch { field } => write!(f, "device structure has a different {field}"),
            TokenMismatch => write!(f, "enrollment token does not match the request"),
            RequestTimeOutOfWindow => {
                write!(f, "enrollment request time is outside the permitted window")
            }
            UntrustedRecord => write!(f, "no valid home domain signature"),
            DeviceKeyIdMismatch => write!(f, "device_key_id is not the key fingerprint"),
            AudienceMismatch => write!(f, "device proof is for a different audience"),
            ChallengeMismatch => write!(f, "device proof is for a different challenge"),
            ProofNotYetValid => write!(f, "device proof is issued in the future"),
            BadProofWindow => write!(f, "device proof expires before it is issued"),
            ProofLifetimeTooLong => write!(f, "device proof life is too long"),
            ProofExpired => write!(f, "device proof has expired"),
            InconsistentStatus => write!(f, "enrollment status state and revoked_at disagree"),
        }
    }
}

impl std::error::Error for DeviceError {}

// ---------------------------------------------------------------------------
// Derivations
// ---------------------------------------------------------------------------

/// The identifier of a device key: the key fingerprint, the same fingerprint
/// as every other key in LinkKeys. The algorithm is a parameter so that a
/// later algorithm can define its own key encoding. Today the result does not
/// depend on it.
pub fn device_key_id(_algorithm: KeyAlgorithm, public_key: &[u8]) -> String {
    crypto::fingerprint(public_key)
}

/// SHA-256 of the enrollment token text. The home domain stores only this
/// digest, and the enrollment request carries it.
pub fn token_digest(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

/// The challenge of an operation of the `Device` service: SHA-256 of the
/// deterministic CBOR encoding of `["Device", op, body]`, where `body` is a
/// byte string.
pub fn device_operation_challenge(op: &str, body: &[u8]) -> [u8; 32] {
    let tuple = (CHALLENGE_SERVICE, op, serde_bytes::Bytes::new(body));
    let mut out = Vec::new();
    ciborium::ser::into_writer(&tuple, &mut out)
        .expect("CBOR serialization of a device challenge cannot fail");
    Sha256::digest(&out).into()
}

/// Bytes the possession signature over an enrollment request covers.
pub fn enrollment_request_signature_input(request_bytes: &[u8]) -> Vec<u8> {
    envelope_signature_input(ENROLLMENT_REQUEST_TAG, request_bytes)
}

/// Bytes a home domain signature over an enrollment record covers.
pub fn enrollment_signature_input(enrollment_bytes: &[u8]) -> Vec<u8> {
    envelope_signature_input(ENROLLMENT_TAG, enrollment_bytes)
}

/// Bytes the device signature over a device proof covers.
pub fn proof_signature_input(proof_bytes: &[u8]) -> Vec<u8> {
    envelope_signature_input(PROOF_TAG, proof_bytes)
}

/// Bytes a home domain signature over an enrollment status covers.
pub fn enrollment_status_signature_input(status_bytes: &[u8]) -> Vec<u8> {
    envelope_signature_input(ENROLLMENT_STATUS_TAG, status_bytes)
}

// ---------------------------------------------------------------------------
// Device key rules
// ---------------------------------------------------------------------------

/// The signing algorithm for a device key algorithm. A new enrollment is
/// always ML-DSA-65 ([`check_new_device_algorithm`]). An `ed25519` device key
/// enrolled before the post-quantum migration still verifies until the
/// classical sunset, so the device can sign its own re-enrollment (D14). To
/// add P-256 for hardware keys, add the variant here and in
/// [`check_device_public_key`].
pub fn device_signing_algorithm(algorithm: KeyAlgorithm) -> Result<SigningAlgorithm, DeviceError> {
    match algorithm {
        KeyAlgorithm::MlDsa65 => Ok(SigningAlgorithm::MlDsa65),
        KeyAlgorithm::Ed25519 => Ok(SigningAlgorithm::Ed25519),
        KeyAlgorithm::X25519 | KeyAlgorithm::XWing => Err(DeviceError::UnsupportedAlgorithm(
            algorithm.as_str().to_string(),
        )),
    }
}

/// Refuse a classical algorithm for a NEW device key.
pub fn check_new_device_algorithm(algorithm: KeyAlgorithm) -> Result<(), DeviceError> {
    if algorithm == crypto::CURRENT_SIGNING_ALGORITHM.key_algorithm() {
        Ok(())
    } else {
        Err(DeviceError::UnsupportedAlgorithm(
            algorithm.as_str().to_string(),
        ))
    }
}

/// Check that `public_key` is a well-formed key of `algorithm`. An ML-DSA-65
/// key must have its fixed length and decode. An Ed25519 key must be 32 bytes,
/// decode to a curve point, and not have small order.
pub fn check_device_public_key(
    algorithm: KeyAlgorithm,
    public_key: &[u8],
) -> Result<(), DeviceError> {
    match device_signing_algorithm(algorithm)? {
        SigningAlgorithm::MlDsa65 => {
            if public_key.len() != crypto::ML_DSA_65_PUBLIC_KEY_LEN {
                return Err(DeviceError::MalformedPublicKey);
            }
            Ok(())
        }
        SigningAlgorithm::Ed25519 => {
            let bytes: &[u8; 32] = public_key
                .try_into()
                .map_err(|_| DeviceError::MalformedPublicKey)?;
            let key = ed25519_dalek::VerifyingKey::from_bytes(bytes)
                .map_err(|_| DeviceError::MalformedPublicKey)?;
            if key.is_weak() {
                return Err(DeviceError::MalformedPublicKey);
            }
            Ok(())
        }
    }
}

/// The public key that belongs to `private_key`, for `algorithm`.
fn public_key_of(algorithm: SigningAlgorithm, private_key: &[u8]) -> Result<Vec<u8>, DeviceError> {
    crypto::signing_public_key(algorithm, private_key).map_err(|_| DeviceError::BadPrivateKey)
}

fn device_sign(
    algorithm: KeyAlgorithm,
    public_key: &[u8],
    private_key: &[u8],
    message: &[u8],
) -> Result<Vec<u8>, DeviceError> {
    let alg = device_signing_algorithm(algorithm)?;
    if public_key_of(alg, private_key)? != public_key {
        return Err(DeviceError::BadPrivateKey);
    }
    crypto::sign_with_algorithm(alg, message, private_key).map_err(|_| DeviceError::BadPrivateKey)
}

fn device_verify(
    algorithm: KeyAlgorithm,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), DeviceError> {
    let alg = device_signing_algorithm(algorithm)?;
    crypto::verify_with_algorithm(alg, message, signature, public_key)
        .map_err(|_| DeviceError::BadSignature)
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

// ---------------------------------------------------------------------------
// Home domain signatures
// ---------------------------------------------------------------------------

/// True when `key` was a usable signing key at `at`: a signing key, and past
/// neither its revocation nor its expiry. A signature made while the key was
/// good keeps its meaning later (invariant I-7). `at` is signed, so the check
/// is tamper-evident. This is the rule of the claims module.
fn domain_key_valid_at(key: &DomainPublicKey, at: OffsetDateTime) -> bool {
    if key.key_usage != KeyUsage::Sign {
        return false;
    }
    if key.revoked_at.is_some_and(|r| at >= r) {
        return false;
    }
    at < key.expires_at
}

fn sign_as_domain(
    message: &[u8],
    signers: &[ClaimSigner<'_>],
) -> Result<Vec<ClaimSignature>, DeviceError> {
    let mut signatures = Vec::with_capacity(signers.len());
    for signer in signers {
        let signature =
            crypto::sign_with_algorithm(signer.algorithm, message, signer.private_key_bytes)
                .map_err(|e| DeviceError::Encode(e.to_string()))?;
        signatures.push(ClaimSignature {
            domain: signer.domain.to_string(),
            signed_by_key_id: signer.key_id.to_string(),
            signature,
        });
    }
    Ok(signatures)
}

/// At least one signature in `signatures` must be by a signing key of
/// `home.domain` that was valid at `at`, over `message`.
fn verify_domain_signatures(
    signatures: &[ClaimSignature],
    home: &DomainKeySet,
    message: &[u8],
    at: OffsetDateTime,
) -> Result<(), DeviceError> {
    for sig in signatures {
        if sig.domain != home.domain {
            continue;
        }
        let Some(key) = home.keys.iter().find(|k| k.key_id == sig.signed_by_key_id) else {
            continue;
        };
        if !domain_key_valid_at(key, at) {
            continue;
        }
        if crypto::resolve_and_verify(&key.algorithm, message, &sig.signature, &key.public_key)
            .is_ok()
        {
            return Ok(());
        }
    }
    Err(DeviceError::UntrustedRecord)
}

// ---------------------------------------------------------------------------
// Enrollment request
// ---------------------------------------------------------------------------

/// Device side: sign an enrollment request with the new device key. The
/// signature proves that the device holds the private key.
pub fn sign_enrollment_request(
    request: &DeviceEnrollmentRequest,
    private_key: &[u8],
) -> Result<SignedDeviceEnrollmentRequest, DeviceError> {
    check_new_device_algorithm(request.algorithm)?;
    check_device_public_key(request.algorithm, &request.public_key)?;
    let bytes = crate::generated::encode_device_enrollment_request(request)
        .map_err(|e| DeviceError::Encode(e.to_string()))?;
    let signature = device_sign(
        request.algorithm,
        &request.public_key,
        private_key,
        &enrollment_request_signature_input(&bytes),
    )?;
    Ok(SignedDeviceEnrollmentRequest {
        request: bytes,
        signature,
    })
}

/// An enrollment request that passed [`verify_enrollment_request`]. Only that
/// function makes one. It is the only input that [`sign_device_enrollment`]
/// accepts, so the home domain cannot sign a record for a key that did not
/// prove possession.
#[derive(Debug, Clone)]
pub struct VerifiedEnrollmentRequest {
    request: DeviceEnrollmentRequest,
    device_key_id: String,
}

impl VerifiedEnrollmentRequest {
    pub fn subject_domain(&self) -> &str {
        &self.request.subject_domain
    }
    pub fn algorithm(&self) -> KeyAlgorithm {
        self.request.algorithm
    }
    pub fn public_key(&self) -> &[u8] {
        &self.request.public_key
    }
    pub fn protection(&self) -> DeviceKeyProtection {
        self.request.protection
    }
    pub fn device_key_id(&self) -> &str {
        &self.device_key_id
    }
    pub fn requested_at(&self) -> OffsetDateTime {
        self.request.requested_at
    }
}

/// Home domain side: verify an enrollment request.
///
/// Checks: the algorithm is supported, the public key is well formed, the
/// possession signature is by that key under [`ENROLLMENT_REQUEST_TAG`],
/// `subject_domain` is `expected_domain`, `token_digest` is SHA-256 of
/// `token` (constant-time compare), and `requested_at` is within
/// `skew_seconds` of `now`.
///
/// The caller must still check that the token is current and not used, and
/// mark it used.
pub fn verify_enrollment_request(
    signed: &SignedDeviceEnrollmentRequest,
    expected_domain: &str,
    token: &str,
    now: OffsetDateTime,
    skew_seconds: i64,
) -> Result<VerifiedEnrollmentRequest, DeviceError> {
    let request = crate::generated::decode_device_enrollment_request(&signed.request)
        .map_err(|e| DeviceError::Decode(e.to_string()))?;
    check_new_device_algorithm(request.algorithm)?;
    check_device_public_key(request.algorithm, &request.public_key)?;
    device_verify(
        request.algorithm,
        &request.public_key,
        &enrollment_request_signature_input(&signed.request),
        &signed.signature,
    )?;
    if request.subject_domain != expected_domain {
        return Err(DeviceError::IdentityMismatch {
            field: "subject_domain",
        });
    }
    if !constant_time_eq(&request.token_digest, &token_digest(token)) {
        return Err(DeviceError::TokenMismatch);
    }
    let skew = Duration::seconds(skew_seconds);
    if request.requested_at > now + skew || request.requested_at < now - skew {
        return Err(DeviceError::RequestTimeOutOfWindow);
    }
    let device_key_id = device_key_id(request.algorithm, &request.public_key);
    Ok(VerifiedEnrollmentRequest {
        request,
        device_key_id,
    })
}

// ---------------------------------------------------------------------------
// Enrollment record
// ---------------------------------------------------------------------------

/// Home domain side: sign the enrollment record for a verified request.
///
/// `subject_domain` must be the domain of the request. `evidence_verified` is
/// false: this version checks no evidence. The server stores the returned
/// bytes and serves them verbatim.
pub fn sign_device_enrollment(
    verified: &VerifiedEnrollmentRequest,
    subject_user_id: &str,
    subject_domain: &str,
    enrolled_at: OffsetDateTime,
    signers: &[ClaimSigner<'_>],
) -> Result<SignedDeviceEnrollment, DeviceError> {
    if subject_domain != verified.subject_domain() {
        return Err(DeviceError::IdentityMismatch {
            field: "subject_domain",
        });
    }
    let enrollment = DeviceEnrollment {
        subject_user_id: subject_user_id.to_string(),
        subject_domain: subject_domain.to_string(),
        device_key_id: verified.device_key_id.clone(),
        algorithm: verified.algorithm(),
        public_key: verified.public_key().to_vec(),
        protection: verified.protection(),
        evidence_verified: false,
        enrolled_at,
    };
    let bytes = crate::generated::encode_device_enrollment(&enrollment)
        .map_err(|e| DeviceError::Encode(e.to_string()))?;
    let signatures = sign_as_domain(&enrollment_signature_input(&bytes), signers)?;
    Ok(SignedDeviceEnrollment {
        enrollment: bytes,
        signatures,
    })
}

/// An enrollment record that passed [`verify_device_enrollment`]. Only that
/// function makes one.
#[derive(Debug, Clone)]
pub struct VerifiedDeviceEnrollment {
    enrollment: DeviceEnrollment,
}

impl VerifiedDeviceEnrollment {
    pub fn subject_user_id(&self) -> &str {
        &self.enrollment.subject_user_id
    }
    pub fn subject_domain(&self) -> &str {
        &self.enrollment.subject_domain
    }
    pub fn device_key_id(&self) -> &str {
        &self.enrollment.device_key_id
    }
    pub fn algorithm(&self) -> KeyAlgorithm {
        self.enrollment.algorithm
    }
    pub fn public_key(&self) -> &[u8] {
        &self.enrollment.public_key
    }
    pub fn protection(&self) -> DeviceKeyProtection {
        self.enrollment.protection
    }
    pub fn evidence_verified(&self) -> bool {
        self.enrollment.evidence_verified
    }
    pub fn enrolled_at(&self) -> OffsetDateTime {
        self.enrollment.enrolled_at
    }
}

/// Verify an enrollment record against the keys of the home domain.
///
/// Checks: `subject_domain` is `home_domain_keys.domain`; the algorithm is
/// supported and the public key is well formed; `device_key_id` is the
/// fingerprint of the public key; at least one signature under
/// [`ENROLLMENT_TAG`] is by a signing key of the home domain that was valid at
/// `enrolled_at`. The record has no expiry.
pub fn verify_device_enrollment(
    signed: &SignedDeviceEnrollment,
    home_domain_keys: &DomainKeySet,
) -> Result<VerifiedDeviceEnrollment, DeviceError> {
    let enrollment = crate::generated::decode_device_enrollment(&signed.enrollment)
        .map_err(|e| DeviceError::Decode(e.to_string()))?;
    if enrollment.subject_domain != home_domain_keys.domain {
        return Err(DeviceError::IdentityMismatch {
            field: "subject_domain",
        });
    }
    check_device_public_key(enrollment.algorithm, &enrollment.public_key)?;
    if enrollment.device_key_id != device_key_id(enrollment.algorithm, &enrollment.public_key) {
        return Err(DeviceError::DeviceKeyIdMismatch);
    }
    verify_domain_signatures(
        &signed.signatures,
        home_domain_keys,
        &enrollment_signature_input(&signed.enrollment),
        enrollment.enrolled_at,
    )?;
    Ok(VerifiedDeviceEnrollment { enrollment })
}

// ---------------------------------------------------------------------------
// Device proof
// ---------------------------------------------------------------------------

/// Device side: sign a device proof and attach the enrollment record.
///
/// Refuses when the proof names a different subject or device than the
/// record, or when `private_key` is not the key of the record. It does not
/// verify the home domain signatures on the record.
pub fn sign_device_proof(
    proof: &DeviceProof,
    enrollment: SignedDeviceEnrollment,
    private_key: &[u8],
) -> Result<SignedDeviceProof, DeviceError> {
    let record = crate::generated::decode_device_enrollment(&enrollment.enrollment)
        .map_err(|e| DeviceError::Decode(e.to_string()))?;
    check_proof_matches_enrollment(proof, &record)?;
    let bytes = crate::generated::encode_device_proof(proof)
        .map_err(|e| DeviceError::Encode(e.to_string()))?;
    let signature = device_sign(
        record.algorithm,
        &record.public_key,
        private_key,
        &proof_signature_input(&bytes),
    )?;
    Ok(SignedDeviceProof {
        proof: bytes,
        signature,
        enrollment,
    })
}

fn check_proof_matches_enrollment(
    proof: &DeviceProof,
    enrollment: &DeviceEnrollment,
) -> Result<(), DeviceError> {
    if proof.subject_user_id != enrollment.subject_user_id {
        return Err(DeviceError::IdentityMismatch {
            field: "subject_user_id",
        });
    }
    if proof.subject_domain != enrollment.subject_domain {
        return Err(DeviceError::IdentityMismatch {
            field: "subject_domain",
        });
    }
    if proof.device_key_id != enrollment.device_key_id {
        return Err(DeviceError::IdentityMismatch {
            field: "device_key_id",
        });
    }
    Ok(())
}

/// A device proof that passed [`verify_device_proof`]. Only that function
/// makes one.
///
/// It shows that the enrolled device signed this request. It does not show
/// that the device is still enrolled, and it gives no authority by itself.
#[derive(Debug, Clone)]
pub struct VerifiedDeviceProof {
    enrollment: VerifiedDeviceEnrollment,
    proof: DeviceProof,
    proof_digest: [u8; 32],
}

impl VerifiedDeviceProof {
    /// The verified enrollment record that the proof carried.
    pub fn enrollment(&self) -> &VerifiedDeviceEnrollment {
        &self.enrollment
    }
    pub fn subject_user_id(&self) -> &str {
        &self.proof.subject_user_id
    }
    pub fn subject_domain(&self) -> &str {
        &self.proof.subject_domain
    }
    pub fn device_key_id(&self) -> &str {
        &self.proof.device_key_id
    }
    pub fn algorithm(&self) -> KeyAlgorithm {
        self.enrollment.algorithm()
    }
    pub fn public_key(&self) -> &[u8] {
        self.enrollment.public_key()
    }
    pub fn protection(&self) -> DeviceKeyProtection {
        self.enrollment.protection()
    }
    pub fn issued_at(&self) -> OffsetDateTime {
        self.proof.issued_at
    }
    pub fn expires_at(&self) -> OffsetDateTime {
        self.proof.expires_at
    }
    /// SHA-256 of the signed proof bytes. A verifier records it until
    /// [`Self::expires_at`] and refuses the same proof a second time.
    pub fn proof_digest(&self) -> [u8; 32] {
        self.proof_digest
    }
}

/// Verify a device proof.
///
/// Checks: the attached enrollment record verifies against
/// `home_domain_keys`; the subject and `device_key_id` of the proof are the
/// ones of the record; the signature is by the enrolled key under
/// [`PROOF_TAG`]; `audience` is `expected_audience`; `challenge` is
/// `expected_challenge` (constant-time compare); `issued_at` is not later than
/// `now + skew_seconds`; `expires_at` is after `issued_at`; the life is not
/// more than `max_lifetime_seconds`; and `now` is before `expires_at`.
///
/// The caller must still check that the device is enrolled now, and refuse a
/// replay (see [`VerifiedDeviceProof::proof_digest`]).
pub fn verify_device_proof(
    signed: &SignedDeviceProof,
    home_domain_keys: &DomainKeySet,
    expected_audience: &str,
    expected_challenge: &[u8],
    now: OffsetDateTime,
    skew_seconds: i64,
    max_lifetime_seconds: i64,
) -> Result<VerifiedDeviceProof, DeviceError> {
    let enrollment = verify_device_enrollment(&signed.enrollment, home_domain_keys)?;
    let proof = crate::generated::decode_device_proof(&signed.proof)
        .map_err(|e| DeviceError::Decode(e.to_string()))?;
    check_proof_matches_enrollment(&proof, &enrollment.enrollment)?;
    device_verify(
        enrollment.algorithm(),
        enrollment.public_key(),
        &proof_signature_input(&signed.proof),
        &signed.signature,
    )?;
    if proof.audience != expected_audience {
        return Err(DeviceError::AudienceMismatch);
    }
    if !constant_time_eq(&proof.challenge, expected_challenge) {
        return Err(DeviceError::ChallengeMismatch);
    }
    if proof.issued_at > now + Duration::seconds(skew_seconds) {
        return Err(DeviceError::ProofNotYetValid);
    }
    if proof.expires_at <= proof.issued_at {
        return Err(DeviceError::BadProofWindow);
    }
    if proof.expires_at - proof.issued_at > Duration::seconds(max_lifetime_seconds) {
        return Err(DeviceError::ProofLifetimeTooLong);
    }
    if now >= proof.expires_at {
        return Err(DeviceError::ProofExpired);
    }
    let proof_digest = Sha256::digest(&signed.proof).into();
    Ok(VerifiedDeviceProof {
        enrollment,
        proof,
        proof_digest,
    })
}

// ---------------------------------------------------------------------------
// Enrollment status
// ---------------------------------------------------------------------------

/// `revoked` needs `revoked_at`. `enrolled` and `unknown` have none.
fn check_status_consistent(status: &DeviceEnrollmentStatus) -> Result<(), DeviceError> {
    let consistent = match status.state {
        DeviceEnrollmentState::Revoked => status.revoked_at.is_some(),
        DeviceEnrollmentState::Enrolled | DeviceEnrollmentState::Unknown => {
            status.revoked_at.is_none()
        }
    };
    if consistent {
        Ok(())
    } else {
        Err(DeviceError::InconsistentStatus)
    }
}

/// Home domain side: sign an enrollment status. Refuses a status whose state
/// and `revoked_at` disagree.
pub fn sign_enrollment_status(
    status: &DeviceEnrollmentStatus,
    signers: &[ClaimSigner<'_>],
) -> Result<SignedDeviceEnrollmentStatus, DeviceError> {
    check_status_consistent(status)?;
    let bytes = crate::generated::encode_device_enrollment_status(status)
        .map_err(|e| DeviceError::Encode(e.to_string()))?;
    let signatures = sign_as_domain(&enrollment_status_signature_input(&bytes), signers)?;
    Ok(SignedDeviceEnrollmentStatus {
        status: bytes,
        signatures,
    })
}

/// An enrollment status that passed [`verify_enrollment_status`]. Only that
/// function makes one.
#[derive(Debug, Clone)]
pub struct VerifiedEnrollmentStatus {
    status: DeviceEnrollmentStatus,
}

impl VerifiedEnrollmentStatus {
    pub fn subject_user_id(&self) -> &str {
        &self.status.subject_user_id
    }
    pub fn subject_domain(&self) -> &str {
        &self.status.subject_domain
    }
    pub fn device_key_id(&self) -> &str {
        &self.status.device_key_id
    }
    pub fn state(&self) -> DeviceEnrollmentState {
        self.status.state
    }
    pub fn revoked_at(&self) -> Option<OffsetDateTime> {
        self.status.revoked_at
    }
    pub fn checked_at(&self) -> OffsetDateTime {
        self.status.checked_at
    }
}

/// Verify a signed enrollment status from the home domain.
///
/// Checks: `subject_domain` is `home_domain_keys.domain`; the subject and
/// device are the expected ones; state and `revoked_at` agree; at least one
/// signature under [`ENROLLMENT_STATUS_TAG`] is by a signing key of the home
/// domain that was valid at `checked_at`.
///
/// How old `checked_at` may be is the decision of the caller.
pub fn verify_enrollment_status(
    signed: &SignedDeviceEnrollmentStatus,
    home_domain_keys: &DomainKeySet,
    expected_subject_user_id: &str,
    expected_device_key_id: &str,
) -> Result<VerifiedEnrollmentStatus, DeviceError> {
    let status = crate::generated::decode_device_enrollment_status(&signed.status)
        .map_err(|e| DeviceError::Decode(e.to_string()))?;
    if status.subject_domain != home_domain_keys.domain {
        return Err(DeviceError::IdentityMismatch {
            field: "subject_domain",
        });
    }
    if status.subject_user_id != expected_subject_user_id {
        return Err(DeviceError::IdentityMismatch {
            field: "subject_user_id",
        });
    }
    if status.device_key_id != expected_device_key_id {
        return Err(DeviceError::IdentityMismatch {
            field: "device_key_id",
        });
    }
    check_status_consistent(&status)?;
    verify_domain_signatures(
        &signed.signatures,
        home_domain_keys,
        &enrollment_status_signature_input(&signed.status),
        status.checked_at,
    )?;
    Ok(VerifiedEnrollmentStatus { status })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::timestamp::parse_rfc3339;

    const DOMAIN: &str = "home.example";
    const USER: &str = "018f0000-0000-7000-8000-000000000001";
    const TOKEN: &str = "enroll-token-1";
    const AUDIENCE: &str = "home.example";
    const SKEW: i64 = 300;

    const DEVICE_SEED: [u8; 32] = [0x31; 32];
    const OTHER_DEVICE_SEED: [u8; 32] = [0x32; 32];
    const DOMAIN_SEED: [u8; 32] = [0x41; 32];
    const OTHER_DOMAIN_SEED: [u8; 32] = [0x42; 32];
    const DOMAIN_KEY_ID: &str = "domain-key-1";

    fn t(s: &str) -> OffsetDateTime {
        parse_rfc3339(s).unwrap()
    }

    fn now() -> OffsetDateTime {
        t("2026-12-01T12:00:00Z")
    }

    fn public_of(seed: &[u8; 32]) -> Vec<u8> {
        crypto::keypair_from_seed(SigningAlgorithm::MlDsa65, seed).0
    }

    fn domain_key(seed: &[u8; 32], key_id: &str) -> DomainPublicKey {
        let public_key = public_of(seed);
        DomainPublicKey {
            key_id: key_id.to_string(),
            fingerprint: crypto::fingerprint(&public_key),
            public_key,
            algorithm: KeyAlgorithm::MlDsa65,
            key_usage: KeyUsage::Sign,
            created_at: t("2026-01-01T00:00:00Z"),
            expires_at: t("2027-01-01T00:00:00Z"),
            revoked_at: None,
            signed_by_key_id: None,
            key_signature: None,
        }
    }

    fn home_keys() -> DomainKeySet {
        DomainKeySet {
            domain: DOMAIN.to_string(),
            keys: vec![domain_key(&DOMAIN_SEED, DOMAIN_KEY_ID)],
        }
    }

    fn signer(seed: &[u8; 32]) -> ClaimSigner<'_> {
        ClaimSigner {
            domain: DOMAIN,
            key_id: DOMAIN_KEY_ID,
            algorithm: SigningAlgorithm::MlDsa65,
            private_key_bytes: seed,
        }
    }

    fn request() -> DeviceEnrollmentRequest {
        DeviceEnrollmentRequest {
            subject_domain: DOMAIN.to_string(),
            algorithm: KeyAlgorithm::MlDsa65,
            public_key: public_of(&DEVICE_SEED),
            protection: DeviceKeyProtection::Software,
            token_digest: token_digest(TOKEN).to_vec(),
            requested_at: now(),
        }
    }

    /// Sign `bytes` under `tag` with an ML-DSA-65 seed. Tests use it to make
    /// signatures that the module functions refuse to make.
    fn raw_sign(tag: &str, bytes: &[u8], seed: &[u8; 32]) -> Vec<u8> {
        crypto::sign_with_algorithm(
            SigningAlgorithm::MlDsa65,
            &envelope_signature_input(tag, bytes),
            seed,
        )
        .unwrap()
    }

    fn verified_request() -> VerifiedEnrollmentRequest {
        let signed = sign_enrollment_request(&request(), &DEVICE_SEED).unwrap();
        verify_enrollment_request(&signed, DOMAIN, TOKEN, now(), SKEW).unwrap()
    }

    fn enrolled_at() -> OffsetDateTime {
        t("2026-12-01T12:00:05Z")
    }

    fn signed_enrollment() -> SignedDeviceEnrollment {
        sign_device_enrollment(
            &verified_request(),
            USER,
            DOMAIN,
            enrolled_at(),
            &[signer(&DOMAIN_SEED)],
        )
        .unwrap()
    }

    fn enrollment_record() -> DeviceEnrollment {
        crate::generated::decode_device_enrollment(&signed_enrollment().enrollment).unwrap()
    }

    /// Encode and sign an enrollment record as the domain, with no checks.
    fn raw_enrollment(
        record: &DeviceEnrollment,
        tag: &str,
        seed: &[u8; 32],
    ) -> SignedDeviceEnrollment {
        let bytes = crate::generated::encode_device_enrollment(record).unwrap();
        SignedDeviceEnrollment {
            signatures: vec![ClaimSignature {
                domain: DOMAIN.to_string(),
                signed_by_key_id: DOMAIN_KEY_ID.to_string(),
                signature: raw_sign(tag, &bytes, seed),
            }],
            enrollment: bytes,
        }
    }

    fn challenge() -> [u8; 32] {
        device_operation_challenge("authorize", b"signed-request")
    }

    fn proof() -> DeviceProof {
        DeviceProof {
            subject_user_id: USER.to_string(),
            subject_domain: DOMAIN.to_string(),
            device_key_id: device_key_id(KeyAlgorithm::MlDsa65, &public_of(&DEVICE_SEED)),
            audience: AUDIENCE.to_string(),
            challenge: challenge().to_vec(),
            issued_at: now(),
            expires_at: now() + Duration::seconds(DEFAULT_PROOF_LIFETIME_SECONDS),
        }
    }

    fn verify_proof(signed: &SignedDeviceProof) -> Result<VerifiedDeviceProof, DeviceError> {
        verify_device_proof(
            signed,
            &home_keys(),
            AUDIENCE,
            &challenge(),
            now() + Duration::seconds(10),
            SKEW,
            DEFAULT_PROOF_LIFETIME_SECONDS,
        )
    }

    /// Sign a proof with the device seed, with no checks against the record.
    fn raw_proof(proof: &DeviceProof, tag: &str, seed: &[u8; 32]) -> SignedDeviceProof {
        let bytes = crate::generated::encode_device_proof(proof).unwrap();
        SignedDeviceProof {
            signature: raw_sign(tag, &bytes, seed),
            proof: bytes,
            enrollment: signed_enrollment(),
        }
    }

    fn status(state: DeviceEnrollmentState) -> DeviceEnrollmentStatus {
        DeviceEnrollmentStatus {
            subject_user_id: USER.to_string(),
            subject_domain: DOMAIN.to_string(),
            device_key_id: device_key_id(KeyAlgorithm::MlDsa65, &public_of(&DEVICE_SEED)),
            state,
            revoked_at: match state {
                DeviceEnrollmentState::Revoked => Some(t("2026-12-02T00:00:00Z")),
                _ => None,
            },
            checked_at: t("2026-12-03T00:00:00Z"),
        }
    }

    fn device_id() -> String {
        device_key_id(KeyAlgorithm::MlDsa65, &public_of(&DEVICE_SEED))
    }

    // --- derivations ---

    #[test]
    fn device_key_id_is_the_key_fingerprint() {
        let pk = public_of(&DEVICE_SEED);
        assert_eq!(
            device_key_id(KeyAlgorithm::MlDsa65, &pk),
            crypto::fingerprint(&pk)
        );
    }

    #[test]
    fn token_digest_is_sha256_of_the_text() {
        let expected: [u8; 32] = Sha256::digest(b"abc").into();
        assert_eq!(token_digest("abc"), expected);
    }

    #[test]
    fn challenge_is_sha256_of_the_cbor_array() {
        // ["Device", "op", h'0102']
        let cbor = [
            0x83, 0x66, b'D', b'e', b'v', b'i', b'c', b'e', 0x62, b'o', b'p', 0x42, 0x01, 0x02,
        ];
        let expected: [u8; 32] = Sha256::digest(cbor).into();
        assert_eq!(device_operation_challenge("op", &[1, 2]), expected);
        assert_ne!(
            device_operation_challenge("op", &[1, 2]),
            device_operation_challenge("op2", &[1, 2])
        );
        assert_ne!(
            device_operation_challenge("op", &[1, 2]),
            device_operation_challenge("op", &[1, 3])
        );
    }

    // --- enrollment request ---

    #[test]
    fn request_round_trip() {
        let v = verified_request();
        assert_eq!(v.subject_domain(), DOMAIN);
        assert_eq!(v.algorithm(), KeyAlgorithm::MlDsa65);
        assert_eq!(v.public_key(), public_of(&DEVICE_SEED).as_slice());
        assert_eq!(v.protection(), DeviceKeyProtection::Software);
        assert_eq!(v.device_key_id(), device_id());
        assert_eq!(v.requested_at(), now());
    }

    #[test]
    fn request_for_wrong_domain_is_refused() {
        let signed = sign_enrollment_request(&request(), &DEVICE_SEED).unwrap();
        assert_eq!(
            verify_enrollment_request(&signed, "other.example", TOKEN, now(), SKEW).unwrap_err(),
            DeviceError::IdentityMismatch {
                field: "subject_domain"
            }
        );
    }

    #[test]
    fn request_with_wrong_token_is_refused() {
        let signed = sign_enrollment_request(&request(), &DEVICE_SEED).unwrap();
        assert_eq!(
            verify_enrollment_request(&signed, DOMAIN, "enroll-token-2", now(), SKEW).unwrap_err(),
            DeviceError::TokenMismatch
        );
    }

    #[test]
    fn stale_request_is_refused() {
        let signed = sign_enrollment_request(&request(), &DEVICE_SEED).unwrap();
        let later = now() + Duration::seconds(SKEW + 1);
        assert_eq!(
            verify_enrollment_request(&signed, DOMAIN, TOKEN, later, SKEW).unwrap_err(),
            DeviceError::RequestTimeOutOfWindow
        );
        // The edge of the window is accepted.
        let edge = now() + Duration::seconds(SKEW);
        assert!(verify_enrollment_request(&signed, DOMAIN, TOKEN, edge, SKEW).is_ok());
    }

    #[test]
    fn future_request_is_refused() {
        let signed = sign_enrollment_request(&request(), &DEVICE_SEED).unwrap();
        let earlier = now() - Duration::seconds(SKEW + 1);
        assert_eq!(
            verify_enrollment_request(&signed, DOMAIN, TOKEN, earlier, SKEW).unwrap_err(),
            DeviceError::RequestTimeOutOfWindow
        );
    }

    #[test]
    fn unsupported_algorithm_is_refused() {
        let mut req = request();
        req.algorithm = KeyAlgorithm::XWing;
        assert_eq!(
            sign_enrollment_request(&req, &DEVICE_SEED).unwrap_err(),
            DeviceError::UnsupportedAlgorithm(KeyAlgorithm::XWing.as_str().to_string())
        );
        // A request that claims x-wing but carries an ML-DSA-65 signature.
        let bytes = crate::generated::encode_device_enrollment_request(&req).unwrap();
        let signed = SignedDeviceEnrollmentRequest {
            signature: raw_sign(ENROLLMENT_REQUEST_TAG, &bytes, &DEVICE_SEED),
            request: bytes,
        };
        assert_eq!(
            verify_enrollment_request(&signed, DOMAIN, TOKEN, now(), SKEW).unwrap_err(),
            DeviceError::UnsupportedAlgorithm(KeyAlgorithm::XWing.as_str().to_string())
        );
    }

    /// A new device key is always ML-DSA-65: an Ed25519 enrollment request
    /// is refused before and after the classical sunset.
    #[test]
    fn a_classical_new_device_key_is_refused() {
        let (pk, sk) = crypto::keypair_from_seed(SigningAlgorithm::Ed25519, &DEVICE_SEED);
        let mut req = request();
        req.algorithm = KeyAlgorithm::Ed25519;
        req.public_key = pk;
        let expected =
            DeviceError::UnsupportedAlgorithm(KeyAlgorithm::Ed25519.as_str().to_string());
        assert_eq!(sign_enrollment_request(&req, &sk).unwrap_err(), expected);
        let bytes = crate::generated::encode_device_enrollment_request(&req).unwrap();
        let signed = SignedDeviceEnrollmentRequest {
            signature: crypto::sign_with_algorithm(
                SigningAlgorithm::Ed25519,
                &envelope_signature_input(ENROLLMENT_REQUEST_TAG, &bytes),
                &sk,
            )
            .unwrap(),
            request: bytes,
        };
        assert_eq!(
            verify_enrollment_request(&signed, DOMAIN, TOKEN, now(), SKEW).unwrap_err(),
            expected
        );
    }

    #[test]
    fn malformed_public_key_is_refused() {
        for bad in [
            vec![0u8; crypto::ML_DSA_65_PUBLIC_KEY_LEN - 1],
            vec![0u8; crypto::ML_DSA_65_PUBLIC_KEY_LEN + 1],
            vec![0u8; 32],
        ] {
            let mut req = request();
            req.public_key = bad;
            let bytes = crate::generated::encode_device_enrollment_request(&req).unwrap();
            let signed = SignedDeviceEnrollmentRequest {
                signature: raw_sign(ENROLLMENT_REQUEST_TAG, &bytes, &DEVICE_SEED),
                request: bytes,
            };
            assert_eq!(
                verify_enrollment_request(&signed, DOMAIN, TOKEN, now(), SKEW).unwrap_err(),
                DeviceError::MalformedPublicKey
            );
            assert_eq!(
                sign_enrollment_request(&req, &DEVICE_SEED).unwrap_err(),
                DeviceError::MalformedPublicKey
            );
        }
    }

    #[test]
    fn possession_signature_by_another_key_is_refused() {
        // Signed by a key that is not the key in the request.
        let bytes = crate::generated::encode_device_enrollment_request(&request()).unwrap();
        let signed = SignedDeviceEnrollmentRequest {
            signature: raw_sign(ENROLLMENT_REQUEST_TAG, &bytes, &OTHER_DEVICE_SEED),
            request: bytes,
        };
        assert_eq!(
            verify_enrollment_request(&signed, DOMAIN, TOKEN, now(), SKEW).unwrap_err(),
            DeviceError::BadSignature
        );
        // The signing function refuses a private key for another public key.
        assert_eq!(
            sign_enrollment_request(&request(), &OTHER_DEVICE_SEED).unwrap_err(),
            DeviceError::BadPrivateKey
        );
    }

    #[test]
    fn request_signed_under_another_tag_is_refused() {
        let bytes = crate::generated::encode_device_enrollment_request(&request()).unwrap();
        for tag in [ENROLLMENT_TAG, PROOF_TAG, ENROLLMENT_STATUS_TAG] {
            let signed = SignedDeviceEnrollmentRequest {
                signature: raw_sign(tag, &bytes, &DEVICE_SEED),
                request: bytes.clone(),
            };
            assert_eq!(
                verify_enrollment_request(&signed, DOMAIN, TOKEN, now(), SKEW).unwrap_err(),
                DeviceError::BadSignature,
                "tag {tag}"
            );
        }
    }

    #[test]
    fn tampered_request_is_refused() {
        let mut signed = sign_enrollment_request(&request(), &DEVICE_SEED).unwrap();
        let mut req = request();
        req.protection = DeviceKeyProtection::Hardware;
        signed.request = crate::generated::encode_device_enrollment_request(&req).unwrap();
        assert_eq!(
            verify_enrollment_request(&signed, DOMAIN, TOKEN, now(), SKEW).unwrap_err(),
            DeviceError::BadSignature
        );
        let mut garbage = sign_enrollment_request(&request(), &DEVICE_SEED).unwrap();
        garbage.request.truncate(3);
        assert!(matches!(
            verify_enrollment_request(&garbage, DOMAIN, TOKEN, now(), SKEW),
            Err(DeviceError::Decode(_))
        ));
    }

    // --- enrollment record ---

    #[test]
    fn enrollment_round_trip() {
        let v = verify_device_enrollment(&signed_enrollment(), &home_keys()).unwrap();
        assert_eq!(v.subject_user_id(), USER);
        assert_eq!(v.subject_domain(), DOMAIN);
        assert_eq!(v.device_key_id(), device_id());
        assert_eq!(v.algorithm(), KeyAlgorithm::MlDsa65);
        assert_eq!(v.public_key(), public_of(&DEVICE_SEED).as_slice());
        assert_eq!(v.protection(), DeviceKeyProtection::Software);
        assert!(!v.evidence_verified());
        assert_eq!(v.enrolled_at(), enrolled_at());
    }

    #[test]
    fn enrollment_for_another_domain_is_not_signed() {
        assert_eq!(
            sign_device_enrollment(
                &verified_request(),
                USER,
                "other.example",
                enrolled_at(),
                &[signer(&DOMAIN_SEED)],
            )
            .unwrap_err(),
            DeviceError::IdentityMismatch {
                field: "subject_domain"
            }
        );
    }

    #[test]
    fn enrollment_signed_by_a_non_domain_key_is_refused() {
        // The key id names the domain key, but another key signed.
        let signed = sign_device_enrollment(
            &verified_request(),
            USER,
            DOMAIN,
            enrolled_at(),
            &[signer(&OTHER_DOMAIN_SEED)],
        )
        .unwrap();
        assert_eq!(
            verify_device_enrollment(&signed, &home_keys()).unwrap_err(),
            DeviceError::UntrustedRecord
        );
        // A key that is not in the key set at all.
        let mut unknown = signed_enrollment();
        unknown.signatures[0].signed_by_key_id = "no-such-key".to_string();
        assert_eq!(
            verify_device_enrollment(&unknown, &home_keys()).unwrap_err(),
            DeviceError::UntrustedRecord
        );
        // A signature that names another domain.
        let mut other = signed_enrollment();
        other.signatures[0].domain = "other.example".to_string();
        assert_eq!(
            verify_device_enrollment(&other, &home_keys()).unwrap_err(),
            DeviceError::UntrustedRecord
        );
        // No signatures.
        let mut none = signed_enrollment();
        none.signatures.clear();
        assert_eq!(
            verify_device_enrollment(&none, &home_keys()).unwrap_err(),
            DeviceError::UntrustedRecord
        );
    }

    #[test]
    fn enrollment_signed_by_an_encryption_key_is_refused() {
        let mut keys = home_keys();
        keys.keys[0].key_usage = KeyUsage::Encrypt;
        assert_eq!(
            verify_device_enrollment(&signed_enrollment(), &keys).unwrap_err(),
            DeviceError::UntrustedRecord
        );
    }

    #[test]
    fn enrollment_signed_by_a_revoked_domain_key_is_refused() {
        let mut keys = home_keys();
        keys.keys[0].revoked_at = Some(enrolled_at());
        assert_eq!(
            verify_device_enrollment(&signed_enrollment(), &keys).unwrap_err(),
            DeviceError::UntrustedRecord
        );
        // Revocation after enrolled_at does not undo the record (I-7).
        keys.keys[0].revoked_at = Some(enrolled_at() + Duration::seconds(1));
        assert!(verify_device_enrollment(&signed_enrollment(), &keys).is_ok());
    }

    #[test]
    fn enrollment_signed_by_an_expired_domain_key_is_refused() {
        let mut keys = home_keys();
        keys.keys[0].expires_at = enrolled_at();
        assert_eq!(
            verify_device_enrollment(&signed_enrollment(), &keys).unwrap_err(),
            DeviceError::UntrustedRecord
        );
        // Expiry after enrolled_at does not undo the record (I-7).
        keys.keys[0].expires_at = enrolled_at() + Duration::seconds(1);
        assert!(verify_device_enrollment(&signed_enrollment(), &keys).is_ok());
    }

    #[test]
    fn enrollment_with_wrong_device_key_id_is_refused() {
        let mut record = enrollment_record();
        record.device_key_id = device_key_id(KeyAlgorithm::MlDsa65, &public_of(&OTHER_DEVICE_SEED));
        let signed = raw_enrollment(&record, ENROLLMENT_TAG, &DOMAIN_SEED);
        assert_eq!(
            verify_device_enrollment(&signed, &home_keys()).unwrap_err(),
            DeviceError::DeviceKeyIdMismatch
        );
    }

    #[test]
    fn enrollment_with_unsupported_algorithm_is_refused() {
        let mut record = enrollment_record();
        record.algorithm = KeyAlgorithm::XWing;
        let signed = raw_enrollment(&record, ENROLLMENT_TAG, &DOMAIN_SEED);
        assert_eq!(
            verify_device_enrollment(&signed, &home_keys()).unwrap_err(),
            DeviceError::UnsupportedAlgorithm(KeyAlgorithm::XWing.as_str().to_string())
        );
    }

    #[test]
    fn enrollment_for_another_home_domain_is_refused() {
        let mut keys = home_keys();
        keys.domain = "other.example".to_string();
        assert_eq!(
            verify_device_enrollment(&signed_enrollment(), &keys).unwrap_err(),
            DeviceError::IdentityMismatch {
                field: "subject_domain"
            }
        );
    }

    #[test]
    fn enrollment_signed_under_another_tag_is_refused() {
        let record = enrollment_record();
        for tag in [ENROLLMENT_REQUEST_TAG, PROOF_TAG, ENROLLMENT_STATUS_TAG] {
            let signed = raw_enrollment(&record, tag, &DOMAIN_SEED);
            assert_eq!(
                verify_device_enrollment(&signed, &home_keys()).unwrap_err(),
                DeviceError::UntrustedRecord,
                "tag {tag}"
            );
        }
    }

    #[test]
    fn tampered_enrollment_is_refused() {
        let mut signed = signed_enrollment();
        let mut record = enrollment_record();
        record.evidence_verified = true;
        signed.enrollment = crate::generated::encode_device_enrollment(&record).unwrap();
        assert_eq!(
            verify_device_enrollment(&signed, &home_keys()).unwrap_err(),
            DeviceError::UntrustedRecord
        );
    }

    // --- device proof ---

    #[test]
    fn proof_round_trip() {
        let signed = sign_device_proof(&proof(), signed_enrollment(), &DEVICE_SEED).unwrap();
        let v = verify_proof(&signed).unwrap();
        assert_eq!(v.subject_user_id(), USER);
        assert_eq!(v.subject_domain(), DOMAIN);
        assert_eq!(v.device_key_id(), device_id());
        assert_eq!(v.algorithm(), KeyAlgorithm::MlDsa65);
        assert_eq!(v.public_key(), public_of(&DEVICE_SEED).as_slice());
        assert_eq!(v.protection(), DeviceKeyProtection::Software);
        assert_eq!(v.issued_at(), now());
        assert_eq!(v.enrollment().enrolled_at(), enrolled_at());
        let expected: [u8; 32] = Sha256::digest(&signed.proof).into();
        assert_eq!(v.proof_digest(), expected);
    }

    #[test]
    fn proof_digest_differs_between_proofs() {
        let a = sign_device_proof(&proof(), signed_enrollment(), &DEVICE_SEED).unwrap();
        let mut p = proof();
        p.issued_at += Duration::seconds(1);
        let b = sign_device_proof(&p, signed_enrollment(), &DEVICE_SEED).unwrap();
        assert_ne!(
            verify_proof(&a).unwrap().proof_digest(),
            verify_proof(&b).unwrap().proof_digest()
        );
    }

    #[test]
    fn proof_by_another_key_is_refused() {
        let signed = raw_proof(&proof(), PROOF_TAG, &OTHER_DEVICE_SEED);
        assert_eq!(
            verify_proof(&signed).unwrap_err(),
            DeviceError::BadSignature
        );
        assert_eq!(
            sign_device_proof(&proof(), signed_enrollment(), &OTHER_DEVICE_SEED).unwrap_err(),
            DeviceError::BadPrivateKey
        );
    }

    #[test]
    fn proof_signed_under_another_tag_is_refused() {
        for tag in [
            ENROLLMENT_REQUEST_TAG,
            ENROLLMENT_TAG,
            ENROLLMENT_STATUS_TAG,
        ] {
            let signed = raw_proof(&proof(), tag, &DEVICE_SEED);
            assert_eq!(
                verify_proof(&signed).unwrap_err(),
                DeviceError::BadSignature,
                "tag {tag}"
            );
        }
    }

    #[test]
    fn proof_for_wrong_audience_is_refused() {
        let mut p = proof();
        p.audience = "other.example".to_string();
        let signed = sign_device_proof(&p, signed_enrollment(), &DEVICE_SEED).unwrap();
        assert_eq!(
            verify_proof(&signed).unwrap_err(),
            DeviceError::AudienceMismatch
        );
    }

    #[test]
    fn proof_for_wrong_challenge_is_refused() {
        let mut p = proof();
        p.challenge = device_operation_challenge("unenroll", b"").to_vec();
        let signed = sign_device_proof(&p, signed_enrollment(), &DEVICE_SEED).unwrap();
        assert_eq!(
            verify_proof(&signed).unwrap_err(),
            DeviceError::ChallengeMismatch
        );
        // A prefix of the right challenge is not the challenge.
        let mut short = proof();
        short.challenge.truncate(16);
        let signed = sign_device_proof(&short, signed_enrollment(), &DEVICE_SEED).unwrap();
        assert_eq!(
            verify_proof(&signed).unwrap_err(),
            DeviceError::ChallengeMismatch
        );
    }

    #[test]
    fn expired_proof_is_refused() {
        let signed = sign_device_proof(&proof(), signed_enrollment(), &DEVICE_SEED).unwrap();
        let at_expiry = proof().expires_at;
        assert_eq!(
            verify_device_proof(
                &signed,
                &home_keys(),
                AUDIENCE,
                &challenge(),
                at_expiry,
                SKEW,
                DEFAULT_PROOF_LIFETIME_SECONDS,
            )
            .unwrap_err(),
            DeviceError::ProofExpired
        );
    }

    #[test]
    fn proof_issued_in_the_future_is_refused() {
        let mut p = proof();
        p.issued_at = now() + Duration::seconds(SKEW + 20);
        p.expires_at = p.issued_at + Duration::seconds(60);
        let signed = sign_device_proof(&p, signed_enrollment(), &DEVICE_SEED).unwrap();
        // verify_proof uses now() + 10 s.
        assert_eq!(
            verify_proof(&signed).unwrap_err(),
            DeviceError::ProofNotYetValid
        );
        // Within the skew it is accepted.
        let mut ok = proof();
        ok.issued_at = now() + Duration::seconds(SKEW);
        ok.expires_at = ok.issued_at + Duration::seconds(60);
        let signed = sign_device_proof(&ok, signed_enrollment(), &DEVICE_SEED).unwrap();
        assert!(verify_proof(&signed).is_ok());
    }

    #[test]
    fn proof_with_too_long_a_life_is_refused() {
        let mut p = proof();
        p.expires_at = p.issued_at + Duration::seconds(DEFAULT_PROOF_LIFETIME_SECONDS + 1);
        let signed = sign_device_proof(&p, signed_enrollment(), &DEVICE_SEED).unwrap();
        assert_eq!(
            verify_proof(&signed).unwrap_err(),
            DeviceError::ProofLifetimeTooLong
        );
    }

    #[test]
    fn proof_that_expires_before_issue_is_refused() {
        let mut p = proof();
        p.expires_at = p.issued_at;
        let signed = sign_device_proof(&p, signed_enrollment(), &DEVICE_SEED).unwrap();
        assert_eq!(
            verify_proof(&signed).unwrap_err(),
            DeviceError::BadProofWindow
        );
    }

    #[test]
    fn proof_for_another_subject_is_refused() {
        type ProofChange = fn(&mut DeviceProof);
        let cases: [(ProofChange, &str); 3] = [
            (
                |p| p.subject_user_id = "someone-else".to_string(),
                "subject_user_id",
            ),
            (
                |p| p.subject_domain = "other.example".to_string(),
                "subject_domain",
            ),
            (
                |p| {
                    p.device_key_id =
                        device_key_id(KeyAlgorithm::MlDsa65, &public_of(&OTHER_DEVICE_SEED))
                },
                "device_key_id",
            ),
        ];
        for (change, field) in cases {
            let mut p = proof();
            change(&mut p);
            let expected = DeviceError::IdentityMismatch { field };
            assert_eq!(
                sign_device_proof(&p, signed_enrollment(), &DEVICE_SEED).unwrap_err(),
                expected
            );
            let signed = raw_proof(&p, PROOF_TAG, &DEVICE_SEED);
            assert_eq!(verify_proof(&signed).unwrap_err(), expected);
        }
    }

    #[test]
    fn proof_with_untrusted_enrollment_is_refused() {
        let mut signed = sign_device_proof(&proof(), signed_enrollment(), &DEVICE_SEED).unwrap();
        signed.enrollment.signatures.clear();
        assert_eq!(
            verify_proof(&signed).unwrap_err(),
            DeviceError::UntrustedRecord
        );
    }

    #[test]
    fn tampered_proof_is_refused() {
        let mut signed = sign_device_proof(&proof(), signed_enrollment(), &DEVICE_SEED).unwrap();
        let mut p = proof();
        p.expires_at += Duration::seconds(-1);
        signed.proof = crate::generated::encode_device_proof(&p).unwrap();
        assert_eq!(
            verify_proof(&signed).unwrap_err(),
            DeviceError::BadSignature
        );
    }

    // --- enrollment status ---

    #[test]
    fn status_round_trip_for_each_state() {
        for state in [
            DeviceEnrollmentState::Enrolled,
            DeviceEnrollmentState::Revoked,
            DeviceEnrollmentState::Unknown,
        ] {
            let s = status(state);
            let signed = sign_enrollment_status(&s, &[signer(&DOMAIN_SEED)]).unwrap();
            let v = verify_enrollment_status(&signed, &home_keys(), USER, &device_id()).unwrap();
            assert_eq!(v.state(), state);
            assert_eq!(v.revoked_at(), s.revoked_at);
            assert_eq!(v.checked_at(), s.checked_at);
            assert_eq!(v.subject_user_id(), USER);
            assert_eq!(v.subject_domain(), DOMAIN);
            assert_eq!(v.device_key_id(), device_id());
        }
    }

    fn signed_status() -> SignedDeviceEnrollmentStatus {
        sign_enrollment_status(
            &status(DeviceEnrollmentState::Enrolled),
            &[signer(&DOMAIN_SEED)],
        )
        .unwrap()
    }

    #[test]
    fn status_for_another_device_or_subject_is_refused() {
        let other_device = device_key_id(KeyAlgorithm::MlDsa65, &public_of(&OTHER_DEVICE_SEED));
        assert_eq!(
            verify_enrollment_status(&signed_status(), &home_keys(), USER, &other_device)
                .unwrap_err(),
            DeviceError::IdentityMismatch {
                field: "device_key_id"
            }
        );
        assert_eq!(
            verify_enrollment_status(&signed_status(), &home_keys(), "someone-else", &device_id())
                .unwrap_err(),
            DeviceError::IdentityMismatch {
                field: "subject_user_id"
            }
        );
        let mut keys = home_keys();
        keys.domain = "other.example".to_string();
        assert_eq!(
            verify_enrollment_status(&signed_status(), &keys, USER, &device_id()).unwrap_err(),
            DeviceError::IdentityMismatch {
                field: "subject_domain"
            }
        );
    }

    #[test]
    fn inconsistent_status_is_refused() {
        let mut enrolled_with_time = status(DeviceEnrollmentState::Enrolled);
        enrolled_with_time.revoked_at = Some(now());
        let mut revoked_without_time = status(DeviceEnrollmentState::Revoked);
        revoked_without_time.revoked_at = None;
        let mut unknown_with_time = status(DeviceEnrollmentState::Unknown);
        unknown_with_time.revoked_at = Some(now());
        for s in [enrolled_with_time, revoked_without_time, unknown_with_time] {
            assert_eq!(
                sign_enrollment_status(&s, &[signer(&DOMAIN_SEED)]).unwrap_err(),
                DeviceError::InconsistentStatus
            );
            let bytes = crate::generated::encode_device_enrollment_status(&s).unwrap();
            let signed = SignedDeviceEnrollmentStatus {
                signatures: vec![ClaimSignature {
                    domain: DOMAIN.to_string(),
                    signed_by_key_id: DOMAIN_KEY_ID.to_string(),
                    signature: raw_sign(ENROLLMENT_STATUS_TAG, &bytes, &DOMAIN_SEED),
                }],
                status: bytes,
            };
            assert_eq!(
                verify_enrollment_status(&signed, &home_keys(), USER, &device_id()).unwrap_err(),
                DeviceError::InconsistentStatus
            );
        }
    }

    #[test]
    fn status_signed_under_another_tag_is_refused() {
        let bytes = signed_status().status;
        for tag in [ENROLLMENT_REQUEST_TAG, ENROLLMENT_TAG, PROOF_TAG] {
            let signed = SignedDeviceEnrollmentStatus {
                signatures: vec![ClaimSignature {
                    domain: DOMAIN.to_string(),
                    signed_by_key_id: DOMAIN_KEY_ID.to_string(),
                    signature: raw_sign(tag, &bytes, &DOMAIN_SEED),
                }],
                status: bytes.clone(),
            };
            assert_eq!(
                verify_enrollment_status(&signed, &home_keys(), USER, &device_id()).unwrap_err(),
                DeviceError::UntrustedRecord,
                "tag {tag}"
            );
        }
    }

    #[test]
    fn status_signed_by_an_expired_or_foreign_key_is_refused() {
        let mut keys = home_keys();
        keys.keys[0].expires_at = status(DeviceEnrollmentState::Enrolled).checked_at;
        assert_eq!(
            verify_enrollment_status(&signed_status(), &keys, USER, &device_id()).unwrap_err(),
            DeviceError::UntrustedRecord
        );
        let foreign = sign_enrollment_status(
            &status(DeviceEnrollmentState::Enrolled),
            &[signer(&OTHER_DOMAIN_SEED)],
        )
        .unwrap();
        assert_eq!(
            verify_enrollment_status(&foreign, &home_keys(), USER, &device_id()).unwrap_err(),
            DeviceError::UntrustedRecord
        );
    }

    #[test]
    fn tampered_status_is_refused() {
        let mut signed = signed_status();
        let mut s = status(DeviceEnrollmentState::Enrolled);
        s.checked_at += Duration::seconds(1);
        signed.status = crate::generated::encode_device_enrollment_status(&s).unwrap();
        assert_eq!(
            verify_enrollment_status(&signed, &home_keys(), USER, &device_id()).unwrap_err(),
            DeviceError::UntrustedRecord
        );
    }

    // --- cross-structure confusion ---

    #[test]
    fn enrollment_signature_does_not_verify_as_status() {
        // The domain signed an enrollment record. Its signature must not make
        // a status valid, even over the same bytes.
        let enrollment = signed_enrollment();
        let signed = SignedDeviceEnrollmentStatus {
            status: enrollment.enrollment.clone(),
            signatures: enrollment.signatures.clone(),
        };
        assert!(verify_enrollment_status(&signed, &home_keys(), USER, &device_id()).is_err());
    }
}
