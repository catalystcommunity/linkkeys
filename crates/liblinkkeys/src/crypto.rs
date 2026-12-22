// LINKKEYS-TRUST-CRITICAL: a change to this file needs a trust approval. See docs/trust-change-control.md.
use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce as AesGcmNonce,
};
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{ChaCha20Poly1305, Nonce as ChaChaNonce};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use getrandom::{rand_core::UnwrapErr, SysRng};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use std::fmt;
use zeroize::Zeroizing;

pub use crate::generated::types::{AeadSuite, KeyAlgorithm};

/// Supported signing algorithms.
///
/// `MlDsa65` (FIPS 204) is the current algorithm: every new key signs with it.
/// `Ed25519` is the classical algorithm from before the post-quantum
/// migration. It still signs where the migration needs it (succession steps
/// that the old keys sign, test fixtures), and it verifies only until
/// [`CLASSICAL_SUNSET_UNIX`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SigningAlgorithm {
    MlDsa65,
    Ed25519,
}

/// The signing algorithm for new keys.
pub const CURRENT_SIGNING_ALGORITHM: SigningAlgorithm = SigningAlgorithm::MlDsa65;

/// The KEM algorithm for new encryption and agreement keys.
pub const CURRENT_KEM_ALGORITHM: KeyAlgorithm = KeyAlgorithm::XWing;

/// End of the classical migration window, 2027-01-21T00:00:00Z (30 days after
/// the post-quantum release). From this instant no verifier accepts an Ed25519
/// signature. See docs/post-quantum-migration.md, decision D13.
pub const CLASSICAL_SUNSET_UNIX: i64 = 1_800_489_600;

/// True while classical (Ed25519) signatures are still accepted at `now`.
pub fn classical_accepted_at(now: &time::OffsetDateTime) -> bool {
    now.unix_timestamp() < CLASSICAL_SUNSET_UNIX
}

impl SigningAlgorithm {
    /// The signing algorithm for a key algorithm, or None when the key
    /// algorithm cannot sign (a KEM key).
    pub fn from_key_algorithm(algorithm: &KeyAlgorithm) -> Option<SigningAlgorithm> {
        match algorithm {
            KeyAlgorithm::MlDsa65 => Some(SigningAlgorithm::MlDsa65),
            KeyAlgorithm::Ed25519 => Some(SigningAlgorithm::Ed25519),
            KeyAlgorithm::X25519 | KeyAlgorithm::XWing => None,
        }
    }

    pub fn key_algorithm(self) -> KeyAlgorithm {
        match self {
            SigningAlgorithm::MlDsa65 => KeyAlgorithm::MlDsa65,
            SigningAlgorithm::Ed25519 => KeyAlgorithm::Ed25519,
        }
    }

    /// True for the pre-migration algorithm.
    pub fn is_classical(self) -> bool {
        matches!(self, SigningAlgorithm::Ed25519)
    }

    /// The key algorithms this implementation can verify now, in preference
    /// order.
    pub fn all_supported() -> Vec<KeyAlgorithm> {
        Self::all_supported_at(&crate::timestamp::now_whole_milliseconds())
    }

    /// [`Self::all_supported`] at an explicit instant `now`.
    pub fn all_supported_at(now: &time::OffsetDateTime) -> Vec<KeyAlgorithm> {
        let mut out = vec![KeyAlgorithm::MlDsa65];
        if classical_accepted_at(now) {
            out.push(KeyAlgorithm::Ed25519);
        }
        out
    }
}

impl fmt::Display for SigningAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.key_algorithm().as_str())
    }
}

/// The AEAD suite registry for encrypted-payload constructions: the local-RP
/// callback sealed box (`local_rp::seal_local_rp_callback` /
/// `open_local_rp_callback`) and the `AlgorithmSupport.encryption` list of the
/// `Handshake` service. `Aes256Gcm` is mandatory to implement;
/// `Chacha20Poly1305` is optional. The wire carries the CSIL number.
impl AeadSuite {
    /// The suite id text that the local-RP callback box binds into its KDF
    /// context. This text is part of the derived key, so it never changes.
    pub fn kdf_label(&self) -> &'static str {
        match self {
            AeadSuite::Aes256Gcm => "aes-256-gcm",
            AeadSuite::Chacha20Poly1305 => "chacha20-poly1305",
        }
    }

    /// Every suite this implementation supports, in preference order.
    pub fn all_supported() -> Vec<AeadSuite> {
        vec![AeadSuite::Aes256Gcm, AeadSuite::Chacha20Poly1305]
    }

    /// Pick the first suite in `advertised` (preference order) that this
    /// implementation supports. Used by the side that chooses among an
    /// advertised list (the IDP picking from a local RP descriptor's
    /// `supported_suites`, or a `Handshake` responder) so a suite outside the
    /// advertised list can never be selected.
    pub fn select_supported(advertised: &[AeadSuite]) -> Option<AeadSuite> {
        advertised.first().cloned()
    }
}

#[derive(Debug)]
pub enum CryptoError {
    SigningFailed(String),
    VerificationFailed,
    UnsupportedAlgorithm(String),
    EncryptionFailed(String),
    DecryptionFailed(String),
    InvalidKeyLength,
    /// A value to sign or seal has no CBOR wire form (for example, a
    /// timestamp outside UTC years 0001 to 9999).
    EncodeFailed(String),
}

impl fmt::Display for CryptoError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CryptoError::SigningFailed(msg) => write!(f, "signing failed: {}", msg),
            CryptoError::VerificationFailed => write!(f, "signature verification failed"),
            CryptoError::UnsupportedAlgorithm(alg) => {
                write!(f, "unsupported algorithm: {}", alg)
            }
            CryptoError::EncryptionFailed(msg) => write!(f, "encryption failed: {}", msg),
            CryptoError::DecryptionFailed(msg) => write!(f, "decryption failed: {}", msg),
            CryptoError::InvalidKeyLength => write!(f, "invalid key length"),
            CryptoError::EncodeFailed(msg) => write!(f, "CBOR encode failed: {}", msg),
        }
    }
}

impl std::error::Error for CryptoError {}

impl From<crate::generated::CsilCborError> for CryptoError {
    fn from(e: crate::generated::CsilCborError) -> Self {
        CryptoError::EncodeFailed(e.to_string())
    }
}

/// Byte length of an ML-DSA-65 public key.
pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = 1952;
/// Byte length of an ML-DSA-65 signature.
pub const ML_DSA_65_SIGNATURE_LEN: usize = 3309;
/// Byte length of an X-Wing encapsulation (public) key.
pub const X_WING_PUBLIC_KEY_LEN: usize = x_wing::ENCAPSULATION_KEY_SIZE;
/// Byte length of an X-Wing ciphertext.
pub const X_WING_CIPHERTEXT_LEN: usize = x_wing::CIPHERTEXT_SIZE;
/// Byte length of every private key this crate makes: the 32-byte seed.
/// ML-DSA (xi), X-Wing (the decapsulation seed) and Ed25519 all derive the
/// full key from it.
pub const PRIVATE_KEY_SEED_LEN: usize = 32;

/// The expected public-key length of a key algorithm.
pub fn public_key_len(algorithm: &KeyAlgorithm) -> usize {
    match algorithm {
        KeyAlgorithm::MlDsa65 => ML_DSA_65_PUBLIC_KEY_LEN,
        KeyAlgorithm::XWing => X_WING_PUBLIC_KEY_LEN,
        KeyAlgorithm::Ed25519 | KeyAlgorithm::X25519 => 32,
    }
}

fn os_random<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).expect("OS random number generator failed");
    out
}

fn seed_from(private_key_bytes: &[u8]) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let seed: [u8; 32] = private_key_bytes
        .try_into()
        .map_err(|_| CryptoError::InvalidKeyLength)?;
    Ok(Zeroizing::new(seed))
}

fn ml_dsa_65_signing_key(seed: &[u8; 32]) -> ml_dsa::SigningKey<ml_dsa::MlDsa65> {
    ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&ml_dsa::B32::from(*seed))
}

fn ml_dsa_65_verifying_key(
    public_key_bytes: &[u8],
) -> Result<ml_dsa::VerifyingKey<ml_dsa::MlDsa65>, CryptoError> {
    let encoded = ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa65>::try_from(public_key_bytes)
        .map_err(|_| CryptoError::InvalidKeyLength)?;
    Ok(ml_dsa::VerifyingKey::<ml_dsa::MlDsa65>::decode(&encoded))
}

/// FIPS 204 ML-DSA.Sign with an empty context string: `M' = 0x00 || 0x00 || M`
/// (pure signing, context length 0). `rnd` is the 32-byte hedge: random in
/// production, all-zero for the FIPS 204 deterministic variant.
fn ml_dsa_65_sign(seed: &[u8; 32], message: &[u8], rnd: &[u8; 32]) -> Vec<u8> {
    let sk = ml_dsa_65_signing_key(seed);
    let signature = sk
        .expanded_key()
        .sign_internal(&[&[0u8, 0u8], message], &ml_dsa::B32::from(*rnd));
    signature.encode().to_vec()
}

/// A classical Ed25519 keypair. Only the migration paths and test fixtures use
/// it; new keys use [`generate_signing_keypair`].
pub fn generate_ed25519_keypair() -> (VerifyingKey, SigningKey) {
    let signing_key = SigningKey::generate(&mut UnwrapErr(SysRng));
    let verifying_key = signing_key.verifying_key();
    (verifying_key, signing_key)
}

/// Ed25519 sign (classical). See [`generate_ed25519_keypair`].
pub fn sign(message: &[u8], secret_key: &SigningKey) -> Vec<u8> {
    let signature = secret_key.sign(message);
    signature.to_bytes().to_vec()
}

/// Ed25519 verify (classical), with no sunset check. Callers outside this
/// module go through [`verify_with_algorithm`], which applies the sunset.
pub fn verify(
    message: &[u8],
    signature_bytes: &[u8],
    public_key: &VerifyingKey,
) -> Result<(), CryptoError> {
    let signature =
        Signature::from_slice(signature_bytes).map_err(|_| CryptoError::VerificationFailed)?;
    // verify_strict rejects non-canonical signatures and small-order public
    // keys, closing the Ed25519 malleability / weak-key surface (crypto-07).
    public_key
        .verify_strict(message, &signature)
        .map_err(|_| CryptoError::VerificationFailed)
}

/// Sign a message with the specified algorithm. `private_key_bytes` is the
/// 32-byte seed. ML-DSA-65 signs in hedged mode (fresh OS randomness).
pub fn sign_with_algorithm(
    algorithm: SigningAlgorithm,
    message: &[u8],
    private_key_bytes: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    sign_with_algorithm_and_randomness(algorithm, message, private_key_bytes, &signing_hedge())
}

/// The ML-DSA hedge: fresh OS randomness. With the `deterministic-signatures`
/// feature it is all zero (the FIPS 204 deterministic variant), so the
/// conformance-vector generators write the same bytes on every run. That
/// feature is for the generators only; the server and the SDKs never enable it.
#[cfg(not(feature = "deterministic-signatures"))]
fn signing_hedge() -> [u8; 32] {
    os_random()
}

#[cfg(feature = "deterministic-signatures")]
fn signing_hedge() -> [u8; 32] {
    [0u8; 32]
}

/// [`sign_with_algorithm`] with the ML-DSA hedge supplied by the caller. Pass
/// `[0; 32]` for the FIPS 204 deterministic variant. Only conformance-vector
/// generators and tests call this; production code MUST use
/// [`sign_with_algorithm`]. Ed25519 ignores `rnd` (it is deterministic).
#[doc(hidden)]
pub fn sign_with_algorithm_and_randomness(
    algorithm: SigningAlgorithm,
    message: &[u8],
    private_key_bytes: &[u8],
    rnd: &[u8; 32],
) -> Result<Vec<u8>, CryptoError> {
    let seed = seed_from(private_key_bytes)?;
    match algorithm {
        SigningAlgorithm::MlDsa65 => Ok(ml_dsa_65_sign(&seed, message, rnd)),
        SigningAlgorithm::Ed25519 => Ok(sign(message, &SigningKey::from_bytes(&seed))),
    }
}

/// Verify a signature with the specified algorithm at the current instant.
/// An Ed25519 signature fails after [`CLASSICAL_SUNSET_UNIX`].
pub fn verify_with_algorithm(
    algorithm: SigningAlgorithm,
    message: &[u8],
    signature_bytes: &[u8],
    public_key_bytes: &[u8],
) -> Result<(), CryptoError> {
    verify_with_algorithm_at(
        algorithm,
        message,
        signature_bytes,
        public_key_bytes,
        &crate::timestamp::now_whole_milliseconds(),
    )
}

/// [`verify_with_algorithm`] at an explicit instant `now`.
pub fn verify_with_algorithm_at(
    algorithm: SigningAlgorithm,
    message: &[u8],
    signature_bytes: &[u8],
    public_key_bytes: &[u8],
    now: &time::OffsetDateTime,
) -> Result<(), CryptoError> {
    match algorithm {
        SigningAlgorithm::MlDsa65 => {
            let vk = ml_dsa_65_verifying_key(public_key_bytes)?;
            let signature = ml_dsa::Signature::<ml_dsa::MlDsa65>::try_from(signature_bytes)
                .map_err(|_| CryptoError::VerificationFailed)?;
            if vk.verify_with_context(message, &[], &signature) {
                Ok(())
            } else {
                Err(CryptoError::VerificationFailed)
            }
        }
        SigningAlgorithm::Ed25519 => {
            if !classical_accepted_at(now) {
                return Err(CryptoError::UnsupportedAlgorithm(
                    "ed25519 (classical sunset passed)".to_string(),
                ));
            }
            let vk = VerifyingKey::from_bytes(
                public_key_bytes
                    .try_into()
                    .map_err(|_| CryptoError::InvalidKeyLength)?,
            )
            .map_err(|_| CryptoError::VerificationFailed)?;
            verify(message, signature_bytes, &vk)
        }
    }
}

/// Generate a keypair for the specified algorithm. Returns
/// (public_key_bytes, private_key_seed).
pub fn generate_keypair(algorithm: SigningAlgorithm) -> (Vec<u8>, Vec<u8>) {
    keypair_from_seed(algorithm, &os_random())
}

/// Derive the keypair of `algorithm` from a 32-byte seed. Returns
/// (public_key_bytes, private_key_seed). Deterministic: conformance vectors
/// and tests use fixed seeds.
pub fn keypair_from_seed(algorithm: SigningAlgorithm, seed: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
    match algorithm {
        SigningAlgorithm::MlDsa65 => {
            use ml_dsa::Keypair;
            let sk = ml_dsa_65_signing_key(seed);
            (sk.verifying_key().encode().to_vec(), seed.to_vec())
        }
        SigningAlgorithm::Ed25519 => {
            let sk = SigningKey::from_bytes(seed);
            (sk.verifying_key().as_bytes().to_vec(), seed.to_vec())
        }
    }
}

/// The public key of a signing seed.
pub fn signing_public_key(
    algorithm: SigningAlgorithm,
    private_key_bytes: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let seed = seed_from(private_key_bytes)?;
    Ok(keypair_from_seed(algorithm, &seed).0)
}

/// A new keypair of the current signing algorithm (ML-DSA-65).
pub fn generate_signing_keypair() -> (Vec<u8>, Vec<u8>) {
    generate_keypair(CURRENT_SIGNING_ALGORITHM)
}

/// A new X-Wing encryption keypair. Returns (public_key_bytes (1216),
/// private_key_seed (32)). A dedicated encryption key, never derived from a
/// signing key.
pub fn generate_kem_keypair() -> (Vec<u8>, Vec<u8>) {
    kem_keypair_from_seed(&os_random())
}

/// Derive the X-Wing keypair of a 32-byte seed. Deterministic.
pub fn kem_keypair_from_seed(seed: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
    use x_wing::{Decapsulator, KeyExport};
    let dk = x_wing::DecapsulationKey::from(*seed);
    (dk.encapsulation_key().to_bytes().to_vec(), seed.to_vec())
}

/// The X-Wing public key of a KEM seed.
pub fn kem_public_key(
    algorithm: &KeyAlgorithm,
    private_key_bytes: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    match algorithm {
        KeyAlgorithm::XWing => {
            let seed = seed_from(private_key_bytes)?;
            Ok(kem_keypair_from_seed(&seed).0)
        }
        other => Err(CryptoError::UnsupportedAlgorithm(
            other.as_str().to_string(),
        )),
    }
}

/// KEM encapsulation to `recipient_public` with caller-supplied randomness.
/// Returns (kem_ciphertext, shared_secret). Only [`sealed_box_encrypt`] and
/// the other sealed constructions in this crate call it, with OS randomness in
/// production and fixed bytes in vector generation.
pub(crate) fn kem_encapsulate_with_randomness(
    algorithm: &KeyAlgorithm,
    recipient_public: &[u8],
    randomness: &[u8; 64],
) -> Result<(Vec<u8>, Zeroizing<[u8; 32]>), CryptoError> {
    match algorithm {
        KeyAlgorithm::XWing => {
            let ek = x_wing::EncapsulationKey::try_from(recipient_public)
                .map_err(|_| CryptoError::InvalidKeyLength)?;
            let (ct, ss) = ek.encapsulate_deterministic(&(*randomness).into());
            let mut secret = Zeroizing::new([0u8; 32]);
            secret.copy_from_slice(ss.as_slice());
            Ok((ct.to_vec(), secret))
        }
        other => Err(CryptoError::UnsupportedAlgorithm(
            other.as_str().to_string(),
        )),
    }
}

/// KEM decapsulation. Returns (shared_secret, recipient_public_key). Rejects a
/// non-contributory X25519 part, like the classical sealed box did.
pub(crate) fn kem_decapsulate(
    algorithm: &KeyAlgorithm,
    kem_ciphertext: &[u8],
    recipient_private: &[u8],
) -> Result<(Zeroizing<[u8; 32]>, Vec<u8>), CryptoError> {
    use x_wing::{Decapsulator, KeyExport, TryDecapsulate};
    match algorithm {
        KeyAlgorithm::XWing => {
            let seed = seed_from(recipient_private)
                .map_err(|_| CryptoError::DecryptionFailed("invalid key length".to_string()))?;
            let dk = x_wing::DecapsulationKeyRejectNonContrib::from(*seed);
            let ct = x_wing::Ciphertext::try_from(kem_ciphertext).map_err(|_| {
                CryptoError::DecryptionFailed("invalid KEM ciphertext length".to_string())
            })?;
            let ss = dk.try_decapsulate(&ct).map_err(|_| {
                CryptoError::DecryptionFailed("non-contributory KEM ciphertext".to_string())
            })?;
            let mut secret = Zeroizing::new([0u8; 32]);
            secret.copy_from_slice(ss.as_slice());
            Ok((secret, dk.encapsulation_key().to_bytes().to_vec()))
        }
        other => Err(CryptoError::UnsupportedAlgorithm(
            other.as_str().to_string(),
        )),
    }
}

/// Resolve a key algorithm and public key bytes into a verified signature
/// check at the current instant. The entry point for every signed-object
/// verifier: it rejects a key algorithm that cannot sign, and an Ed25519
/// signature after the classical sunset.
pub fn resolve_and_verify(
    algorithm: &KeyAlgorithm,
    message: &[u8],
    signature_bytes: &[u8],
    public_key_bytes: &[u8],
) -> Result<(), CryptoError> {
    let alg = SigningAlgorithm::from_key_algorithm(algorithm)
        .ok_or_else(|| CryptoError::UnsupportedAlgorithm(algorithm.as_str().to_string()))?;
    verify_with_algorithm(alg, message, signature_bytes, public_key_bytes)
}

/// Validity of a signing key at the current instant, independent of any
/// signature it produced. Every verify path (assertions, auth requests, claims)
/// must consult this so a revoked or expired key cannot validate anything.
///
/// Per the trust model: a revoked key is rejected outright for live
/// verification — issued_at-based leniency is unsafe here because the key
/// holder controls issued_at — and `expires_at` is the automatic backstop that
/// bounds trust when no signed revocation is available.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyValidity {
    Valid,
    Revoked,
    Expired,
}

pub fn signing_key_validity(
    expires_at: &time::OffsetDateTime,
    revoked_at: Option<&time::OffsetDateTime>,
) -> KeyValidity {
    if revoked_at.is_some() {
        return KeyValidity::Revoked;
    }
    if crate::timestamp::now_whole_milliseconds() > *expires_at {
        KeyValidity::Expired
    } else {
        KeyValidity::Valid
    }
}

pub fn fingerprint(public_key_bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(public_key_bytes);
    let result = hasher.finalize();
    result.iter().fold(String::with_capacity(64), |mut s, b| {
        use fmt::Write;
        let _ = write!(s, "{:02x}", b);
        s
    })
}

/// Magic prefix identifying the versioned (v2) encrypted-private-key format,
/// which embeds the Argon2id parameters so they can be tuned later without
/// making already-stored blobs undecryptable. A blob NOT starting with this is
/// treated as the legacy (headerless) format. The 4th byte is the version.
const KEYENC_MAGIC_V2: [u8; 4] = *b"LK2\x01";

/// Default Argon2id parameters for newly-encrypted keys (m=19 MiB is an
/// OWASP-recommended config; t raised to 3 for additional margin). Embedded in
/// each v2 blob, so future raises don't break old blobs (crypto-11).
const ARGON2_M_COST: u32 = 19456;
const ARGON2_T_COST: u32 = 3;
const ARGON2_P_COST: u32 = 1;

/// Parameters used by legacy (pre-v2, headerless) blobs. Must not change.
const LEGACY_ARGON2_M_COST: u32 = 19456;
const LEGACY_ARGON2_T_COST: u32 = 2;
const LEGACY_ARGON2_P_COST: u32 = 1;

fn derive_key_argon2id(
    passphrase: &[u8],
    salt: &[u8],
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
) -> Result<[u8; 32], CryptoError> {
    let params = Params::new(m_cost, t_cost, p_cost, Some(32))
        .map_err(|e| CryptoError::EncryptionFailed(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; 32];
    argon2
        .hash_password_into(passphrase, salt, &mut key)
        .map_err(|e| CryptoError::EncryptionFailed(e.to_string()))?;
    Ok(key)
}

/// Encrypt a private key using AES-256-GCM with Argon2id key derivation.
///
/// Output (v2): `magic(4) || m_cost(4 BE) || t_cost(4 BE) || p_cost(4 BE) ||
/// salt(16) || nonce(12) || ciphertext`. The Argon2 parameters are embedded so
/// they can be strengthened over time while old blobs remain decryptable.
pub fn encrypt_private_key(key_bytes: &[u8], passphrase: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let salt: [u8; 16] = rand::random();
    let derived_key = derive_key_argon2id(
        passphrase,
        &salt,
        ARGON2_M_COST,
        ARGON2_T_COST,
        ARGON2_P_COST,
    )?;
    let cipher = Aes256Gcm::new_from_slice(&derived_key)
        .map_err(|e| CryptoError::EncryptionFailed(e.to_string()))?;

    let nonce_bytes: [u8; 12] = rand::random();
    let nonce = AesGcmNonce::from_slice(&nonce_bytes);

    let ciphertext = cipher
        .encrypt(nonce, key_bytes)
        .map_err(|e| CryptoError::EncryptionFailed(e.to_string()))?;

    let mut result = Vec::with_capacity(4 + 12 + 16 + 12 + ciphertext.len());
    result.extend_from_slice(&KEYENC_MAGIC_V2);
    result.extend_from_slice(&ARGON2_M_COST.to_be_bytes());
    result.extend_from_slice(&ARGON2_T_COST.to_be_bytes());
    result.extend_from_slice(&ARGON2_P_COST.to_be_bytes());
    result.extend_from_slice(&salt);
    result.extend_from_slice(&nonce_bytes);
    result.extend_from_slice(&ciphertext);
    Ok(result)
}

/// Decrypt a private key encrypted with `encrypt_private_key`.
///
/// Detects the v2 (magic-prefixed, params-embedded) format and falls back to
/// the legacy headerless format (`salt(16) || nonce(12) || ciphertext`, fixed
/// legacy params) so keys stored before the format change still decrypt.
pub fn decrypt_private_key(
    encrypted: &[u8],
    passphrase: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if encrypted.len() >= 4 && encrypted[..4] == KEYENC_MAGIC_V2 {
        // v2: magic(4) || m(4) || t(4) || p(4) || salt(16) || nonce(12) || ct
        if encrypted.len() < 4 + 12 + 16 + 12 {
            return Err(CryptoError::DecryptionFailed(
                "ciphertext too short".to_string(),
            ));
        }
        let m = u32::from_be_bytes(encrypted[4..8].try_into().unwrap());
        let t = u32::from_be_bytes(encrypted[8..12].try_into().unwrap());
        let p = u32::from_be_bytes(encrypted[12..16].try_into().unwrap());
        let salt = &encrypted[16..32];
        let nonce_bytes = &encrypted[32..44];
        let ciphertext = &encrypted[44..];
        let derived_key = derive_key_argon2id(passphrase, salt, m, t, p)
            .map_err(|e| CryptoError::DecryptionFailed(e.to_string()))?;
        let cipher = Aes256Gcm::new_from_slice(&derived_key)
            .map_err(|e| CryptoError::DecryptionFailed(e.to_string()))?;
        return cipher
            .decrypt(AesGcmNonce::from_slice(nonce_bytes), ciphertext)
            .map(Zeroizing::new)
            .map_err(|e| CryptoError::DecryptionFailed(e.to_string()));
    }

    // Legacy headerless format.
    if encrypted.len() < 28 {
        return Err(CryptoError::DecryptionFailed(
            "ciphertext too short".to_string(),
        ));
    }
    let (salt, rest) = encrypted.split_at(16);
    let (nonce_bytes, ciphertext) = rest.split_at(12);
    let derived_key = derive_key_argon2id(
        passphrase,
        salt,
        LEGACY_ARGON2_M_COST,
        LEGACY_ARGON2_T_COST,
        LEGACY_ARGON2_P_COST,
    )
    .map_err(|e| CryptoError::DecryptionFailed(e.to_string()))?;
    let cipher = Aes256Gcm::new_from_slice(&derived_key)
        .map_err(|e| CryptoError::DecryptionFailed(e.to_string()))?;
    let nonce = AesGcmNonce::from_slice(nonce_bytes);

    cipher
        .decrypt(nonce, ciphertext)
        .map(Zeroizing::new)
        .map_err(|e| CryptoError::DecryptionFailed(e.to_string()))
}

/// Magic header for backup bundles encrypted with a full-entropy 256-bit key.
const BACKUP_MAGIC_V1: [u8; 4] = *b"LKB1";

/// Encrypt arbitrary bytes under a full-entropy 256-bit key using AES-256-GCM.
///
/// Unlike [`encrypt_private_key`], this takes the AES key directly — no Argon2id
/// key-derivation — because the key is already 256 bits of randomness (e.g. a
/// per-domain backup key). This is the right primitive when the secret is a
/// generated key stored separately, not a human passphrase.
///
/// Output (v1): `magic(4) || nonce(12) || ciphertext`.
pub fn encrypt_with_key(key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let cipher =
        Aes256Gcm::new_from_slice(key).map_err(|e| CryptoError::EncryptionFailed(e.to_string()))?;
    let nonce_bytes: [u8; 12] = rand::random();
    let ciphertext = cipher
        .encrypt(AesGcmNonce::from_slice(&nonce_bytes), plaintext)
        .map_err(|e| CryptoError::EncryptionFailed(e.to_string()))?;

    let mut result = Vec::with_capacity(4 + 12 + ciphertext.len());
    result.extend_from_slice(&BACKUP_MAGIC_V1);
    result.extend_from_slice(&nonce_bytes);
    result.extend_from_slice(&ciphertext);
    Ok(result)
}

/// Decrypt bytes produced by [`encrypt_with_key`]. Fails (AEAD auth error) on a
/// wrong key or any tampering.
pub fn decrypt_with_key(
    key: &[u8; 32],
    encrypted: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    if encrypted.len() < 4 + 12 || encrypted[..4] != BACKUP_MAGIC_V1 {
        return Err(CryptoError::DecryptionFailed(
            "not a recognized backup bundle (bad magic or too short)".to_string(),
        ));
    }
    let cipher =
        Aes256Gcm::new_from_slice(key).map_err(|e| CryptoError::DecryptionFailed(e.to_string()))?;
    let nonce_bytes = &encrypted[4..16];
    let ciphertext = &encrypted[16..];
    cipher
        .decrypt(AesGcmNonce::from_slice(nonce_bytes), ciphertext)
        .map(Zeroizing::new)
        .map_err(|e| CryptoError::DecryptionFailed(e.to_string()))
}

/// Domain-separation tag for the sealed-box construction (KEM + HKDF-SHA256,
/// with the context bound as AEAD associated data). The `-v1alpha` suffix is
/// the pre-alpha protocol epoch. Sealed boxes are ephemeral (single-use token
/// transport), so no stored ciphertext needs to stay compatible.
const SEALED_BOX_TAG: &[u8] = b"linkkeys-sealed-box-v1alpha";

/// The KDF context and AEAD key of a KEM-based box.
///
/// Context layout: `tag || suite_id_utf8 || kem_id_utf8 || kem_ciphertext ||
/// recipient_public`. It binds the protocol tag, the negotiated AEAD suite, the
/// KEM, the KEM ciphertext and the recipient key, so a box cannot be replayed
/// under another suite, KEM or recipient. The same bytes are the AEAD AAD
/// (callers may append more AAD, as the local RP callback box does).
pub(crate) fn kem_box_kdf(
    tag: &[u8],
    suite: &AeadSuite,
    kem: &KeyAlgorithm,
    kem_ciphertext: &[u8],
    recipient_public: &[u8],
    shared_secret: &[u8; 32],
) -> Result<(Zeroizing<[u8; 32]>, Vec<u8>), CryptoError> {
    let suite_id = suite.kdf_label().as_bytes();
    let kem_id = kem.as_str().as_bytes();
    let mut context = Vec::with_capacity(
        tag.len() + suite_id.len() + kem_id.len() + kem_ciphertext.len() + recipient_public.len(),
    );
    context.extend_from_slice(tag);
    context.extend_from_slice(suite_id);
    context.extend_from_slice(kem_id);
    context.extend_from_slice(kem_ciphertext);
    context.extend_from_slice(recipient_public);

    let hk = Hkdf::<Sha256>::new(None, shared_secret);
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(&context, key.as_mut())
        .map_err(|_| CryptoError::EncryptionFailed("HKDF expand failed".to_string()))?;
    Ok((key, context))
}

/// Encrypt `plaintext` under `suite`, dispatching to the concrete AEAD
/// implementation. Shared by [`sealed_box_encrypt`] and the local-RP callback
/// box (`crate::local_rp::seal_local_rp_callback`) — one dispatch point for
/// every negotiated-suite AEAD use in this crate, so a new suite is added in
/// exactly one place.
pub(crate) fn aead_encrypt(
    suite: &AeadSuite,
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    match suite {
        AeadSuite::Aes256Gcm => {
            let cipher = Aes256Gcm::new_from_slice(key)
                .map_err(|e| CryptoError::EncryptionFailed(e.to_string()))?;
            cipher
                .encrypt(
                    AesGcmNonce::from_slice(nonce),
                    Payload {
                        msg: plaintext,
                        aad,
                    },
                )
                .map_err(|e| CryptoError::EncryptionFailed(e.to_string()))
        }
        AeadSuite::Chacha20Poly1305 => {
            let cipher = ChaCha20Poly1305::new_from_slice(key)
                .map_err(|e| CryptoError::EncryptionFailed(e.to_string()))?;
            cipher
                .encrypt(
                    ChaChaNonce::from_slice(nonce),
                    Payload {
                        msg: plaintext,
                        aad,
                    },
                )
                .map_err(|e| CryptoError::EncryptionFailed(e.to_string()))
        }
    }
}

/// Decrypt `ciphertext` under `suite`. See [`aead_encrypt`].
pub(crate) fn aead_decrypt(
    suite: &AeadSuite,
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    match suite {
        AeadSuite::Aes256Gcm => {
            let cipher = Aes256Gcm::new_from_slice(key)
                .map_err(|e| CryptoError::DecryptionFailed(e.to_string()))?;
            cipher
                .decrypt(
                    AesGcmNonce::from_slice(nonce),
                    Payload {
                        msg: ciphertext,
                        aad,
                    },
                )
                .map_err(|e| CryptoError::DecryptionFailed(e.to_string()))
        }
        AeadSuite::Chacha20Poly1305 => {
            let cipher = ChaCha20Poly1305::new_from_slice(key)
                .map_err(|e| CryptoError::DecryptionFailed(e.to_string()))?;
            cipher
                .decrypt(
                    ChaChaNonce::from_slice(nonce),
                    Payload {
                        msg: ciphertext,
                        aad,
                    },
                )
                .map_err(|e| CryptoError::DecryptionFailed(e.to_string()))
        }
    }
}

/// The AEAD suite of an optional wire field (e.g. `EncryptedToken.suite`):
/// the mandatory-to-implement baseline `aes-256-gcm` when absent. An unknown
/// suite number already failed to decode.
pub fn resolve_aead_suite(wire_suite: Option<&AeadSuite>) -> AeadSuite {
    wire_suite.cloned().unwrap_or(AeadSuite::Aes256Gcm)
}

/// Sealed-box encrypt a message to a recipient KEM public key, under the
/// negotiated `suite` (`aes-256-gcm` is the mandatory-to-implement baseline;
/// `chacha20-poly1305` is optional).
///
/// 1. Encapsulate to the recipient key with the KEM (`x_wing`)
/// 2. Derive an AEAD key via HKDF-SHA256 over the shared secret, bound to the
///    tag, suite, KEM, KEM ciphertext and recipient key
/// 3. Encrypt with the negotiated suite (random 12-byte nonce, context bound
///    as AAD)
///
/// Returns the parts needed to construct an `EncryptedToken`.
pub fn sealed_box_encrypt(
    plaintext: &[u8],
    recipient_algorithm: &KeyAlgorithm,
    recipient_public: &[u8],
    suite: &AeadSuite,
) -> Result<SealedBox, CryptoError> {
    sealed_box_encrypt_with_randomness(
        plaintext,
        recipient_algorithm,
        recipient_public,
        suite,
        &os_random(),
        os_random(),
    )
}

/// [`sealed_box_encrypt`]'s seam for deterministic conformance vectors and
/// tests: the KEM randomness and the AEAD nonce come from the caller.
/// Production code MUST use [`sealed_box_encrypt`].
pub(crate) fn sealed_box_encrypt_with_randomness(
    plaintext: &[u8],
    recipient_algorithm: &KeyAlgorithm,
    recipient_public: &[u8],
    suite: &AeadSuite,
    kem_randomness: &[u8; 64],
    nonce_bytes: [u8; 12],
) -> Result<SealedBox, CryptoError> {
    let (kem_ciphertext, shared_secret) =
        kem_encapsulate_with_randomness(recipient_algorithm, recipient_public, kem_randomness)?;
    let (aead_key, aad) = kem_box_kdf(
        SEALED_BOX_TAG,
        suite,
        recipient_algorithm,
        &kem_ciphertext,
        recipient_public,
        &shared_secret,
    )?;
    let ciphertext = aead_encrypt(suite, &aead_key, &nonce_bytes, &aad, plaintext)?;
    Ok(SealedBox {
        kem: *recipient_algorithm,
        kem_ciphertext,
        nonce: nonce_bytes.to_vec(),
        ciphertext,
    })
}

/// Output of `sealed_box_encrypt`: the parts of an `EncryptedToken`.
#[derive(Debug, Clone)]
pub struct SealedBox {
    pub kem: KeyAlgorithm,
    pub kem_ciphertext: Vec<u8>,
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

/// Sealed-box decrypt with the recipient's KEM private key (seed). `kem` and
/// `suite` come from the wire; a mismatch fails the KDF/AAD binding.
pub fn sealed_box_decrypt(
    kem: &KeyAlgorithm,
    kem_ciphertext: &[u8],
    nonce: &[u8],
    ciphertext: &[u8],
    recipient_private: &[u8],
    suite: &AeadSuite,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    let nonce_bytes: [u8; 12] = nonce
        .try_into()
        .map_err(|_| CryptoError::DecryptionFailed("invalid nonce length".to_string()))?;
    let (shared_secret, recipient_public) =
        kem_decapsulate(kem, kem_ciphertext, recipient_private)?;
    let (aead_key, aad) = kem_box_kdf(
        SEALED_BOX_TAG,
        suite,
        kem,
        kem_ciphertext,
        &recipient_public,
        &shared_secret,
    )
    .map_err(|_| CryptoError::DecryptionFailed("HKDF derivation failed".to_string()))?;
    aead_decrypt(suite, &aead_key, &nonce_bytes, &aad, ciphertext).map(Zeroizing::new)
}

/// Hash a password for storage using Argon2id, returning a PHC string
/// (`$argon2id$v=19$m=...,t=...,p=...$salt$hash`). The cost parameters are
/// embedded in the string, so verification is self-describing and the cost can
/// be raised later without invalidating already-stored hashes. Argon2id has no
/// input-length ceiling — unlike bcrypt's silent 72-byte truncation — so the
/// full password is always hashed.
///
/// Uses the same Argon2id cost as private-key encryption (m=19 MiB, t=3, p=1).
pub fn hash_password(password: &str) -> Result<String, CryptoError> {
    let params = Params::new(ARGON2_M_COST, ARGON2_T_COST, ARGON2_P_COST, None)
        .map_err(|e| CryptoError::EncryptionFailed(e.to_string()))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let salt = SaltString::generate(&mut argon2::password_hash::rand_core::OsRng);
    argon2
        .hash_password(password.as_bytes(), &salt)
        .map(|hash| hash.to_string())
        .map_err(|e| CryptoError::EncryptionFailed(e.to_string()))
}

/// Verify a password against a stored Argon2 PHC string. The cost parameters are
/// read from the stored string, so hashes produced with older parameters still
/// verify. Returns false on any parse error or mismatch — a malformed hash must
/// be indistinguishable from a wrong password to the caller.
pub fn verify_password(password: &str, phc: &str) -> bool {
    let parsed = match PasswordHash::new(phc) {
        Ok(p) => p,
        Err(_) => return false,
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_keypair_sign_verify_roundtrip() {
        let (public_key, secret_key) = generate_ed25519_keypair();
        let message = b"hello linkkeys";
        let signature = sign(message, &secret_key);
        assert!(verify(message, &signature, &public_key).is_ok());
    }

    #[test]
    fn test_verify_wrong_key_fails() {
        let (_pk1, sk1) = generate_ed25519_keypair();
        let (pk2, _sk2) = generate_ed25519_keypair();
        let message = b"hello linkkeys";
        let signature = sign(message, &sk1);
        assert!(verify(message, &signature, &pk2).is_err());
    }

    #[test]
    fn test_verify_tampered_message_fails() {
        let (public_key, secret_key) = generate_ed25519_keypair();
        let message = b"hello linkkeys";
        let signature = sign(message, &secret_key);
        assert!(verify(b"tampered message", &signature, &public_key).is_err());
    }

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let key_bytes = b"this is a 32-byte secret key!!!";
        let passphrase = b"my-passphrase";
        let encrypted = encrypt_private_key(key_bytes, passphrase).unwrap();
        let decrypted = decrypt_private_key(&encrypted, passphrase).unwrap();
        assert_eq!(key_bytes.as_slice(), decrypted.as_slice());
    }

    #[test]
    fn test_decrypt_wrong_passphrase_fails() {
        let key_bytes = b"secret key material";
        let encrypted = encrypt_private_key(key_bytes, b"correct").unwrap();
        assert!(decrypt_private_key(&encrypted, b"wrong").is_err());
    }

    #[test]
    fn test_fingerprint_deterministic() {
        let (public_key, _) = generate_ed25519_keypair();
        let bytes = public_key.as_bytes();
        let fp1 = fingerprint(bytes);
        let fp2 = fingerprint(bytes);
        assert_eq!(fp1, fp2);
        assert_eq!(fp1.len(), 64); // SHA-256 hex = 64 chars
    }

    #[test]
    fn test_decrypt_too_short_fails() {
        assert!(decrypt_private_key(b"short", b"pass").is_err());
    }

    #[test]
    fn test_encrypt_with_key_roundtrip() {
        let key: [u8; 32] = rand::random();
        let plaintext = b"a backup bundle of arbitrary length \x00\x01\x02";
        let blob = encrypt_with_key(&key, plaintext).unwrap();
        assert_eq!(&blob[..4], &BACKUP_MAGIC_V1);
        let out = decrypt_with_key(&key, &blob).unwrap();
        assert_eq!(plaintext.as_slice(), out.as_slice());
    }

    #[test]
    fn test_decrypt_with_wrong_key_fails() {
        let key: [u8; 32] = rand::random();
        let wrong: [u8; 32] = rand::random();
        let blob = encrypt_with_key(&key, b"secret").unwrap();
        assert!(decrypt_with_key(&wrong, &blob).is_err());
    }

    #[test]
    fn test_decrypt_with_key_tamper_fails() {
        let key: [u8; 32] = rand::random();
        let mut blob = encrypt_with_key(&key, b"secret payload").unwrap();
        let last = blob.len() - 1;
        blob[last] ^= 0xff;
        assert!(decrypt_with_key(&key, &blob).is_err());
    }

    #[test]
    fn test_decrypt_with_key_bad_magic_fails() {
        let key: [u8; 32] = rand::random();
        assert!(decrypt_with_key(&key, b"XXXXnotabundle").is_err());
    }

    #[test]
    fn test_decrypt_legacy_headerless_format() {
        // A blob in the old headerless format (no magic, legacy params) must
        // still decrypt, so keys stored before the v2 format change keep working.
        let key_bytes = b"legacy secret key material!!";
        let passphrase = b"correct horse";
        let salt: [u8; 16] = [7u8; 16];
        let derived = derive_key_argon2id(
            passphrase,
            &salt,
            LEGACY_ARGON2_M_COST,
            LEGACY_ARGON2_T_COST,
            LEGACY_ARGON2_P_COST,
        )
        .unwrap();
        let cipher = Aes256Gcm::new_from_slice(&derived).unwrap();
        let nonce_bytes = [9u8; 12];
        let ct = cipher
            .encrypt(AesGcmNonce::from_slice(&nonce_bytes), key_bytes.as_slice())
            .unwrap();
        let mut blob = Vec::new();
        blob.extend_from_slice(&salt);
        blob.extend_from_slice(&nonce_bytes);
        blob.extend_from_slice(&ct);

        let decrypted = decrypt_private_key(&blob, passphrase).unwrap();
        assert_eq!(decrypted.as_slice(), key_bytes.as_slice());
    }

    #[test]
    fn test_v2_format_has_magic_prefix() {
        let blob = encrypt_private_key(b"k", b"pass").unwrap();
        assert_eq!(&blob[..4], &KEYENC_MAGIC_V2);
    }

    fn kem_pair() -> (Vec<u8>, Vec<u8>) {
        generate_kem_keypair()
    }

    fn open(sealed: &SealedBox, private: &[u8], suite: &AeadSuite) -> Result<Vec<u8>, CryptoError> {
        sealed_box_decrypt(
            &sealed.kem,
            &sealed.kem_ciphertext,
            &sealed.nonce,
            &sealed.ciphertext,
            private,
            suite,
        )
        .map(|z| z.to_vec())
    }

    #[test]
    fn test_sealed_box_encrypt_decrypt_roundtrip() {
        for suite in [AeadSuite::Aes256Gcm, AeadSuite::Chacha20Poly1305] {
            let (pk, sk) = kem_pair();
            let plaintext = b"hello sealed box";
            let sealed = sealed_box_encrypt(plaintext, &KeyAlgorithm::XWing, &pk, &suite).unwrap();
            assert_eq!(sealed.kem_ciphertext.len(), X_WING_CIPHERTEXT_LEN);
            assert_eq!(
                open(&sealed, &sk, &suite).unwrap(),
                plaintext,
                "suite {suite:?}"
            );
        }
    }

    #[test]
    fn test_sealed_box_decrypt_wrong_key_fails() {
        let (pk, _) = kem_pair();
        let (_, wrong) = kem_pair();
        let sealed =
            sealed_box_encrypt(b"secret", &KeyAlgorithm::XWing, &pk, &AeadSuite::Aes256Gcm)
                .unwrap();
        assert!(open(&sealed, &wrong, &AeadSuite::Aes256Gcm).is_err());
    }

    #[test]
    fn test_sealed_box_decrypt_tampered_kem_ciphertext_fails() {
        let (pk, sk) = kem_pair();
        let mut sealed =
            sealed_box_encrypt(b"secret", &KeyAlgorithm::XWing, &pk, &AeadSuite::Aes256Gcm)
                .unwrap();
        sealed.kem_ciphertext[0] ^= 0x01;
        assert!(open(&sealed, &sk, &AeadSuite::Aes256Gcm).is_err());
        // A short KEM ciphertext is refused, not padded.
        sealed.kem_ciphertext.truncate(32);
        assert!(open(&sealed, &sk, &AeadSuite::Aes256Gcm).is_err());
    }

    #[test]
    fn test_sealed_box_decrypt_tampered_ciphertext_fails() {
        let (pk, sk) = kem_pair();
        let mut sealed =
            sealed_box_encrypt(b"secret", &KeyAlgorithm::XWing, &pk, &AeadSuite::Aes256Gcm)
                .unwrap();
        sealed.ciphertext[0] ^= 0xff;
        assert!(open(&sealed, &sk, &AeadSuite::Aes256Gcm).is_err());
    }

    #[test]
    fn test_sealed_box_decrypt_wrong_suite_fails() {
        // The suite id is in the KDF context and the AAD, so a mismatched
        // suite cannot be told from tampering.
        let (pk, sk) = kem_pair();
        let sealed =
            sealed_box_encrypt(b"secret", &KeyAlgorithm::XWing, &pk, &AeadSuite::Aes256Gcm)
                .unwrap();
        assert!(open(&sealed, &sk, &AeadSuite::Chacha20Poly1305).is_err());
    }

    #[test]
    fn test_sealed_box_refuses_a_non_kem_recipient() {
        let (pk, _) = generate_keypair(SigningAlgorithm::MlDsa65);
        assert!(
            sealed_box_encrypt(b"x", &KeyAlgorithm::MlDsa65, &pk, &AeadSuite::Aes256Gcm).is_err()
        );
        assert!(sealed_box_encrypt(
            b"x",
            &KeyAlgorithm::X25519,
            &[9u8; 32],
            &AeadSuite::Aes256Gcm
        )
        .is_err());
    }

    #[test]
    fn test_ml_dsa_sign_verify_and_sizes() {
        let (pk, sk) = generate_signing_keypair();
        assert_eq!(pk.len(), ML_DSA_65_PUBLIC_KEY_LEN);
        assert_eq!(sk.len(), PRIVATE_KEY_SEED_LEN);
        let sig = sign_with_algorithm(SigningAlgorithm::MlDsa65, b"m", &sk).unwrap();
        assert_eq!(sig.len(), ML_DSA_65_SIGNATURE_LEN);
        assert!(verify_with_algorithm(SigningAlgorithm::MlDsa65, b"m", &sig, &pk).is_ok());
        assert!(verify_with_algorithm(SigningAlgorithm::MlDsa65, b"n", &sig, &pk).is_err());
        let (other, _) = generate_signing_keypair();
        assert!(verify_with_algorithm(SigningAlgorithm::MlDsa65, b"m", &sig, &other).is_err());
    }

    #[test]
    fn test_ml_dsa_signing_is_hedged_and_seed_is_deterministic() {
        let seed = [3u8; 32];
        let (pk1, sk) = keypair_from_seed(SigningAlgorithm::MlDsa65, &seed);
        let (pk2, _) = keypair_from_seed(SigningAlgorithm::MlDsa65, &seed);
        assert_eq!(pk1, pk2);
        assert_eq!(
            signing_public_key(SigningAlgorithm::MlDsa65, &sk).unwrap(),
            pk1
        );
        let a = sign_with_algorithm(SigningAlgorithm::MlDsa65, b"m", &sk).unwrap();
        let b = sign_with_algorithm(SigningAlgorithm::MlDsa65, b"m", &sk).unwrap();
        let c = sign_with_algorithm_and_randomness(SigningAlgorithm::MlDsa65, b"m", &sk, &[0; 32])
            .unwrap();
        let d = sign_with_algorithm_and_randomness(SigningAlgorithm::MlDsa65, b"m", &sk, &[0; 32])
            .unwrap();
        assert_eq!(c, d);
        if cfg!(feature = "deterministic-signatures") {
            // The vector generators' feature: the all-zero hedge.
            assert_eq!(a, b);
            assert_eq!(a, c);
        } else {
            assert_ne!(a, b, "production signing must be hedged");
        }
    }

    /// Our signatures are FIPS 204 ML-DSA.Sign with an empty context, so an
    /// independent implementation verifies them, and we verify its output.
    #[test]
    fn test_ml_dsa_interoperates_with_fips204_crate() {
        use fips204::ml_dsa_65;
        use fips204::traits::{KeyGen, SerDes, Signer as _, Verifier as _};
        let (pk, sk) = keypair_from_seed(SigningAlgorithm::MlDsa65, &[5u8; 32]);
        let (their_pk, their_sk) = ml_dsa_65::KG::keygen_from_seed(&[5u8; 32]);
        assert_eq!(
            their_pk.clone().into_bytes().to_vec(),
            pk,
            "same seed, same key"
        );

        let ours = sign_with_algorithm(SigningAlgorithm::MlDsa65, b"interop", &sk).unwrap();
        let ours: [u8; ML_DSA_65_SIGNATURE_LEN] = ours.try_into().unwrap();
        assert!(their_pk.verify(b"interop", &ours, &[]));

        let theirs = their_sk.try_sign(b"interop", &[]).unwrap();
        assert!(verify_with_algorithm(SigningAlgorithm::MlDsa65, b"interop", &theirs, &pk).is_ok());
    }

    #[test]
    fn test_classical_signatures_stop_at_the_sunset() {
        use time::OffsetDateTime;
        let (vk, sk) = generate_ed25519_keypair();
        let sig = sign(b"m", &sk);
        let before = OffsetDateTime::from_unix_timestamp(CLASSICAL_SUNSET_UNIX - 1).unwrap();
        let at = OffsetDateTime::from_unix_timestamp(CLASSICAL_SUNSET_UNIX).unwrap();
        assert!(verify_with_algorithm_at(
            SigningAlgorithm::Ed25519,
            b"m",
            &sig,
            vk.as_bytes(),
            &before
        )
        .is_ok());
        assert!(matches!(
            verify_with_algorithm_at(SigningAlgorithm::Ed25519, b"m", &sig, vk.as_bytes(), &at),
            Err(CryptoError::UnsupportedAlgorithm(_))
        ));
        assert!(!SigningAlgorithm::all_supported_at(&at).contains(&KeyAlgorithm::Ed25519));
    }

    #[test]
    fn test_x_wing_keys_from_seed_are_stable() {
        let (pk1, sk) = kem_keypair_from_seed(&[8u8; 32]);
        let (pk2, _) = kem_keypair_from_seed(&[8u8; 32]);
        assert_eq!(pk1, pk2);
        assert_eq!(pk1.len(), X_WING_PUBLIC_KEY_LEN);
        assert_eq!(kem_public_key(&KeyAlgorithm::XWing, &sk).unwrap(), pk1);
    }

    #[test]
    fn test_resolve_aead_suite_defaults_to_baseline() {
        assert_eq!(resolve_aead_suite(None), AeadSuite::Aes256Gcm);
        assert_eq!(
            resolve_aead_suite(Some(&AeadSuite::Chacha20Poly1305)),
            AeadSuite::Chacha20Poly1305
        );
    }

    #[test]
    fn test_hash_password_roundtrip() {
        let phc = hash_password("correct horse battery staple").unwrap();
        assert!(phc.starts_with("$argon2id$"));
        assert!(verify_password("correct horse battery staple", &phc));
        assert!(!verify_password("wrong password", &phc));
    }

    #[test]
    fn test_hash_password_salts_are_unique() {
        // Same password hashed twice must yield different PHC strings (random
        // salt), but both must verify.
        let a = hash_password("same-password").unwrap();
        let b = hash_password("same-password").unwrap();
        assert_ne!(a, b);
        assert!(verify_password("same-password", &a));
        assert!(verify_password("same-password", &b));
    }

    #[test]
    fn test_hash_password_no_72_byte_truncation() {
        // Two passwords identical in their first 72 bytes but differing after
        // must NOT verify against each other — the bug bcrypt's 72-byte limit
        // caused. Argon2id hashes the whole input.
        let base = "a".repeat(72);
        let phc = hash_password(&format!("{base}-suffix-one")).unwrap();
        assert!(verify_password(&format!("{base}-suffix-one"), &phc));
        assert!(!verify_password(&format!("{base}-suffix-two"), &phc));
    }

    #[test]
    fn test_aead_suite_kdf_labels_are_fixed() {
        assert_eq!(AeadSuite::Aes256Gcm.kdf_label(), "aes-256-gcm");
        assert_eq!(AeadSuite::Chacha20Poly1305.kdf_label(), "chacha20-poly1305");
    }

    #[test]
    fn test_aead_suite_select_supported_prefers_first() {
        let advertised = vec![AeadSuite::Chacha20Poly1305, AeadSuite::Aes256Gcm];
        assert_eq!(
            AeadSuite::select_supported(&advertised),
            Some(AeadSuite::Chacha20Poly1305)
        );
        assert_eq!(AeadSuite::select_supported(&[]), None);
    }

    #[test]
    fn test_verify_password_rejects_malformed_hash() {
        // A non-PHC string (e.g. a legacy bcrypt hash, or garbage) must return
        // false rather than panic — scheme detection lives in the caller.
        assert!(!verify_password("anything", "not-a-phc-string"));
        assert!(!verify_password(
            "anything",
            "$2b$12$abcdefghijklmnopqrstuv"
        ));
        assert!(!verify_password("anything", ""));
    }
}
