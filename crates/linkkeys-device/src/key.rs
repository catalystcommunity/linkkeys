//! The device private key file.
//!
//! Format: `MAGIC` (5 bytes), then one kind byte, then the body.
//!
//! - kind `0`: not encrypted. The body is the 32-byte seed.
//! - kind `1`: encrypted with a passphrase. The body is the output of
//!   [`liblinkkeys::crypto::encrypt_private_key`] (Argon2id key derivation,
//!   AES-256-GCM; the domain keys use the same function).
//!
//! The seed is an ML-DSA-65 seed for an enrollment made by this version, or an
//! Ed25519 seed for an enrollment from before the post-quantum migration. The
//! algorithm is in the enrollment record, not in the key file.

use crate::Error;
use liblinkkeys::crypto::SigningAlgorithm;
use liblinkkeys::generated::types::KeyAlgorithm;
use zeroize::Zeroizing;

const MAGIC: &[u8; 5] = b"LKDK1";
const KIND_PLAIN: u8 = 0;
const KIND_PASSPHRASE: u8 = 1;
const SEED_LEN: usize = 32;

/// A private key seed. Zeroed when dropped.
pub(crate) type Seed = Zeroizing<[u8; SEED_LEN]>;

/// The algorithm of a new device key.
pub(crate) const ALGORITHM: SigningAlgorithm = liblinkkeys::crypto::CURRENT_SIGNING_ALGORITHM;

/// Make a new device key pair ([`ALGORITHM`]): the seed and the public key.
pub(crate) fn generate() -> (Seed, Vec<u8>) {
    let (public_key, private_key) = liblinkkeys::crypto::generate_keypair(ALGORITHM);
    let private_key = Zeroizing::new(private_key);
    let mut seed = Zeroizing::new([0u8; SEED_LEN]);
    seed.copy_from_slice(&private_key);
    (seed, public_key)
}

/// The public key of `seed` for `algorithm`. `None` when the algorithm cannot
/// sign.
pub(crate) fn public_key_of(algorithm: KeyAlgorithm, seed: &Seed) -> Option<Vec<u8>> {
    let algorithm = SigningAlgorithm::from_key_algorithm(&algorithm)?;
    liblinkkeys::crypto::signing_public_key(algorithm, seed.as_slice()).ok()
}

/// Encode a key file. With a passphrase the seed is encrypted.
pub(crate) fn encode(seed: &Seed, passphrase: Option<&[u8]>) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(MAGIC.len() + 1 + 128);
    out.extend_from_slice(MAGIC);
    match passphrase {
        Some(passphrase) => {
            if passphrase.is_empty() {
                return Err(Error::EmptyPassphrase);
            }
            let blob = liblinkkeys::crypto::encrypt_private_key(seed.as_slice(), passphrase)
                .map_err(|e| Error::Codec(format!("could not encrypt the device key: {e}")))?;
            out.push(KIND_PASSPHRASE);
            out.extend_from_slice(&blob);
        }
        None => {
            out.push(KIND_PLAIN);
            out.extend_from_slice(seed.as_slice());
        }
    }
    Ok(out)
}

/// True when the key file bytes are an encrypted key. `None` when the bytes
/// are not a key file.
pub(crate) fn is_encrypted(bytes: &[u8]) -> Option<bool> {
    if bytes.len() <= MAGIC.len() || &bytes[..MAGIC.len()] != MAGIC {
        return None;
    }
    match bytes[MAGIC.len()] {
        KIND_PLAIN => Some(false),
        KIND_PASSPHRASE => Some(true),
        _ => None,
    }
}

/// Decode a key file.
pub(crate) fn decode(bytes: &[u8], passphrase: Option<&[u8]>) -> Result<Seed, DecodeError> {
    let encrypted = is_encrypted(bytes).ok_or(DecodeError::Format)?;
    let body = &bytes[MAGIC.len() + 1..];
    if !encrypted {
        let seed: [u8; SEED_LEN] = body.try_into().map_err(|_| DecodeError::Format)?;
        return Ok(Zeroizing::new(seed));
    }
    let passphrase = passphrase.ok_or(DecodeError::Key(Error::PassphraseRequired))?;
    if passphrase.is_empty() {
        return Err(DecodeError::Key(Error::EmptyPassphrase));
    }
    let plain = liblinkkeys::crypto::decrypt_private_key(body, passphrase)
        .map_err(|_| DecodeError::Key(Error::WrongPassphrase))?;
    let seed: [u8; SEED_LEN] = plain
        .as_slice()
        .try_into()
        .map_err(|_| DecodeError::Format)?;
    Ok(Zeroizing::new(seed))
}

pub(crate) enum DecodeError {
    /// The bytes are not a key file.
    Format,
    /// The key file is good, but the passphrase is missing or wrong.
    Key(Error),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_round_trip() {
        let (seed, public_key) = generate();
        let bytes = encode(&seed, None).unwrap();
        assert_eq!(is_encrypted(&bytes), Some(false));
        let back = decode(&bytes, None).ok().unwrap();
        assert_eq!(*back, *seed);
        assert_eq!(
            public_key_of(ALGORITHM.key_algorithm(), &back),
            Some(public_key)
        );
        // A passphrase is ignored for a plain key.
        assert!(decode(&bytes, Some(b"x")).is_ok());
    }

    #[test]
    fn encrypted_round_trip_and_wrong_passphrase() {
        let (seed, _) = generate();
        let bytes = encode(&seed, Some(b"correct horse")).unwrap();
        assert_eq!(is_encrypted(&bytes), Some(true));
        // The seed is not in the file.
        assert!(!bytes.windows(seed.len()).any(|w| w == seed.as_slice()));
        let back = decode(&bytes, Some(b"correct horse")).ok().unwrap();
        assert_eq!(*back, *seed);
        assert!(matches!(
            decode(&bytes, Some(b"wrong")),
            Err(DecodeError::Key(Error::WrongPassphrase))
        ));
        assert!(matches!(
            decode(&bytes, None),
            Err(DecodeError::Key(Error::PassphraseRequired))
        ));
        assert!(matches!(
            decode(&bytes, Some(b"")),
            Err(DecodeError::Key(Error::EmptyPassphrase))
        ));
    }

    #[test]
    fn an_empty_passphrase_is_refused_for_encryption() {
        let (seed, _) = generate();
        assert!(matches!(
            encode(&seed, Some(b"")),
            Err(Error::EmptyPassphrase)
        ));
    }

    #[test]
    fn other_bytes_are_not_a_key_file() {
        assert_eq!(is_encrypted(b""), None);
        assert_eq!(is_encrypted(b"LKDK1"), None);
        assert_eq!(is_encrypted(b"LKDK1\x07abc"), None);
        assert!(matches!(
            decode(b"LKDK1\x00short", None),
            Err(DecodeError::Format)
        ));
    }
}
