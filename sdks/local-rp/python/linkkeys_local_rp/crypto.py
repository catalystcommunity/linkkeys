"""Crypto primitives for the local-RP SDK.

Mirrors `crates/liblinkkeys/src/crypto.rs` for exactly the pieces this SDK
needs. Every function here is pure: no I/O, no network, no filesystem. This
matches the discipline of liblinkkeys and keeps this module easy to test
against the conformance vectors.

Algorithms (docs/post-quantum-migration.md §1):

- Signatures: ML-DSA-65 (FIPS 204, pure mode, empty context). The private
  key is the 32-byte seed xi. Signing is hedged (randomized). Ed25519
  signatures verify only before `CLASSICAL_SUNSET_UNIX`, like liblinkkeys.
- Encryption: the X-Wing hybrid KEM (draft-connolly-cfrg-xwing-kem-06),
  built here from ML-KEM-768 + X25519 + SHA3-256. The private key is the
  32-byte X-Wing seed.
- AEAD: AES-256-GCM, ChaCha20-Poly1305. KDF: HKDF-SHA256.

Dependency justification (AGENTS.md "every dependency is a liability"):
`cryptography` is the de facto standard, maintained, audited Python crypto
library. Release 47 and later give ML-DSA-65 and ML-KEM-768 (on OpenSSL 3.5
or later, which its wheels bundle). The standard library has none of these
primitives. SHAKE256 and SHA3-256 come from `hashlib`.
"""

from __future__ import annotations

import hashlib
import hmac
import os
from datetime import datetime, timezone
from enum import Enum
from typing import List, Optional, Tuple

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .generated.types import AeadSuite as _GeneratedAeadSuite
from .generated.types import KeyAlgorithm, KeyUsage

ALGORITHM_ED25519 = "ed25519"
ALGORITHM_ML_DSA_65 = "ml_dsa_65"
ALGORITHM_X_WING = "x_wing"

AEAD_SUITE_AES_256_GCM = "aes-256-gcm"
AEAD_SUITE_CHACHA20_POLY1305 = "chacha20-poly1305"

# After this instant (2027-01-21T00:00:00Z) an Ed25519 signature does not
# verify (`liblinkkeys::crypto::CLASSICAL_SUNSET_UNIX`).
CLASSICAL_SUNSET_UNIX = 1_800_489_600

PRIVATE_KEY_SEED_LEN = 32
ML_DSA_65_PUBLIC_KEY_LEN = 1952
ML_DSA_65_SIGNATURE_LEN = 3309
ED25519_PUBLIC_KEY_LEN = 32

_ML_KEM_768_PUBLIC_KEY_LEN = 1184
_ML_KEM_768_CIPHERTEXT_LEN = 1088
_X25519_LEN = 32
X_WING_PUBLIC_KEY_LEN = _ML_KEM_768_PUBLIC_KEY_LEN + _X25519_LEN  # 1216
X_WING_CIPHERTEXT_LEN = _ML_KEM_768_CIPHERTEXT_LEN + _X25519_LEN  # 1120
X_WING_ENCAPSULATION_RANDOMNESS_LEN = 64

# draft-connolly-cfrg-xwing-kem-06 §5.3: the 6 ASCII bytes `\.//^\`.
_X_WING_LABEL = b"\\.//^\\"


class CryptoError(Exception):
    """Base class for every crypto-layer failure in this module."""


class SigningFailed(CryptoError):
    pass


class VerificationFailed(CryptoError):
    pass


class UnsupportedAlgorithm(CryptoError):
    def __init__(self, algorithm: str):
        super().__init__(f"unsupported algorithm: {algorithm}")
        self.algorithm = algorithm


class EncryptionFailed(CryptoError):
    pass


class DecryptionFailed(CryptoError):
    pass


class InvalidKeyLength(CryptoError):
    pass


class SigningAlgorithm(str, Enum):
    """The signing algorithms, mirroring `liblinkkeys::crypto::SigningAlgorithm`.
    `ML_DSA_65` is the current algorithm: every key this SDK makes uses it.
    `ED25519` exists only to verify classical signatures before
    `CLASSICAL_SUNSET_UNIX`."""

    ML_DSA_65 = ALGORITHM_ML_DSA_65
    ED25519 = ALGORITHM_ED25519

    @staticmethod
    def parse_str(s: str) -> Optional["SigningAlgorithm"]:
        try:
            return SigningAlgorithm(s)
        except ValueError:
            return None

    def as_str(self) -> str:
        return self.value

    def key_algorithm(self) -> KeyAlgorithm:
        return KeyAlgorithm(self.value)

    def is_classical(self) -> bool:
        return self == SigningAlgorithm.ED25519

    @staticmethod
    def all_supported() -> List[str]:
        return [ALGORITHM_ML_DSA_65, ALGORITHM_ED25519]


# The algorithm of every signing key this SDK makes.
CURRENT_SIGNING_ALGORITHM = SigningAlgorithm.ML_DSA_65
# The KEM of every encryption key this SDK makes.
CURRENT_KEM_ALGORITHM = KeyAlgorithm.X_WING


def classical_accepted_at(now: datetime) -> bool:
    """True while an Ed25519 signature may still verify."""
    return now.timestamp() < CLASSICAL_SUNSET_UNIX


# The negotiated AEAD suite registry (design doc, "AEAD suite registry") is
# the CSIL `AeadSuite` enum: on the wire it is a CBOR unsigned integer
# (1 = aes-256-gcm, 2 = chacha20-poly1305). `aes-256-gcm` is
# mandatory-to-implement; `chacha20-poly1305` is optional.
AeadSuite = _GeneratedAeadSuite

_AEAD_KDF_LABELS = {
    _GeneratedAeadSuite.AES_256_GCM: AEAD_SUITE_AES_256_GCM,
    _GeneratedAeadSuite.CHACHA_20_POLY_1305: AEAD_SUITE_CHACHA20_POLY1305,
}
_AEAD_BY_KDF_LABEL = {label: suite for suite, label in _AEAD_KDF_LABELS.items()}


def aead_suite_kdf_label(suite: AeadSuite) -> str:
    """The suite's text id (`aes-256-gcm`, `chacha20-poly1305`). The local-RP
    callback box binds this text into its KDF context, so it never changes,
    even though the wire header carries the suite as a number
    (`AeadSuite::kdf_label` in liblinkkeys)."""
    return _AEAD_KDF_LABELS[suite]


def aead_suite_from_kdf_label(label: str) -> Optional[AeadSuite]:
    """The suite whose text id is `label`, or None when the text names no
    supported suite."""
    return _AEAD_BY_KDF_LABEL.get(label)


def all_supported_aead_suites() -> List[AeadSuite]:
    """Every AEAD suite this implementation supports, in preference order."""
    return [_GeneratedAeadSuite.AES_256_GCM, _GeneratedAeadSuite.CHACHA_20_POLY_1305]


def select_supported_aead_suite(advertised: List[AeadSuite]) -> Optional[AeadSuite]:
    """Pick the first suite in `advertised` (preference order) this
    implementation supports, so a suite outside the advertised list can
    never be selected."""
    for suite in advertised:
        if suite in _AEAD_KDF_LABELS:
            return suite
    return None


# ---------------------------------------------------------------------
# Signatures
# ---------------------------------------------------------------------


def _seed(private_key_bytes: bytes) -> bytes:
    if len(private_key_bytes) != PRIVATE_KEY_SEED_LEN:
        raise InvalidKeyLength("a private key is a 32-byte seed")
    return bytes(private_key_bytes)


def signing_keypair_from_seed(seed: bytes) -> Tuple[bytes, bytes]:
    """The ML-DSA-65 key pair of a 32-byte seed: (public_key 1952 B, seed)."""
    sk = MLDSA65PrivateKey.from_seed_bytes(_seed(seed))
    return sk.public_key().public_bytes_raw(), bytes(seed)


def generate_signing_keypair() -> Tuple[bytes, bytes]:
    """A new ML-DSA-65 key pair: (public_key, 32-byte private seed)."""
    return signing_keypair_from_seed(os.urandom(PRIVATE_KEY_SEED_LEN))


def signing_public_key(algorithm: SigningAlgorithm, private_key_bytes: bytes) -> bytes:
    """The public key of a private seed."""
    if algorithm == SigningAlgorithm.ML_DSA_65:
        return signing_keypair_from_seed(private_key_bytes)[0]
    if algorithm == SigningAlgorithm.ED25519:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        sk = Ed25519PrivateKey.from_private_bytes(_seed(private_key_bytes))
        return sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    raise UnsupportedAlgorithm(str(algorithm))


def sign_with_algorithm(algorithm: SigningAlgorithm, message: bytes, private_key_bytes: bytes) -> bytes:
    """Sign `message` with a private seed. ML-DSA-65 signs in hedged
    (randomized) mode with an empty context. This SDK never makes Ed25519
    signatures."""
    if algorithm != SigningAlgorithm.ML_DSA_65:
        raise UnsupportedAlgorithm(str(algorithm))
    sk = MLDSA65PrivateKey.from_seed_bytes(_seed(private_key_bytes))
    return sk.sign(message)


def verify_with_algorithm(
    algorithm: SigningAlgorithm,
    message: bytes,
    signature: bytes,
    public_key_bytes: bytes,
    now: Optional[datetime] = None,
) -> None:
    """Raises `VerificationFailed` (or `InvalidKeyLength`,
    `UnsupportedAlgorithm`) on failure; returns None on success. An Ed25519
    signature fails at or after `CLASSICAL_SUNSET_UNIX`; `now` defaults to
    the current time, as in `liblinkkeys::crypto::verify_with_algorithm`."""
    if algorithm == SigningAlgorithm.ML_DSA_65:
        if len(public_key_bytes) != ML_DSA_65_PUBLIC_KEY_LEN:
            raise InvalidKeyLength("ML-DSA-65 public key must be 1952 bytes")
        if len(signature) != ML_DSA_65_SIGNATURE_LEN:
            raise VerificationFailed("signature verification failed")
        try:
            MLDSA65PublicKey.from_public_bytes(public_key_bytes).verify(signature, message)
        except (InvalidSignature, ValueError) as e:
            raise VerificationFailed("signature verification failed") from e
        return
    if algorithm == SigningAlgorithm.ED25519:
        if not classical_accepted_at(now if now is not None else datetime.now(timezone.utc)):
            raise UnsupportedAlgorithm("ed25519 (classical sunset passed)")
        if len(public_key_bytes) != ED25519_PUBLIC_KEY_LEN:
            raise InvalidKeyLength("Ed25519 public key must be 32 bytes")
        try:
            Ed25519PublicKey.from_public_bytes(public_key_bytes).verify(signature, message)
        except (InvalidSignature, ValueError) as e:
            raise VerificationFailed("signature verification failed") from e
        return
    raise UnsupportedAlgorithm(str(algorithm))


def resolve_and_verify(
    algorithm: KeyAlgorithm,
    message: bytes,
    signature: bytes,
    public_key_bytes: bytes,
    now: Optional[datetime] = None,
) -> None:
    """Map a wire `KeyAlgorithm` to a signing algorithm before verifying —
    the entry point for every signed-object verifier. A key algorithm that
    is not a signing algorithm (`x25519`, `x_wing`) is rejected."""
    alg = SigningAlgorithm.parse_str(str(algorithm))
    if alg is None:
        raise UnsupportedAlgorithm(str(algorithm))
    verify_with_algorithm(alg, message, signature, public_key_bytes, now)


def fingerprint(public_key_bytes: bytes) -> str:
    """`sha256(public_key_bytes)` lowercase hex — the canonical LinkKeys
    fingerprint format used everywhere (DNS `fp=`, local RP identity)."""
    return hashlib.sha256(public_key_bytes).hexdigest()


class KeyValidity(str, Enum):
    VALID = "valid"
    REVOKED = "revoked"
    EXPIRED = "expired"
    BAD_EXPIRY = "bad_expiry"


def signing_key_validity(expires_at: datetime, revoked_at: Optional[datetime], now: datetime) -> KeyValidity:
    """`now` is an explicit `datetime` (never read from the system clock in
    this module, mirroring liblinkkeys's WASM-viable discipline). A naive
    `expires_at` has no defined instant, so it is a bad expiry."""
    if revoked_at is not None:
        return KeyValidity.REVOKED
    if not isinstance(expires_at, datetime) or expires_at.tzinfo is None:
        return KeyValidity.BAD_EXPIRY
    return KeyValidity.EXPIRED if now > expires_at else KeyValidity.VALID


def is_signing_key(key_usage: KeyUsage) -> bool:
    """True when a wire `key_usage` marks a signing key."""
    return key_usage == KeyUsage.SIGN


def is_encryption_key(key_usage: KeyUsage) -> bool:
    """True when a wire `key_usage` marks an encryption key."""
    return key_usage == KeyUsage.ENCRYPT


# ---------------------------------------------------------------------
# X-Wing KEM (draft-connolly-cfrg-xwing-kem-06)
# ---------------------------------------------------------------------


def _x_wing_expand(seed: bytes) -> Tuple[MLKEM768PrivateKey, X25519PrivateKey, bytes]:
    """`expandDecapsulationKey`: SHAKE256(seed, 96) gives the ML-KEM-768
    seed (d || z, 64 bytes) and the X25519 private key (32 bytes)."""
    expanded = hashlib.shake_256(_seed(seed)).digest(96)
    sk_m = MLKEM768PrivateKey.from_seed_bytes(expanded[0:64])
    sk_x = X25519PrivateKey.from_private_bytes(expanded[64:96])
    pk = sk_m.public_key().public_bytes_raw() + sk_x.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return sk_m, sk_x, pk


def _x_wing_combiner(ss_m: bytes, ss_x: bytes, ct_x: bytes, pk_x: bytes) -> bytes:
    return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + _X_WING_LABEL).digest()


def _x25519(private: X25519PrivateKey, peer_public: bytes) -> bytes:
    """X25519 that refuses an all-zero (non-contributory) shared secret."""
    try:
        shared = private.exchange(X25519PublicKey.from_public_bytes(peer_public))
    except ValueError as e:
        raise DecryptionFailed("non-contributory KEM ciphertext") from e
    if hmac.compare_digest(shared, b"\x00" * _X25519_LEN):
        raise DecryptionFailed("non-contributory KEM ciphertext")
    return shared


def kem_keypair_from_seed(seed: bytes) -> Tuple[bytes, bytes]:
    """The X-Wing key pair of a 32-byte seed: (public_key 1216 B, seed)."""
    return _x_wing_expand(seed)[2], bytes(seed)


def generate_kem_keypair() -> Tuple[bytes, bytes]:
    """A new X-Wing key pair: (public_key, 32-byte private seed). It is a
    separate key, never derived from the signing key (design doc:
    "Encryption Key Is Separate, Not Derived")."""
    return kem_keypair_from_seed(os.urandom(PRIVATE_KEY_SEED_LEN))


def kem_public_key(algorithm: KeyAlgorithm, private_key_bytes: bytes) -> bytes:
    if algorithm != KeyAlgorithm.X_WING:
        raise UnsupportedAlgorithm(str(algorithm))
    return kem_keypair_from_seed(private_key_bytes)[0]


def kem_encapsulate(algorithm: KeyAlgorithm, recipient_public: bytes) -> Tuple[bytes, bytes]:
    """X-Wing encapsulation with OS randomness. Returns (kem_ciphertext,
    shared_secret). The ML-KEM part comes from `cryptography`, which has no
    derandomized encapsulation, so this SDK cannot reproduce a fixed
    `kem_randomness_hex`; the vectors check the decapsulation side."""
    if algorithm != KeyAlgorithm.X_WING:
        raise UnsupportedAlgorithm(str(algorithm))
    if len(recipient_public) != X_WING_PUBLIC_KEY_LEN:
        raise InvalidKeyLength("X-Wing public key must be 1216 bytes")
    pk_m = recipient_public[:_ML_KEM_768_PUBLIC_KEY_LEN]
    pk_x = recipient_public[_ML_KEM_768_PUBLIC_KEY_LEN:]
    try:
        ss_m, ct_m = MLKEM768PublicKey.from_public_bytes(pk_m).encapsulate()
    except ValueError as e:
        raise EncryptionFailed("invalid X-Wing public key") from e
    ek_x = X25519PrivateKey.generate()
    ct_x = ek_x.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    try:
        ss_x = _x25519(ek_x, pk_x)
    except DecryptionFailed as e:
        raise EncryptionFailed("non-contributory X-Wing public key") from e
    return ct_m + ct_x, _x_wing_combiner(ss_m, ss_x, ct_x, pk_x)


def kem_decapsulate(algorithm: KeyAlgorithm, kem_ciphertext: bytes, recipient_private: bytes) -> Tuple[bytes, bytes]:
    """X-Wing decapsulation with a 32-byte seed. Returns (shared_secret,
    recipient_public_key). Rejects a KEM other than `x_wing`, a ciphertext
    that is not 1120 bytes, and a non-contributory X25519 part. A wrong key
    gives a different shared secret (ML-KEM implicit rejection), so the AEAD
    tag check after it fails."""
    if algorithm != KeyAlgorithm.X_WING:
        raise UnsupportedAlgorithm(str(algorithm))
    if len(kem_ciphertext) != X_WING_CIPHERTEXT_LEN:
        raise DecryptionFailed("invalid KEM ciphertext length")
    sk_m, sk_x, pk = _x_wing_expand(recipient_private)
    ct_m = kem_ciphertext[:_ML_KEM_768_CIPHERTEXT_LEN]
    ct_x = kem_ciphertext[_ML_KEM_768_CIPHERTEXT_LEN:]
    try:
        ss_m = sk_m.decapsulate(ct_m)
    except ValueError as e:
        raise DecryptionFailed("invalid KEM ciphertext") from e
    ss_x = _x25519(sk_x, ct_x)
    pk_x = pk[_ML_KEM_768_PUBLIC_KEY_LEN:]
    return _x_wing_combiner(ss_m, ss_x, ct_x, pk_x), pk


def kem_box_kdf(
    tag: bytes,
    suite: AeadSuite,
    kem: KeyAlgorithm,
    kem_ciphertext: bytes,
    recipient_public: bytes,
    shared_secret: bytes,
) -> Tuple[bytes, bytes]:
    """`liblinkkeys::crypto::kem_box_kdf`. Context = `tag || suite_id_utf8 ||
    kem_id_utf8 || kem_ciphertext || recipient_public` (raw concatenation;
    `kem_id_utf8` is the text id, e.g. `x_wing`). AEAD key =
    HKDF-SHA256(salt=none, ikm=shared_secret).expand(context, 32). Returns
    `(aead_key, context)`; the context is also the AAD prefix."""
    context = (
        tag
        + aead_suite_kdf_label(suite).encode("utf-8")
        + str(kem).encode("utf-8")
        + kem_ciphertext
        + recipient_public
    )
    return hkdf_sha256_expand(shared_secret, context, 32), context


# ---------------------------------------------------------------------
# AEAD / HKDF
# ---------------------------------------------------------------------


def aead_encrypt(suite: AeadSuite, key: bytes, nonce: bytes, aad: bytes, plaintext: bytes) -> bytes:
    """Dispatches to the concrete AEAD implementation. Ciphertext carries the
    16-byte auth tag appended, matching the RustCrypto `aes-gcm` /
    `chacha20poly1305` crates' `Aead::encrypt` output shape exactly."""
    if suite == AeadSuite.AES_256_GCM:
        return AESGCM(key).encrypt(nonce, plaintext, aad)
    if suite == AeadSuite.CHACHA_20_POLY_1305:
        return ChaCha20Poly1305(key).encrypt(nonce, plaintext, aad)
    raise UnsupportedAlgorithm(str(suite))


def aead_decrypt(suite: AeadSuite, key: bytes, nonce: bytes, aad: bytes, ciphertext: bytes) -> bytes:
    try:
        if suite == AeadSuite.AES_256_GCM:
            return AESGCM(key).decrypt(nonce, ciphertext, aad)
        if suite == AeadSuite.CHACHA_20_POLY_1305:
            return ChaCha20Poly1305(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as e:
        raise DecryptionFailed("AEAD authentication failed") from e
    raise UnsupportedAlgorithm(str(suite))


def hkdf_sha256_expand(shared_secret: bytes, info: bytes, length: int = 32) -> bytes:
    """Full HKDF-SHA256 (extract-then-expand), salt=None. `cryptography`'s
    `HKDF` defaults an absent salt to a zero-filled block per RFC 5869,
    exactly matching the Rust `hkdf` crate's `Hkdf::new(None, ikm)`."""
    hkdf = HKDF(algorithm=hashes.SHA256(), length=length, salt=None, info=info)
    return hkdf.derive(shared_secret)
