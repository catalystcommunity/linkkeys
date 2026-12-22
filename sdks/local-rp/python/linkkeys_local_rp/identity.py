"""`generate_local_rp_identity` and the raw-byte storage helpers (design doc:
"SDK API Shape", "Byte Storage Helpers").

A local RP identity is exactly one ML-DSA-65 signing keypair, one X-Wing
encryption keypair, and a self-signed `SignedLocalRpDescriptor` binding them
together. Each private key is a 32-byte seed. There is no continuity story
across rotation — generating a new identity means a new fingerprint, full
stop.

Re-key on upgrade (docs/post-quantum-migration.md, D14): a bundle from an
SDK before the post-quantum release holds Ed25519 + X25519 keys.
`local_rp_identity_from_bytes` refuses it with `ClassicalIdentity`, and
`load_local_rp_identity` makes a new identity in its place.

Security note (design doc, "Byte Storage Helpers"): the private key fields
in `LocalRpKeyMaterial` do not directly identify a user, but they control
this app's entire local RP identity — anyone holding them can sign login
requests and redeem claim tickets as this app. Store them with ordinary
application-secret care (the same care as a database credential or API
key), not merely as configuration.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import List, Optional

from . import crypto, local_rp
from .generated import codec as _codec  # noqa: F401  (side effect: attaches to_cbor/from_cbor)
from .generated.types import SignedLocalRpDescriptor
from .timeutil import to_utc

# Default local RP key lifetime: 10 years (design doc, "One Signing Key and
# One Encryption Key" — "Default lifetime: 10 years. Rotation is a
# deliberate operator event.").
DEFAULT_LIFETIME = timedelta(days=3650)


class IdentityError(Exception):
    pass


class ClassicalIdentity(IdentityError):
    """The stored identity bundle holds classical keys (Ed25519 signing,
    X25519 encryption). Use `load_local_rp_identity` to re-key it."""

    def __init__(self) -> None:
        super().__init__("stored local RP identity has classical keys; make a new identity")


@dataclass
class GenerateLocalRpIdentityConfig:
    """Input to `generate_local_rp_identity`. Big-config, single struct, per
    the design doc's "SDK API Shape" ("Every SDK should have big-config,
    single-function APIs first")."""

    app_name: str
    now: datetime
    local_domain_hint: Optional[str] = None
    # AEAD suites this app can decrypt callbacks with, in preference order.
    # Defaults to both registry suites when None.
    supported_suites: Optional[List[crypto.AeadSuite]] = None
    # Key/descriptor lifetime from `now`. Defaults to DEFAULT_LIFETIME (10
    # years) when None.
    lifetime: Optional[timedelta] = None


@dataclass
class LocalRpKeyMaterial:
    """A local RP's full key material: signing keypair, encryption keypair,
    the self-signed descriptor binding them (which also carries `app_name`,
    `local_domain_hint`, `supported_suites`, and the created/expires
    timestamps), and the identity fingerprint.

    Private key fields are 32-byte seeds (ML-DSA-65 and X-Wing) — see the
    module docs' security note before persisting them."""

    signing_private_key: bytes
    signing_public_key: bytes
    encryption_private_key: bytes
    encryption_public_key: bytes
    descriptor: SignedLocalRpDescriptor
    fingerprint: str


def generate_local_rp_identity(config: GenerateLocalRpIdentityConfig) -> LocalRpKeyMaterial:
    """`generate_local_rp_identity(config) -> LocalRpKeyMaterial` (design
    doc, "SDK API Shape"). Generates a fresh ML-DSA-65 signing keypair and a
    *separate* X-Wing encryption keypair (never algebraically derived — see
    the design doc's "Encryption Key Is Separate, Not Derived"), builds and
    self-signs the `SignedLocalRpDescriptor` binding them, and returns
    everything the app needs to persist."""
    if not config.app_name.strip():
        raise IdentityError("app_name must not be empty")

    signing_public_key, signing_private_key = crypto.generate_signing_keypair()
    encryption_public_key, encryption_private_key = crypto.generate_kem_keypair()

    suites = config.supported_suites if config.supported_suites is not None else crypto.all_supported_aead_suites()
    if not suites:
        raise IdentityError("supported_suites must not be empty")

    lifetime = config.lifetime if config.lifetime is not None else DEFAULT_LIFETIME
    created_at = to_utc(config.now)
    expires_at = to_utc(config.now + lifetime)

    descriptor = local_rp.build_local_rp_descriptor(
        config.app_name,
        config.local_domain_hint,
        signing_public_key,
        encryption_public_key,
        list(suites),
        created_at,
        expires_at,
    )
    fingerprint = descriptor.fingerprint
    signed_descriptor = local_rp.sign_local_rp_descriptor(descriptor, signing_private_key)

    return LocalRpKeyMaterial(
        signing_private_key=signing_private_key,
        signing_public_key=signing_public_key,
        encryption_private_key=encryption_private_key,
        encryption_public_key=encryption_public_key,
        descriptor=signed_descriptor,
        fingerprint=fingerprint,
    )


# ---------------------------------------------------------------------
# Byte storage helpers (design doc: "Byte Storage Helpers")
# ---------------------------------------------------------------------


def signing_key_to_bytes(key: bytes) -> bytes:
    """A signing key (32-byte private seed or 1952-byte ML-DSA-65 public key)
    -> bytes. Trivial, but provided so callers never invent their own
    encoding."""
    return bytes(key)


def signing_key_from_bytes(data: bytes) -> bytes:
    if len(data) not in (crypto.PRIVATE_KEY_SEED_LEN, crypto.ML_DSA_65_PUBLIC_KEY_LEN):
        raise IdentityError(f"signing key must be a 32-byte seed or a 1952-byte public key, got {len(data)}")
    return bytes(data)


def encryption_key_to_bytes(key: bytes) -> bytes:
    """An encryption key (32-byte private seed or 1216-byte X-Wing public
    key) -> bytes."""
    return bytes(key)


def encryption_key_from_bytes(data: bytes) -> bytes:
    if len(data) not in (crypto.PRIVATE_KEY_SEED_LEN, crypto.X_WING_PUBLIC_KEY_LEN):
        raise IdentityError(f"encryption key must be a 32-byte seed or a 1216-byte public key, got {len(data)}")
    return bytes(data)


def fingerprint_to_string(fp: str) -> str:
    """The canonical fingerprint string form — a pass-through, since in this
    SDK the fingerprint IS a hex string already (design doc: "fingerprint:
    hex string ... the existing LinkKeys fingerprint format, everywhere,
    with no bytes variant")."""
    return fp


def fingerprint_from_string(s: str) -> str:
    """Parse/validate a fingerprint string: exactly 64 lowercase-normalized
    hex characters (a SHA-256 digest). Rejects anything else so a malformed
    value can never silently pass as a pin or an identity."""
    from . import dns as dns_mod

    if dns_mod.is_valid_fingerprint(s):
        return s.lower()
    raise IdentityError(f"not a valid fingerprint (want 64 hex chars): {s!r}")


# Magic prefix for the identity-bundle byte format below. This is an
# SDK-local storage convenience, NOT a protocol wire format — nothing in
# the design doc's Wire Precision governs it, and no conformance vector
# covers it. `LKI2` holds ML-DSA-65 + X-Wing seeds. The same magic and
# layout as the Rust SDK.
_IDENTITY_BUNDLE_MAGIC = b"LKI2"
# The magic of a bundle from an SDK before the post-quantum release:
# Ed25519 + X25519 seeds, same layout. `load_local_rp_identity` re-keys it.
_CLASSICAL_IDENTITY_BUNDLE_MAGIC = b"LKI1"
_BUNDLE_HEADER_LEN = 4 + 32 + 32 + 4


def local_rp_identity_to_bytes(identity: LocalRpKeyMaterial) -> bytes:
    """`local_rp_identity_to_bytes(identity) -> bytes` (design doc, "SDK API
    Shape" + "Byte Storage Helpers": "identity bundle"). Packs both private
    seeds and the signed descriptor (which already carries both public keys,
    `app_name`, `local_domain_hint`, `supported_suites`, and the
    created/expires timestamps) into one opaque blob an app can store as a
    single secret/config value. Layout: `MAGIC(4) ||
    signing_private_key(32) || encryption_private_key(32) ||
    descriptor_len(4, BE) || descriptor_cbor`."""
    descriptor_bytes = identity.descriptor.to_cbor()
    out = bytearray()
    out += _IDENTITY_BUNDLE_MAGIC
    out += identity.signing_private_key
    out += identity.encryption_private_key
    out += struct.pack(">I", len(descriptor_bytes))
    out += descriptor_bytes
    return bytes(out)


def local_rp_identity_from_bytes(data: bytes) -> LocalRpKeyMaterial:
    """The inverse of `local_rp_identity_to_bytes`. The public keys and the
    fingerprint come from the embedded descriptor. The function checks that
    the descriptor names ML-DSA-65 and X-Wing and that both public keys come
    from the stored seeds, so a damaged or mixed-up bundle fails here and not
    at first use. It does no signature or expiry check (that is
    `check_expirations`'s and the protocol verification chain's job).

    A classical bundle (from an SDK before the post-quantum release) raises
    `ClassicalIdentity`. Use `load_local_rp_identity` to re-key it."""
    if len(data) < _BUNDLE_HEADER_LEN:
        raise IdentityError("identity bundle too short")
    if data[0:4] == _CLASSICAL_IDENTITY_BUNDLE_MAGIC:
        raise ClassicalIdentity()
    if data[0:4] != _IDENTITY_BUNDLE_MAGIC:
        raise IdentityError("identity bundle has an unrecognized magic prefix")

    signing_private_key = bytes(data[4:36])
    encryption_private_key = bytes(data[36:68])
    (descriptor_len,) = struct.unpack(">I", data[68:72])
    descriptor_bytes = data[_BUNDLE_HEADER_LEN : _BUNDLE_HEADER_LEN + descriptor_len]
    if len(descriptor_bytes) != descriptor_len:
        raise IdentityError("identity bundle descriptor length exceeds available bytes")

    try:
        signed_descriptor = SignedLocalRpDescriptor.from_cbor(descriptor_bytes)
    except Exception as e:  # noqa: BLE001
        raise IdentityError(f"identity bundle descriptor: {e}") from e

    from .generated.types import LocalRpDescriptor

    try:
        descriptor = LocalRpDescriptor.from_cbor(signed_descriptor.descriptor)
    except Exception as e:  # noqa: BLE001
        raise IdentityError(f"identity bundle descriptor payload: {e}") from e

    if (
        descriptor.signing_algorithm != local_rp.LOCAL_RP_SIGNING_ALGORITHM.key_algorithm()
        or descriptor.encryption_algorithm != crypto.CURRENT_KEM_ALGORITHM
    ):
        raise ClassicalIdentity()
    signing_public_key = crypto.signing_public_key(local_rp.LOCAL_RP_SIGNING_ALGORITHM, signing_private_key)
    encryption_public_key = crypto.kem_public_key(crypto.CURRENT_KEM_ALGORITHM, encryption_private_key)
    if signing_public_key != descriptor.signing_public_key or encryption_public_key != descriptor.encryption_public_key:
        raise IdentityError("identity bundle private keys do not match its descriptor")

    return LocalRpKeyMaterial(
        signing_private_key=signing_private_key,
        signing_public_key=signing_public_key,
        encryption_private_key=encryption_private_key,
        encryption_public_key=encryption_public_key,
        descriptor=signed_descriptor,
        fingerprint=descriptor.fingerprint,
    )


@dataclass
class LoadedLocalRpIdentity:
    """What `load_local_rp_identity` returns.

    `replaced_fingerprint` is not None when the stored bundle was classical
    and the call made a new identity. It is the fingerprint of the old
    identity, so the operator can revoke it at the IDP. When it is set, the
    app must save `identity` (`local_rp_identity_to_bytes`) and only then
    delete the old bundle."""

    identity: LocalRpKeyMaterial
    replaced_fingerprint: Optional[str]


def load_local_rp_identity(data: bytes, config: GenerateLocalRpIdentityConfig) -> LoadedLocalRpIdentity:
    """Load a stored identity bundle, and re-key it when it is classical
    (docs/post-quantum-migration.md, D14). Call it at each start of the app.

    - A post-quantum bundle loads as `local_rp_identity_from_bytes` loads
      it. `config` is not used.
    - A classical bundle (Ed25519 + X25519, from an older SDK) is not
      deleted and not changed. The function makes a new ML-DSA-65 + X-Wing
      identity from `config` and returns it with the old fingerprint. The
      app saves the new bundle first, then deletes the old one. On the next
      login, the IDP shows the new descriptor, and the operator approves it
      again.
    - Any other bad bundle is an error. The function never replaces a bundle
      that it cannot read: that can be damage, not an old format."""
    try:
        return LoadedLocalRpIdentity(identity=local_rp_identity_from_bytes(data), replaced_fingerprint=None)
    except ClassicalIdentity:
        replaced = _classical_bundle_fingerprint(data)
        return LoadedLocalRpIdentity(identity=generate_local_rp_identity(config), replaced_fingerprint=replaced)


def _classical_bundle_fingerprint(data: bytes) -> Optional[str]:
    """The fingerprint of a classical bundle's Ed25519 signing key, or None
    when the bundle is too short to hold a seed."""
    seed = data[4:36]
    if len(seed) != 32:
        return None
    try:
        return crypto.fingerprint(crypto.signing_public_key(crypto.SigningAlgorithm.ED25519, seed))
    except crypto.CryptoError:
        return None
