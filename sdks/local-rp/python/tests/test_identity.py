"""Identity generation, the `LKI2` bundle, and the re-key of a classical
(`LKI1`, Ed25519 + X25519) bundle on upgrade (docs/post-quantum-migration.md,
D14)."""

import struct
from datetime import datetime, timezone

import pytest

from linkkeys_local_rp import (
    ClassicalIdentity,
    GenerateLocalRpIdentityConfig,
    IdentityError,
    crypto,
    generate_local_rp_identity,
    load_local_rp_identity,
    local_rp_identity_from_bytes,
    local_rp_identity_to_bytes,
)
from linkkeys_local_rp.generated.types import KeyAlgorithm, LocalRpDescriptor
from linkkeys_local_rp.local_rp import CTX_LOCAL_RP_DESCRIPTOR, envelope_signature_input

NOW = datetime(2026, 12, 21, 12, 0, tzinfo=timezone.utc)


def _config(name: str = "Test App") -> GenerateLocalRpIdentityConfig:
    return GenerateLocalRpIdentityConfig(app_name=name, now=NOW)


def _classical_bundle(seed: bytes) -> bytes:
    """A bundle as an SDK before the post-quantum release wrote it: `LKI1`,
    an Ed25519 seed, an X25519 key, and a descriptor."""
    descriptor = b"old descriptor bytes"
    return b"LKI1" + seed + bytes([9] * 32) + struct.pack(">I", len(descriptor)) + descriptor


def test_generated_identity_is_ml_dsa_and_x_wing_and_self_signed():
    material = generate_local_rp_identity(_config())
    assert len(material.signing_private_key) == 32
    assert len(material.encryption_private_key) == 32
    assert len(material.signing_public_key) == crypto.ML_DSA_65_PUBLIC_KEY_LEN
    assert len(material.encryption_public_key) == crypto.X_WING_PUBLIC_KEY_LEN
    descriptor = LocalRpDescriptor.from_cbor(material.descriptor.descriptor)
    assert descriptor.signing_algorithm == KeyAlgorithm.ML_DSA_65
    assert descriptor.encryption_algorithm == KeyAlgorithm.X_WING
    assert descriptor.fingerprint == crypto.fingerprint(material.signing_public_key)
    crypto.verify_with_algorithm(
        crypto.SigningAlgorithm.ML_DSA_65,
        envelope_signature_input(CTX_LOCAL_RP_DESCRIPTOR, material.descriptor.descriptor),
        material.descriptor.signature,
        material.signing_public_key,
    )


def test_bundle_round_trips_with_lki2_magic():
    material = generate_local_rp_identity(_config())
    data = local_rp_identity_to_bytes(material)
    assert data[:4] == b"LKI2"
    loaded = local_rp_identity_from_bytes(data)
    assert loaded == material


def test_classical_bundle_is_refused_by_from_bytes():
    with pytest.raises(ClassicalIdentity):
        local_rp_identity_from_bytes(_classical_bundle(bytes([5] * 32)))


def test_load_rekeys_a_classical_bundle_and_reports_the_old_fingerprint():
    seed = bytes([5] * 32)
    old_fingerprint = crypto.fingerprint(crypto.signing_public_key(crypto.SigningAlgorithm.ED25519, seed))
    old = _classical_bundle(seed)
    loaded = load_local_rp_identity(old, _config())
    assert loaded.replaced_fingerprint == old_fingerprint
    assert loaded.identity.fingerprint != old_fingerprint
    assert LocalRpDescriptor.from_cbor(loaded.identity.descriptor.descriptor).app_name == "Test App"
    # The old bundle is not changed: the app deletes it only after it saves
    # the new one.
    assert old == _classical_bundle(seed)

    # The new identity saves and loads again with no second re-key.
    saved = local_rp_identity_to_bytes(loaded.identity)
    again = load_local_rp_identity(saved, _config("Other Name"))
    assert again.replaced_fingerprint is None
    assert again.identity == loaded.identity


def test_load_does_not_replace_a_damaged_bundle():
    data = bytearray(local_rp_identity_to_bytes(generate_local_rp_identity(_config())))
    data[0] ^= 0xFF
    with pytest.raises(IdentityError) as excinfo:
        load_local_rp_identity(bytes(data), _config())
    assert not isinstance(excinfo.value, ClassicalIdentity)


def test_bundle_with_a_wrong_seed_is_refused():
    data = bytearray(local_rp_identity_to_bytes(generate_local_rp_identity(_config())))
    data[4] ^= 0x01
    with pytest.raises(IdentityError, match="do not match"):
        local_rp_identity_from_bytes(bytes(data))
    with pytest.raises(IdentityError):
        local_rp_identity_from_bytes(bytes(data[:10]))
