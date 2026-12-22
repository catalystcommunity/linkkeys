"""Known-answer tests for the post-quantum primitives, from
`crates/liblinkkeys/tests/data/pq_known_answers.json`: NIST ACVP ML-DSA-65
key generation and signature verification, and the X-Wing
(draft-connolly-cfrg-xwing-kem-06) key generation and decapsulation.

X-Wing encapsulation with a fixed `eseed` is not tested: `cryptography` has
no derandomized ML-KEM encapsulation. A round trip with random encapsulation
is tested instead."""

import json
from pathlib import Path

import pytest

from linkkeys_local_rp import crypto
from linkkeys_local_rp.generated.types import KeyAlgorithm

KAT = json.loads(
    (Path(__file__).resolve().parents[4] / "crates" / "liblinkkeys" / "tests" / "data" / "pq_known_answers.json").read_text()
)


@pytest.mark.parametrize("case", KAT["ml_dsa_65_keygen"]["cases"], ids=lambda c: str(c["tcId"]))
def test_ml_dsa_65_keygen(case):
    public, _ = crypto.signing_keypair_from_seed(bytes.fromhex(case["seed"]))
    assert public.hex().upper() == case["pk"].upper()


@pytest.mark.parametrize("case", KAT["ml_dsa_65_sigver"]["cases"], ids=lambda c: str(c["tcId"]))
def test_ml_dsa_65_sigver(case):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PublicKey

    # The ACVP cases carry a context string, so this test calls the
    # library directly; LinkKeys itself always uses the empty context.
    try:
        MLDSA65PublicKey.from_public_bytes(bytes.fromhex(case["pk"])).verify(
            bytes.fromhex(case["signature"]), bytes.fromhex(case["message"]), bytes.fromhex(case["context"])
        )
        passed = True
    except (InvalidSignature, ValueError):
        passed = False
    assert passed == case["testPassed"], case["reason"]


@pytest.mark.parametrize("case", KAT["x_wing"]["cases"])
def test_x_wing_keygen_and_decapsulation(case):
    seed = bytes.fromhex(case["seed"])
    public, _ = crypto.kem_keypair_from_seed(seed)
    assert public == bytes.fromhex(case["pk"])
    shared, recipient = crypto.kem_decapsulate(KeyAlgorithm.X_WING, bytes.fromhex(case["ct"]), seed)
    assert shared == bytes.fromhex(case["ss"])
    assert recipient == public


def test_x_wing_round_trip_and_rejections():
    public, seed = crypto.generate_kem_keypair()
    ct, shared = crypto.kem_encapsulate(KeyAlgorithm.X_WING, public)
    assert len(ct) == crypto.X_WING_CIPHERTEXT_LEN
    assert crypto.kem_decapsulate(KeyAlgorithm.X_WING, ct, seed)[0] == shared
    with pytest.raises(crypto.DecryptionFailed):
        crypto.kem_decapsulate(KeyAlgorithm.X_WING, ct[:-1], seed)
    with pytest.raises(crypto.UnsupportedAlgorithm):
        crypto.kem_decapsulate(KeyAlgorithm.X_25519, ct, seed)
    # An all-zero X25519 part is non-contributory.
    with pytest.raises(crypto.DecryptionFailed):
        crypto.kem_decapsulate(KeyAlgorithm.X_WING, ct[:1088] + bytes(32), seed)


def test_ml_dsa_signatures_are_hedged_and_verify():
    public, seed = crypto.generate_signing_keypair()
    a = crypto.sign_with_algorithm(crypto.SigningAlgorithm.ML_DSA_65, b"m", seed)
    b = crypto.sign_with_algorithm(crypto.SigningAlgorithm.ML_DSA_65, b"m", seed)
    assert a != b
    for sig in (a, b):
        crypto.verify_with_algorithm(crypto.SigningAlgorithm.ML_DSA_65, b"m", sig, public)


def test_ed25519_verifies_only_before_the_classical_sunset():
    from datetime import datetime, timezone

    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    sk = Ed25519PrivateKey.from_private_bytes(bytes([5] * 32))
    public = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    sig = sk.sign(b"m")
    before = datetime.fromtimestamp(crypto.CLASSICAL_SUNSET_UNIX - 1, timezone.utc)
    at = datetime.fromtimestamp(crypto.CLASSICAL_SUNSET_UNIX, timezone.utc)
    crypto.verify_with_algorithm(crypto.SigningAlgorithm.ED25519, b"m", sig, public, before)
    with pytest.raises(crypto.UnsupportedAlgorithm):
        crypto.verify_with_algorithm(crypto.SigningAlgorithm.ED25519, b"m", sig, public, at)
    # This SDK never makes an Ed25519 signature.
    with pytest.raises(crypto.UnsupportedAlgorithm):
        crypto.sign_with_algorithm(crypto.SigningAlgorithm.ED25519, b"m", bytes([5] * 32))
