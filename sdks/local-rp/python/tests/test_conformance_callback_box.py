"""callback_box.json: the local-RP callback sealed box (X-Wing KEM), per
suite, positive and negative (17) cases -- header-field-flip AAD tamper,
unadvertised suite, unknown suite id, wrong KEM ciphertext length, wrong KEM,
wrong recipient key, truncated ciphertext. The positive cases also check the
KEM shared secret and the KDF context on their own."""

from datetime import datetime

import pytest
from conftest import hex_decode

from linkkeys_local_rp import crypto
from linkkeys_local_rp.generated.types import KeyAlgorithm, LocalRpCallbackHeader, LocalRpEncryptedCallback
from linkkeys_local_rp.local_rp import _LOCAL_RP_CALLBACK_BOX_TAG, open_local_rp_callback


def _allowed_suites(case: dict):
    return [crypto.aead_suite_from_kdf_label(s) for s in case["allowed_suites"]]


def _rfc3339(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def test_callback_box_positive_cases_open(callback_box):
    cases = callback_box["positive_cases"]
    assert len(cases) == 2

    for case in cases:
        header_bytes = hex_decode(case["header_cbor_hex"])
        ciphertext = hex_decode(case["ciphertext_hex"])
        decrypt_key = hex_decode(case["decrypt_private_key_hex"])
        allowed = _allowed_suites(case)

        encrypted = LocalRpEncryptedCallback(header=header_bytes, ciphertext=ciphertext)
        header, signed_payload = open_local_rp_callback(encrypted, decrypt_key, allowed)

        assert crypto.aead_suite_kdf_label(header.suite) == case["suite"]
        assert header.fingerprint == case["fingerprint"]
        assert header.nonce == hex_decode(case["nonce_hex"])
        assert header.state == hex_decode(case["state_hex"])
        assert header.issued_at == _rfc3339(case["issued_at"])
        assert header.expires_at == _rfc3339(case["expires_at"])

        plaintext = signed_payload.to_cbor()
        assert plaintext == hex_decode(case["plaintext_cbor_hex"])

        # The KEM and the KDF on their own.
        assert case["kem"] == "x_wing"
        assert header.kem == KeyAlgorithm.X_WING
        assert header.kem.wire_number == case["kem_number"]
        assert header.kem_ciphertext == hex_decode(case["kem_ciphertext_hex"])
        shared, recipient_public = crypto.kem_decapsulate(header.kem, header.kem_ciphertext, decrypt_key)
        assert shared == hex_decode(case["kem_shared_secret_hex"])
        assert recipient_public == hex_decode(case["recipient_public_key_hex"])
        _key, context = crypto.kem_box_kdf(
            _LOCAL_RP_CALLBACK_BOX_TAG, header.suite, header.kem, header.kem_ciphertext, recipient_public, shared
        )
        assert context == hex_decode(case["kdf_context_hex"])
        assert context + header_bytes == hex_decode(case["aad_hex"])


def test_callback_box_negative_cases_fail(callback_box):
    cases = callback_box["negative_cases"]
    assert len(cases) == 17

    for case in cases:
        header_bytes = hex_decode(case["header_cbor_hex"])
        ciphertext = hex_decode(case["ciphertext_hex"])
        decrypt_key = hex_decode(case["decrypt_private_key_hex"])
        allowed = _allowed_suites(case)

        encrypted = LocalRpEncryptedCallback(header=header_bytes, ciphertext=ciphertext)
        with pytest.raises(Exception):
            open_local_rp_callback(encrypted, decrypt_key, allowed)


def test_callback_box_seal_round_trips_to_vector_recipient(callback_box):
    """Our own seal (random KEM randomness) opens with the vector key."""
    from linkkeys_local_rp.generated.types import SignedLocalRpCallbackPayload
    from linkkeys_local_rp.local_rp import seal_local_rp_callback

    case = callback_box["positive_cases"][0]
    header = LocalRpCallbackHeader.from_cbor(hex_decode(case["header_cbor_hex"]))
    signed = SignedLocalRpCallbackPayload.from_cbor(hex_decode(case["plaintext_cbor_hex"]))
    sealed = seal_local_rp_callback(
        signed,
        header.suite,
        hex_decode(case["recipient_public_key_hex"]),
        header.fingerprint,
        header.nonce,
        header.state,
        header.issued_at,
        header.expires_at,
    )
    _header, opened = open_local_rp_callback(sealed, hex_decode(case["decrypt_private_key_hex"]), _allowed_suites(case))
    assert opened.to_cbor() == signed.to_cbor()
