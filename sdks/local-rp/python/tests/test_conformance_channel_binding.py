"""channel_binding.json: the TCP channel binding proof. The payload bytes
for both roles, the bind request and response wire bytes, the server proof,
and the negatives (a relayed session's exporter, the client-role payload, a
fingerprint set without the server key)."""

import pytest
from conftest import hex_decode, load_vector

from linkkeys_local_rp import channel_binding, crypto
from linkkeys_local_rp.generated.types import ChannelBindingRole, ChannelBindRequest, ChannelBindResponse

V = load_vector("channel_binding.json")
EXPORTER = hex_decode(V["exporter_hex"])
OTHER_EXPORTER = hex_decode(V["negative"]["other_exporter_hex"])


def _response() -> ChannelBindResponse:
    return ChannelBindResponse.from_cbor(hex_decode(V["bind_response_cbor_hex"]))


def test_constants():
    assert V["tag"] == channel_binding.CHANNEL_BINDING_TAG
    assert bytes(V["exporter_label"]) == channel_binding.EXPORTER_LABEL
    assert V["exporter_len"] == channel_binding.EXPORTER_LEN
    assert V["exporter_context"] is None
    assert V["roles"] == {"server": ChannelBindingRole.SERVER.wire_number, "client": ChannelBindingRole.CLIENT.wire_number}


def test_binding_payloads_match():
    assert channel_binding.binding_payload(V["domain"], ChannelBindingRole.SERVER, EXPORTER) == hex_decode(
        V["server_payload_hex"]
    )
    assert channel_binding.binding_payload(V["domain"], ChannelBindingRole.CLIENT, EXPORTER) == hex_decode(
        V["client_payload_hex"]
    )


def test_bind_request_and_response_wire_bytes():
    assert ChannelBindRequest(client_proof=None).to_cbor() == hex_decode(V["bind_request_cbor_hex"])
    response = _response()
    assert response.to_cbor() == hex_decode(V["bind_response_cbor_hex"])
    assert response.client_domain is None
    proof = response.server_proof
    assert proof.domain == V["domain"]
    assert proof.role == ChannelBindingRole.SERVER
    assert proof.public_key == hex_decode(V["server_public_key_hex"])
    assert proof.signature == hex_decode(V["server_signature_hex"])
    assert crypto.fingerprint(proof.public_key) == V["server_fingerprint"]


def test_server_proof_verifies():
    proof = _response().server_proof
    assert (
        channel_binding.verify_proof(proof, ChannelBindingRole.SERVER, None, EXPORTER, [V["server_fingerprint"]])
        == V["domain"]
    )
    # Fingerprints compare without regard to case.
    channel_binding.verify_proof(proof, ChannelBindingRole.SERVER, None, EXPORTER, [V["server_fingerprint"].upper()])


def test_relayed_session_exporter_fails():
    proof = _response().server_proof
    with pytest.raises(channel_binding.BadBindingSignature):
        channel_binding.verify_proof(proof, ChannelBindingRole.SERVER, None, OTHER_EXPORTER, [V["server_fingerprint"]])


def test_server_signature_does_not_verify_over_client_payload():
    with pytest.raises(crypto.VerificationFailed):
        crypto.verify_with_algorithm(
            crypto.SigningAlgorithm.ML_DSA_65,
            hex_decode(V["client_payload_hex"]),
            hex_decode(V["server_signature_hex"]),
            hex_decode(V["server_public_key_hex"]),
        )


def test_wrong_role_fails():
    proof = _response().server_proof
    with pytest.raises(channel_binding.WrongRole):
        channel_binding.verify_proof(proof, ChannelBindingRole.CLIENT, None, EXPORTER, [V["server_fingerprint"]])
    proof.role = ChannelBindingRole.CLIENT
    with pytest.raises(channel_binding.WrongRole):
        channel_binding.verify_proof(proof, ChannelBindingRole.SERVER, None, EXPORTER, [V["server_fingerprint"]])


def test_fingerprint_not_in_dns_set_fails():
    proof = _response().server_proof
    with pytest.raises(channel_binding.KeyNotPinned):
        channel_binding.verify_proof(proof, ChannelBindingRole.SERVER, None, EXPORTER, ["0" * 64])
    with pytest.raises(channel_binding.KeyNotPinned):
        channel_binding.verify_proof(proof, ChannelBindingRole.SERVER, None, EXPORTER, [])


def test_wrong_domain_and_non_signing_algorithm_fail():
    from linkkeys_local_rp.generated.types import KeyAlgorithm

    proof = _response().server_proof
    with pytest.raises(channel_binding.WrongDomain):
        channel_binding.verify_proof(proof, ChannelBindingRole.SERVER, "other.example", EXPORTER, [V["server_fingerprint"]])
    proof.algorithm = KeyAlgorithm.X_WING
    with pytest.raises(channel_binding.UnsupportedBindingAlgorithm):
        channel_binding.verify_proof(proof, ChannelBindingRole.SERVER, None, EXPORTER, [V["server_fingerprint"]])
