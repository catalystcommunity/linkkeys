"""TCP channel binding proofs (pure). Mirrors
`crates/liblinkkeys/src/channel_binding.rs`.

The TLS certificate of a LinkKeys TCP server is a throwaway self-signed
certificate, and no party pins it. The server proves its domain in the first
frame instead: it signs the TLS 1.3 exporter of the session with a signing
key that the domain's DNS `fp=` set pins (docs/post-quantum-migration.md
§2.1, docs/spec/trust-and-anchors.md §5). A proof is bound to one TLS
session, so a relay that terminates TLS cannot forward it.

This module does no I/O. `rpc.py` does the bind on the wire.
"""

from __future__ import annotations

from typing import List, Optional

from . import crypto
from .generated import codec as _codec  # noqa: F401  (side effect: attaches to_cbor/from_cbor)
from .generated.codec import cbor_encode
from .generated.types import ChannelBindingProof, ChannelBindingRole

CHANNEL_BINDING_TAG = "linkkeys-tls-binding-v1alpha"
# RFC 8446 §7.5 exporter label. The exporter uses NO context.
EXPORTER_LABEL = b"EXPORTER-linkkeys-binding"
EXPORTER_LEN = 32


class ChannelBindingError(Exception):
    """A channel binding proof was refused. The message names the reason,
    never key material."""


class WrongRole(ChannelBindingError):
    pass


class WrongDomain(ChannelBindingError):
    pass


class KeyNotPinned(ChannelBindingError):
    pass


class UnsupportedBindingAlgorithm(ChannelBindingError):
    pass


class BadBindingSignature(ChannelBindingError):
    pass


def binding_payload(domain: str, role: ChannelBindingRole, exporter: bytes) -> bytes:
    """The signed bytes: the deterministic CBOR array
    `[tag, domain, role_number, bstr(exporter)]`."""
    if len(exporter) != EXPORTER_LEN:
        raise ChannelBindingError("exporter must be 32 bytes")
    return cbor_encode([CHANNEL_BINDING_TAG, domain, role.wire_number, bytes(exporter)])


def make_proof(
    domain: str,
    role: ChannelBindingRole,
    exporter: bytes,
    public_key: bytes,
    private_key: bytes,
) -> ChannelBindingProof:
    """An ML-DSA-65 proof for `domain` over `exporter`. The SDK itself never
    proves a domain; the test fake server uses this."""
    signature = crypto.sign_with_algorithm(
        crypto.CURRENT_SIGNING_ALGORITHM, binding_payload(domain, role, exporter), private_key
    )
    return ChannelBindingProof(
        domain=domain,
        role=role,
        algorithm=crypto.CURRENT_SIGNING_ALGORITHM.key_algorithm(),
        public_key=public_key,
        signature=signature,
    )


def verify_proof(
    proof: ChannelBindingProof,
    expected_role: ChannelBindingRole,
    expected_domain: Optional[str],
    exporter: bytes,
    pinned_fingerprints: List[str],
) -> str:
    """Verify `proof` and return the domain that it proves.

    The checks, in order: the role is `expected_role`; the domain is
    `expected_domain` (when given, ASCII case-insensitive); the fingerprint
    of the proof key is in `pinned_fingerprints`; the algorithm is a signing
    algorithm; the signature verifies over
    `binding_payload(proof.domain, proof.role, exporter)`."""
    if proof.role != expected_role:
        raise WrongRole("channel binding proof has the wrong role")
    if expected_domain is not None and proof.domain.lower() != expected_domain.lower():
        raise WrongDomain("channel binding proof names another domain")
    fp = crypto.fingerprint(proof.public_key)
    if not any(f.lower() == fp for f in pinned_fingerprints):
        raise KeyNotPinned("channel binding key is not DNS-pinned")
    try:
        crypto.resolve_and_verify(
            proof.algorithm, binding_payload(proof.domain, proof.role, exporter), proof.signature, proof.public_key
        )
    except crypto.UnsupportedAlgorithm as e:
        raise UnsupportedBindingAlgorithm(f"channel binding algorithm {proof.algorithm} refused") from e
    except crypto.CryptoError as e:
        raise BadBindingSignature("channel binding signature does not verify") from e
    return proof.domain
