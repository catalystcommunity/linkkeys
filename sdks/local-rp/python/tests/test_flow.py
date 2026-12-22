"""Flow tests: `complete_local_login`'s full verification chain, end to end,
against a real (but locally spun up, fake-identity) LinkKeys IDP -- TLS 1.3,
the channel binding to the DNS `fp=` set, CSIL-RPC framing, and all. Only two things are faked: the DNS TXT
answers (`FakeDnsResolver`, so no real network/DNS is touched) and the IDP's
identity itself (a throwaway domain signing key generated for this test, not
a real LinkKeys deployment). Mirrors
`sdks/local-rp/rust/tests/flow.rs` (happy path + one test per
verification-chain failure).

Canned callback/ticket-redemption/domain-keys responses are built with
`linkkeys_local_rp.local_rp`/`.claims` directly (the same pure protocol
layer `complete_local_login` itself calls), using the same fixed,
publicly-known test key seeds as `sdks/local-rp/conformance/keys.json`
(`local_rp.signing` = 0x01 repeated, `local_rp.encryption` = 0x02 repeated,
`domain_signing_key` = 0x03 repeated) so this test suite and the
conformance vectors describe the same identities.
"""

from __future__ import annotations

import datetime
import socket
import threading
from dataclasses import dataclass, field
from typing import Callable, List, Optional
from urllib.parse import urlencode

import pytest

from OpenSSL import SSL

from linkkeys_local_rp import channel_binding
from linkkeys_local_rp import claims as claims_mod
from linkkeys_local_rp import crypto
from linkkeys_local_rp import local_rp
from linkkeys_local_rp.begin import BeginLocalLoginConfig, begin_local_login
from linkkeys_local_rp.browser import encrypted_token_from_callback
from linkkeys_local_rp.complete import IdentityMismatch, RequiredClaimsNotSatisfied, complete_local_login
from linkkeys_local_rp.crypto import AeadSuite, SigningAlgorithm
from linkkeys_local_rp.encoding import local_rp_encrypted_callback_to_url_param
from linkkeys_local_rp.generated.codec import CborTag, cbor_decode, cbor_encode
from linkkeys_local_rp.generated.types import (
    ChannelBindingRole,
    ChannelBindResponse,
    KeyAlgorithm,
    KeyUsage,
    Claim,
    ClaimSignature,
    DomainPublicKey,
    GetDomainKeysResponse,
    GetRevocationsResponse,
    LocalRpCallbackPayload,
    LocalRpTicketRedemptionResponse,
    RevocationCertificate,
)
from linkkeys_local_rp.identity import LocalRpKeyMaterial
from linkkeys_local_rp.rpc import BindingRefused, RpcError
from linkkeys_local_rp.timeutil import signed_time
from linkkeys_local_rp.tls import TlsStream
from linkkeys_local_rp.transport import StdTransport


class DropConnection(Exception):
    """Test-only signal a hostile-IDP `dispatch` callable can raise to make
    `spawn_fake_idp`'s server thread close the connection without sending
    any response at all -- simulating a dropped/errored RPC call at the
    transport level (as opposed to `_encode_error_response`, which simulates
    a well-formed CSIL-RPC error reply)."""

# Same fixed seeds as sdks/local-rp/conformance/keys.json.
LOCAL_RP_SIGNING_SEED = bytes([1] * 32)
LOCAL_RP_ENCRYPTION_PRIVATE = bytes([2] * 32)
DOMAIN_SIGNING_SEED = bytes([3] * 32)
DOMAIN_KEY_ID = "test-domain-key-1"
USER_DOMAIN = "example.test"
CALLBACK_URL = "http://localhost/callback"


# ---------------------------------------------------------------------
# Test doubles
# ---------------------------------------------------------------------


class _OfflineDns:
    def txt_lookup(self, name: str) -> List[str]:
        raise RuntimeError("offline")


class FakeDnsResolver:
    """Canned DNS answers for exactly one domain."""

    def __init__(self, linkkeys_txt: str, apis_txt: str):
        self.linkkeys_txt = linkkeys_txt
        self.apis_txt = apis_txt

    def txt_lookup(self, name: str) -> List[str]:
        if name == f"_linkkeys.{USER_DOMAIN}":
            return [self.linkkeys_txt]
        if name == f"_linkkeys_apis.{USER_DOMAIN}":
            return [self.apis_txt]
        raise RuntimeError(f"no fake record for {name}")


def _throwaway_tls_context() -> SSL.Context:
    """A server context with a throwaway self-signed ECDSA P-256
    certificate, as a real LinkKeys TCP listener has (no party pins it)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "linkkeys")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    ctx = SSL.Context(SSL.TLS_SERVER_METHOD)
    ctx.set_min_proto_version(SSL.TLS1_3_VERSION)
    ctx.use_certificate(cert)
    ctx.use_privatekey(key)
    return ctx


def _recv_frame(stream) -> Optional[bytes]:
    """One length-prefixed frame, or None when the peer closed first."""
    buf = b""
    while len(buf) < 4:
        chunk = stream.recv(4 - len(buf))
        if not chunk:
            return None
        buf += chunk
    length = int.from_bytes(buf, "big")
    body = b""
    while len(body) < length:
        chunk = stream.recv(length - len(body))
        if not chunk:
            return None
        body += chunk
    return body


def _send_frame(stream, data: bytes) -> None:
    stream.sendall(len(data).to_bytes(4, "big") + data)


def _decode_request_envelope(data: bytes):
    value = cbor_decode(data)
    payload_tag = value["payload"]
    payload = payload_tag.value if isinstance(payload_tag, CborTag) else b""
    return value["service"], value["op"], payload


def _encode_ok_response(payload: bytes) -> bytes:
    return cbor_encode({"v": 1, "status": 0, "payload": CborTag(24, payload)})


def _encode_error_response(status: int, message: str) -> bytes:
    return cbor_encode({"v": 1, "status": status, "error": message, "payload": CborTag(24, b"")})


# A different, real ML-DSA-65 key that no DNS answer in this file pins.
UNPINNED_SEED = bytes([0x44] * 32)


def _bind_reply(binding: str, domain_seed: bytes, exporter: bytes) -> bytes:
    """The server's answer to `Handshake/bind`. `binding` picks a hostile
    variant: `wrong_exporter` (a proof made on another session, as a relay
    would forward it), `wrong_role` (a client-role proof), `unpinned_key`
    (a key that DNS does not pin), `client_domain` (confirms a client domain
    that the client did not prove), `error` (a non-zero status)."""
    if binding == "error":
        return _encode_error_response(3, "bind refused")
    seed = UNPINNED_SEED if binding == "unpinned_key" else domain_seed
    public_key, _ = crypto.signing_keypair_from_seed(seed)
    role = ChannelBindingRole.CLIENT if binding == "wrong_role" else ChannelBindingRole.SERVER
    signed_exporter = bytes(b ^ 0xFF for b in exporter) if binding == "wrong_exporter" else exporter
    proof = channel_binding.make_proof(USER_DOMAIN, role, signed_exporter, public_key, seed)
    client_domain = "attacker.test" if binding == "client_domain" else None
    return _encode_ok_response(ChannelBindResponse(server_proof=proof, client_domain=client_domain).to_cbor())


@dataclass
class FakeIdpLog:
    """What the fake IDP saw: the first frame of each connection, and every
    request after the bind."""

    first_frames: List[tuple] = field(default_factory=list)
    requests: List[tuple] = field(default_factory=list)
    groups: List[Optional[str]] = field(default_factory=list)


def spawn_fake_idp(
    domain_seed: bytes,
    expected_requests: int,
    dispatch: Callable[[str, str, bytes], bytes],
    *,
    binding: str = "ok",
    log: Optional[FakeIdpLog] = None,
):
    """Spawns a background thread that accepts up to `expected_requests` TLS
    connections on a fresh loopback port. Each connection must open with
    `Handshake/bind`; the server answers with a proof by `domain_seed` over
    the session exporter (or the hostile `binding` variant), then answers
    one request with `dispatch(service, op, payload)`. Returns the
    `host:port`. A client that refuses the bind closes the connection; the
    loop records no request for it."""
    server_ctx = _throwaway_tls_context()
    log = log if log is not None else FakeIdpLog()

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(expected_requests + 1)
    listener.settimeout(10)
    host, port = listener.getsockname()

    def serve_one(conn) -> None:
        tls_conn = SSL.Connection(server_ctx, None)
        tls_conn.set_accept_state()
        stream = TlsStream(tls_conn, conn)
        try:
            stream.handshake()
            log.groups.append(stream.negotiated_group())
            first = _recv_frame(stream)
            if first is None:
                return
            service, op, payload = _decode_request_envelope(first)
            log.first_frames.append((service, op, payload))
            if (service, op) != ("Handshake", "bind"):
                return
            _send_frame(stream, _bind_reply(binding, domain_seed, stream.exporter()))
            frame = _recv_frame(stream)
            if frame is None:
                return
            service, op, payload = _decode_request_envelope(frame)
            log.requests.append((service, op, payload))
            try:
                resp = dispatch(service, op, payload)
            except DropConnection:
                return
            _send_frame(stream, resp)
        except Exception:  # noqa: BLE001 - a hostile-client test may break the session
            return
        finally:
            stream.close()

    def serve():
        for _ in range(expected_requests):
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            serve_one(conn)
        listener.close()

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    return f"{host}:{port}"


# ---------------------------------------------------------------------
# Scenario construction
# ---------------------------------------------------------------------


def _fixed_key_material(now: datetime.datetime) -> LocalRpKeyMaterial:
    signing_public_key, _ = crypto.signing_keypair_from_seed(LOCAL_RP_SIGNING_SEED)
    encryption_public_key, _ = crypto.kem_keypair_from_seed(LOCAL_RP_ENCRYPTION_PRIVATE)

    created_at = (now - datetime.timedelta(days=1))
    expires_at = (now + datetime.timedelta(days=3650))
    descriptor = local_rp.build_local_rp_descriptor(
        "Flow Test App",
        None,
        signing_public_key,
        encryption_public_key,
        crypto.all_supported_aead_suites(),
        created_at,
        expires_at,
    )
    fingerprint = descriptor.fingerprint
    signed_descriptor = local_rp.sign_local_rp_descriptor(descriptor, LOCAL_RP_SIGNING_SEED)

    return LocalRpKeyMaterial(
        signing_private_key=LOCAL_RP_SIGNING_SEED,
        signing_public_key=signing_public_key,
        encryption_private_key=LOCAL_RP_ENCRYPTION_PRIVATE,
        encryption_public_key=encryption_public_key,
        descriptor=signed_descriptor,
        fingerprint=fingerprint,
    )


def _domain_public_key(now: datetime.datetime) -> DomainPublicKey:
    pk, _ = crypto.signing_keypair_from_seed(DOMAIN_SIGNING_SEED)
    return DomainPublicKey(
        key_id=DOMAIN_KEY_ID,
        public_key=pk,
        fingerprint=crypto.fingerprint(pk),
        algorithm=KeyAlgorithm.ML_DSA_65,
        key_usage=KeyUsage.SIGN,
        signed_by_key_id=None,
        key_signature=None,
        created_at=(now - datetime.timedelta(days=30)),
        expires_at=(now + datetime.timedelta(days=365)),
        revoked_at=None,
    )


@dataclass
class Scenario:
    mutate_payload: Callable[[LocalRpCallbackPayload], None] = field(default=lambda p: None)
    mutate_domain_key: Callable[[DomainPublicKey], None] = field(default=lambda k: None)
    mutate_claim: Callable[[Claim], None] = field(default=lambda c: None)
    # Applied to the LocalRpTicketRedemptionResponse the fake IDP will
    # return from LocalRp/redeem-claim-ticket, after it's built but before
    # the fake IDP starts serving -- lets a hostile-IDP test claim a
    # different user_id/user_domain, or empty out the claim list, without
    # otherwise disturbing the signed callback payload it must be
    # cross-checked against.
    mutate_redemption: Callable[[LocalRpTicketRedemptionResponse], None] = field(default=lambda r: None)
    dns_fingerprint_override: Optional[str] = None
    # Additional signing keys the fake IDP serves (and the DNS answer pins)
    # alongside the callback-signing key -- e.g. revocation siblings.
    extra_domain_keys: List[DomainPublicKey] = field(default_factory=list)
    # Served from DomainKeys/get-revocations on every scenario now (FIX B:
    # the client fetches revocations unconditionally, not gated on
    # recent_revocations_available).
    revocation_certs: List[RevocationCertificate] = field(default_factory=list)
    # "ok" (default): answer get-revocations normally. "error": answer with
    # a well-formed CSIL-RPC error reply. "drop": close the connection
    # without responding at all. Both non-"ok" values must make
    # `fetch_domain_keys` fail closed (FIX B).
    revocations_behavior: str = "ok"
    # Overrides begin_local_login's required_claims (defaults to
    # DEFAULT_REQUIRED_CLAIMS, i.e. ["handle"]) so tests can exercise
    # required-claims enforcement independently of the default claim set.
    required_claims: Optional[List[str]] = None
    # Overrides the user_id the "handle" claim is SIGNED for (default
    # "user-1", matching the callback payload's user_id). Setting this to a
    # different value produces a claim with a cryptographically VALID
    # signature that nonetheless names the wrong subject -- i.e. it isolates
    # the claim.user_id == payload.user_id cross-check from claim signature
    # verification, which a mismatch introduced by tampering post-signing
    # would not do (that would just fail signature verification instead).
    claim_user_id: Optional[str] = None
    expected_requests: int = 3
    # The fake IDP's answer to Handshake/bind (see `_bind_reply`).
    binding: str = "ok"
    # "post" (default): the IDP posts the token in the form body to
    # callback_url. "get": the legacy `?encrypted_token=` redirect.
    callback_method: str = "post"
    log: FakeIdpLog = field(default_factory=FakeIdpLog)


def run_scenario(scenario: Scenario):
    now = datetime.datetime.now(datetime.timezone.utc)
    key_material = _fixed_key_material(now)

    # begin_local_login's browser endpoint discovery is exercised in
    # test_browser.py; this flow only needs `pending`, so begin gets a
    # resolver that fails (redirect falls back to the identity domain) and
    # the suite stays offline.
    _redirect, pending = begin_local_login(
        BeginLocalLoginConfig(
            key_material=key_material,
            callback_url=CALLBACK_URL,
            user_domain=USER_DOMAIN,
            now=now,
            required_claims=scenario.required_claims,
            dns=_OfflineDns(),
        )
    )

    domain_key = _domain_public_key(now)
    scenario.mutate_domain_key(domain_key)

    claim_ticket = bytes([7] * 32)
    payload = local_rp.build_local_rp_callback_payload(
        "user-1",
        USER_DOMAIN,
        claim_ticket,
        key_material.fingerprint,
        CALLBACK_URL,
        pending.nonce,
        pending.state,
        now,
        (now + datetime.timedelta(minutes=5)),
    )
    scenario.mutate_payload(payload)

    signed_payload = local_rp.sign_local_rp_callback_payload(
        payload, DOMAIN_KEY_ID, SigningAlgorithm.ML_DSA_65, DOMAIN_SIGNING_SEED
    )

    encrypted = local_rp.seal_local_rp_callback(
        signed_payload,
        AeadSuite.AES_256_GCM,
        key_material.encryption_public_key,
        payload.audience_fingerprint,
        payload.nonce,
        payload.state,
        payload.issued_at,
        payload.expires_at,
    )
    token = local_rp_encrypted_callback_to_url_param(encrypted)
    if scenario.callback_method == "post":
        # The browser posts `encrypted_token` to callback_url exactly as signed.
        arrived_url = CALLBACK_URL
        encrypted_token = encrypted_token_from_callback(body=urlencode({"encrypted_token": token}), url=arrived_url)
    else:
        arrived_url = f"{CALLBACK_URL}?encrypted_token={token}"
        encrypted_token = encrypted_token_from_callback(url=arrived_url)

    claim = claims_mod.sign_claim(
        claims_mod.ClaimSpec(
            claim_id="claim-1",
            claim_type="handle",
            claim_value=b"flowtestuser",
            user_id=scenario.claim_user_id or "user-1",
            subject_domain=USER_DOMAIN,
            attested_at=now.replace(microsecond=0),
        ),
        [
            claims_mod.ClaimSigner(
                domain=USER_DOMAIN,
                key_id=DOMAIN_KEY_ID,
                algorithm=SigningAlgorithm.ML_DSA_65,
                private_key_bytes=DOMAIN_SIGNING_SEED,
            )
        ],
    )
    scenario.mutate_claim(claim)

    ticket_expires_at = (now + datetime.timedelta(hours=1))
    redemption_response = LocalRpTicketRedemptionResponse(
        user_id="user-1", user_domain=USER_DOMAIN, claims=[claim], ticket_expires_at=ticket_expires_at
    )
    scenario.mutate_redemption(redemption_response)

    served_keys = [domain_key] + scenario.extra_domain_keys
    revocations_available = True if scenario.revocation_certs else None

    def dispatch(service: str, op: str, _payload: bytes) -> bytes:
        if (service, op) == ("DomainKeys", "get-domain-keys"):
            resp = GetDomainKeysResponse(
                domain=USER_DOMAIN, keys=served_keys, recent_revocations_available=revocations_available
            )
            return _encode_ok_response(resp.to_cbor())
        if (service, op) == ("DomainKeys", "get-revocations"):
            if scenario.revocations_behavior == "error":
                return _encode_error_response(2, "fake IDP simulated a get-revocations failure")
            if scenario.revocations_behavior == "drop":
                raise DropConnection()
            resp = GetRevocationsResponse(revocations=scenario.revocation_certs)
            return _encode_ok_response(resp.to_cbor())
        if (service, op) == ("LocalRp", "redeem-claim-ticket"):
            return _encode_ok_response(redemption_response.to_cbor())
        return _encode_error_response(2, f"fake IDP has no handler for {service}/{op}")

    tcp_addr = spawn_fake_idp(
        DOMAIN_SIGNING_SEED, scenario.expected_requests, dispatch, binding=scenario.binding, log=scenario.log
    )

    from linkkeys_local_rp import crypto

    real_fingerprint = crypto.fingerprint(domain_key.public_key)
    pinned_fingerprint = scenario.dns_fingerprint_override or real_fingerprint
    pinned = [pinned_fingerprint] + [crypto.fingerprint(k.public_key) for k in scenario.extra_domain_keys]
    dns = FakeDnsResolver(
        linkkeys_txt="v=lk1 " + " ".join(f"fp={fp}" for fp in pinned),
        apis_txt=f"v=lk1 tcp={tcp_addr}",
    )
    transport = StdTransport()

    return complete_local_login(key_material, pending, encrypted_token, arrived_url, now, transport=transport, dns=dns)


# ---------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------


def test_happy_path_returns_verified_login():
    scenario = Scenario()
    verified = run_scenario(scenario)
    assert verified.user_id == "user-1"
    assert verified.user_domain == USER_DOMAIN
    assert len(verified.claims) == 1
    assert verified.claims[0].claim_type == "handle"
    assert len(verified.local_rp_fingerprint) == 64
    assert len(verified.domain_public_keys) == 1
    # Every connection opened with Handshake/bind (client proof: none), then
    # carried one request.
    assert [f[:2] for f in scenario.log.first_frames] == [("Handshake", "bind")] * 3
    assert all(f[2] == bytes.fromhex("a0") for f in scenario.log.first_frames)
    assert [r[:2] for r in scenario.log.requests] == [
        ("DomainKeys", "get-domain-keys"),
        ("DomainKeys", "get-revocations"),
        ("LocalRp", "redeem-claim-ticket"),
    ]
    # OpenSSL 3.5+ offers the hybrid post-quantum group first.
    assert scenario.log.groups[0] == "X25519MLKEM768"


def test_legacy_get_callback_still_completes():
    verified = run_scenario(Scenario(callback_method="get"))
    assert verified.user_id == "user-1"


def test_post_callback_url_with_extra_query_is_rejected():
    """A POST callback's URL must be callback_url exactly as signed."""

    def mutate(p: LocalRpCallbackPayload) -> None:
        p.callback_url = CALLBACK_URL + "?x=1"

    with pytest.raises(local_rp.CallbackUrlMismatch):
        run_scenario(Scenario(mutate_payload=mutate, expected_requests=2))


@pytest.mark.parametrize("binding", ["wrong_exporter", "wrong_role", "unpinned_key", "client_domain", "error"])
def test_refused_channel_binding_sends_no_request(binding):
    """A relayed proof (made over another session's exporter), a client-role
    proof, a key outside the DNS `fp=` set, a confirmed client domain that
    the client did not prove, and a bind error all stop the call before any
    request goes out."""
    scenario = Scenario(binding=binding, expected_requests=1)
    with pytest.raises(BindingRefused):
        run_scenario(scenario)
    assert [f[:2] for f in scenario.log.first_frames] == [("Handshake", "bind")]
    assert scenario.log.requests == []


def test_wrong_audience_fingerprint_is_rejected():
    def mutate(p: LocalRpCallbackPayload) -> None:
        p.audience_fingerprint = "b" * 64

    # get-domain-keys + get-revocations both happen (FIX B: unconditional)
    # before envelope verification -- which is where this fails -- ever
    # runs, so ticket redemption is never attempted.
    with pytest.raises(local_rp.LocalRpError):
        run_scenario(Scenario(mutate_payload=mutate, expected_requests=2))


def test_wrong_issuer_domain_is_rejected():
    def mutate(p: LocalRpCallbackPayload) -> None:
        p.user_domain = "attacker.test"

    with pytest.raises(local_rp.LocalRpError):
        run_scenario(Scenario(mutate_payload=mutate, expected_requests=2))


def test_nonce_mismatch_is_rejected():
    def mutate(p: LocalRpCallbackPayload) -> None:
        p.nonce = bytes([0xEE] * 32)

    with pytest.raises(local_rp.LocalRpError):
        run_scenario(Scenario(mutate_payload=mutate, expected_requests=2))


def test_expired_callback_payload_is_rejected():
    def mutate(p: LocalRpCallbackPayload) -> None:
        n = datetime.datetime.now(datetime.timezone.utc)
        p.issued_at = (n - datetime.timedelta(hours=2))
        p.expires_at = (n - datetime.timedelta(hours=1))

    with pytest.raises(local_rp.LocalRpError):
        run_scenario(Scenario(mutate_payload=mutate, expected_requests=2))


def test_dns_fingerprint_pin_mismatch_is_rejected():
    # The server proof is signed by the real domain key, but DNS pins
    # another fingerprint: the bind fails and no request goes out.
    scenario = Scenario(dns_fingerprint_override="c" * 64, expected_requests=1)
    with pytest.raises(BindingRefused):
        run_scenario(scenario)
    assert scenario.log.requests == []


def test_revoked_signing_key_is_rejected():
    def mutate(k: DomainPublicKey) -> None:
        k.revoked_at = datetime.datetime.now(datetime.timezone.utc)

    with pytest.raises(local_rp.LocalRpError):
        run_scenario(Scenario(mutate_domain_key=mutate, expected_requests=2))


def test_tampered_claim_signature_is_rejected():
    def mutate(c: Claim) -> None:
        if c.signatures:
            sig = bytearray(c.signatures[0].signature)
            sig[0] ^= 0xFF
            c.signatures[0].signature = bytes(sig)

    with pytest.raises(claims_mod.ClaimError):
        run_scenario(Scenario(mutate_claim=mutate))


def _sibling_key(seed: bytes, key_id: str, now: datetime.datetime) -> DomainPublicKey:
    pk, _ = crypto.signing_keypair_from_seed(seed)
    return DomainPublicKey(
        key_id=key_id,
        public_key=pk,
        fingerprint=crypto.fingerprint(pk),
        algorithm=KeyAlgorithm.ML_DSA_65,
        key_usage=KeyUsage.SIGN,
        signed_by_key_id=None,
        key_signature=None,
        created_at=(now - datetime.timedelta(days=30)),
        expires_at=(now + datetime.timedelta(days=365)),
        revoked_at=None,
    )


def test_certificate_revoked_signing_key_fails_completion():
    """The fetched key entry for the callback-signing key carries NO
    revoked_at of its own -- only the sibling-signed revocation certificate
    (fetched via DomainKeys/get-revocations and APPLIED to the trusted set)
    reveals it is dead. An SDK that skips the fetch, or verifies the
    certificate without applying it, would incorrectly complete this
    login."""
    from linkkeys_local_rp import crypto
    from linkkeys_local_rp.revocation import revocation_payload

    now = datetime.datetime.now(datetime.timezone.utc)
    sibling_seeds = [bytes([0x0E] * 32), bytes([0x0F] * 32)]
    siblings = [_sibling_key(seed, f"sibling-key-{i+1}", now) for i, seed in enumerate(sibling_seeds)]

    # Build a quorum certificate targeting the callback-signing key, signed
    # by both siblings over the five-element revocation tuple.
    target = _domain_public_key(now)
    revoked_at = now.replace(microsecond=0)
    signatures = []
    for seed, key in zip(sibling_seeds, siblings):
        payload = revocation_payload(target.key_id, target.fingerprint, signed_time(revoked_at), USER_DOMAIN)
        sig = crypto.sign_with_algorithm(SigningAlgorithm.ML_DSA_65, payload, seed)
        signatures.append(ClaimSignature(domain=USER_DOMAIN, signed_by_key_id=key.key_id, signature=sig))
    cert = RevocationCertificate(
        target_key_id=target.key_id,
        target_fingerprint=target.fingerprint,
        revoked_at=revoked_at,
        signatures=signatures,
    )

    scenario = Scenario(
        extra_domain_keys=siblings,
        revocation_certs=[cert],
        # get-domain-keys + get-revocations, then envelope verification
        # fails (the callback-signing key has been dropped from the trusted
        # set) before ticket redemption is ever attempted.
        expected_requests=2,
    )
    with pytest.raises(local_rp.LocalRpError):
        run_scenario(scenario)


# ---------------------------------------------------------------------
# Hostile-IDP tests (security review: FIX A/B) -- a fake IDP that has
# already passed every prior check (valid domain keys, valid envelope
# signature, valid claim signatures) but then lies at exactly one more
# point in the flow. Each of these must fail closed.
# ---------------------------------------------------------------------


def test_redemption_identity_mismatch_is_rejected():
    """(1) The ticket-redemption response claims a different user than the
    signed callback payload named. A malicious/compromised IDP -- or a
    compromise of only the unauthenticated ticket-redemption RPC leg --
    must not be able to swap the completed identity this way."""

    def mutate(r: LocalRpTicketRedemptionResponse) -> None:
        r.user_id = "attacker-user"

    with pytest.raises(IdentityMismatch):
        run_scenario(Scenario(mutate_redemption=mutate))


def test_redemption_domain_mismatch_is_rejected():
    """(1, domain variant) Same as above but for user_domain instead of
    user_id."""

    def mutate(r: LocalRpTicketRedemptionResponse) -> None:
        r.user_domain = "attacker.test"

    with pytest.raises(IdentityMismatch):
        run_scenario(Scenario(mutate_redemption=mutate))


def test_claim_user_id_mismatch_is_rejected():
    """(2) A claim with a cryptographically VALID signature (it was signed
    for a different user_id from the start, not tampered with after
    signing) that nonetheless doesn't match the signed callback payload's
    user_id. Signature validity alone is not sufficient -- the subject
    binding must also match, or a claim about one user could be replayed as
    if it were another user's claim on the same domain."""
    with pytest.raises(IdentityMismatch):
        run_scenario(Scenario(claim_user_id="someone-else"))


def test_required_claims_empty_is_rejected():
    """(3) The login demanded a required claim (the default required set is
    ["handle"]), but the IDP's redemption response comes back with no
    claims at all. Must fail closed rather than silently completing an
    under-claimed login."""

    def mutate(r: LocalRpTicketRedemptionResponse) -> None:
        r.claims = []

    with pytest.raises(RequiredClaimsNotSatisfied):
        run_scenario(Scenario(mutate_redemption=mutate))


def test_required_claims_insufficient_is_rejected():
    """(3, insufficient variant) The login required both "handle" and
    "email", but the IDP only ever returns a "handle" claim. A partial
    claim set must not be silently accepted as satisfying the requirement."""
    with pytest.raises(RequiredClaimsNotSatisfied):
        run_scenario(Scenario(required_claims=["handle", "email"]))


def test_get_revocations_error_fails_closed():
    """(4) The domain's get-revocations RPC returns a well-formed CSIL-RPC
    error. Before the fix this was swallowed ("best-effort") and treated as
    an empty revocation list; it must now be fatal -- we would rather abort
    the login than proceed on a key set we couldn't confirm isn't missing a
    revocation."""
    with pytest.raises(RpcError):
        run_scenario(Scenario(revocations_behavior="error", expected_requests=2))


def test_get_revocations_dropped_connection_fails_closed():
    """(4, drop variant) The domain's get-revocations call is dropped at the
    transport level (connection closed with no response) rather than
    answered with an explicit error. Must fail closed identically to an
    explicit error reply."""
    with pytest.raises(RpcError):
        run_scenario(Scenario(revocations_behavior="drop", expected_requests=2))


# ---------------------------------------------------------------------
# Act-as refresh (ActAs/refresh-grant) against the fake IDP
# ---------------------------------------------------------------------


def _act_as_dns(addr: str) -> FakeDnsResolver:
    from linkkeys_local_rp import crypto

    pk = _domain_public_key(datetime.datetime.now(datetime.timezone.utc)).public_key
    return FakeDnsResolver(f"v=lk1 fp={crypto.fingerprint(pk)}", f"v=lk1 tcp={addr}")


def _served_act_as_grant(grant_id: str, fingerprint: str, subject_domain: str):
    """A grant as a home domain stores it. Only the identifying fields matter
    to the grantee; the audience checks the signature."""
    from linkkeys_local_rp.generated.types import (
        ActAsGrant,
        ApplicationKeySignature,
        ApplicationRef,
        GranteeRef,
        SignedActAsGrant,
        SignedActAsScopeSet,
    )

    grant = ActAsGrant(
        grant_id=grant_id,
        user_id="user-1",
        subject_domain=subject_domain,
        grantee=GranteeRef(application=None, local_rp_descriptor_fingerprint=fingerprint),
        audience=ApplicationRef(
            subject_user_id="audience-owner", subject_domain="audience.test", application_id="audience-app"
        ),
        scope_set=SignedActAsScopeSet(
            scope_set=b"\xa0",
            signer_instance_id="audience-inst",
            signatures=[ApplicationKeySignature(signed_by_key_id="audience-key", signature=bytes(64))],
        ),
        approved_scope=["read"],
        issued_at=datetime.datetime(2026, 10, 6, 12, 0, tzinfo=datetime.timezone.utc),
        expires_at=datetime.datetime(2026, 10, 6, 13, 0, tzinfo=datetime.timezone.utc),
        series_issued_at=datetime.datetime(2026, 10, 6, 12, 0, tzinfo=datetime.timezone.utc),
        renewable_until=datetime.datetime(2026, 10, 6, 13, 0, tzinfo=datetime.timezone.utc),
        device_fingerprint=None,
    )
    return SignedActAsGrant(
        grant=grant.to_cbor(),
        signatures=[ClaimSignature(domain=subject_domain, signed_by_key_id=DOMAIN_KEY_ID, signature=bytes([9] * 64))],
    )


def test_refresh_act_as_grant_calls_refresh_grant_with_verifiable_request():
    from linkkeys_local_rp import crypto
    from linkkeys_local_rp.act_as import ACT_AS_REFRESH_REQUEST_TAG, refresh_act_as_grant
    from linkkeys_local_rp.generated.types import (
        ActAsRefreshRequest,
        RefreshActAsGrantRequest,
        RefreshActAsGrantResponse,
    )

    now = datetime.datetime(2026, 10, 6, 12, 40, tzinfo=datetime.timezone.utc)
    key_material = _fixed_key_material(now)
    served = _served_act_as_grant("grant-1", key_material.fingerprint, USER_DOMAIN)
    seen = []

    def dispatch(service, op, payload):
        seen.append((service, op, payload))
        if (service, op) == ("ActAs", "refresh-grant"):
            return _encode_ok_response(RefreshActAsGrantResponse(grant=served, signed=True).to_cbor())
        return _encode_error_response(5, f"no handler for {service}/{op}")

    addr = spawn_fake_idp(DOMAIN_SIGNING_SEED, 1, dispatch)
    result = refresh_act_as_grant(
        key_material, USER_DOMAIN, "grant-1", now, transport=StdTransport(), dns=_act_as_dns(addr)
    )

    assert result.signed is True
    assert result.grant.to_cbor() == served.to_cbor()
    assert len(seen) == 1
    service, op, payload = seen[0]
    assert (service, op) == ("ActAs", "refresh-grant")
    signed = RefreshActAsGrantRequest.from_cbor(payload).request
    request = ActAsRefreshRequest.from_cbor(signed.request)
    assert request.grant_id == "grant-1"
    assert request.grantee.local_rp_descriptor_fingerprint == key_material.fingerprint
    assert request.requested_at == datetime.datetime(2026, 10, 6, 12, 40, tzinfo=datetime.timezone.utc)
    assert request.expires_at == datetime.datetime(2026, 10, 6, 12, 45, tzinfo=datetime.timezone.utc)
    assert len(request.nonce) == 43
    assert signed.proof.signature.signed_by_key_id == key_material.fingerprint
    assert signed.proof.application_instance_id is None
    assert signed.proof.local_rp_descriptor.to_cbor() == key_material.descriptor.to_cbor()
    crypto.verify_with_algorithm(
        crypto.SigningAlgorithm.ML_DSA_65,
        local_rp.envelope_signature_input(ACT_AS_REFRESH_REQUEST_TAG, signed.request),
        signed.proof.signature.signature,
        key_material.signing_public_key,
    )


@pytest.mark.parametrize(
    "grant_id, fingerprint, subject_domain",
    [
        ("grant-2", None, USER_DOMAIN),
        ("grant-1", "another-local-rp", USER_DOMAIN),
        ("grant-1", None, "other.test"),
    ],
)
def test_refresh_act_as_grant_refuses_another_grant(grant_id, fingerprint, subject_domain):
    from linkkeys_local_rp.act_as import ActAsError, refresh_act_as_grant
    from linkkeys_local_rp.generated.types import RefreshActAsGrantResponse

    now = datetime.datetime(2026, 10, 6, 12, 40, tzinfo=datetime.timezone.utc)
    key_material = _fixed_key_material(now)
    served = _served_act_as_grant(grant_id, fingerprint or key_material.fingerprint, subject_domain)
    addr = spawn_fake_idp(
        DOMAIN_SIGNING_SEED,
        1,
        lambda s, o, p: _encode_ok_response(RefreshActAsGrantResponse(grant=served, signed=False).to_cbor()),
    )
    with pytest.raises(ActAsError):
        refresh_act_as_grant(key_material, USER_DOMAIN, "grant-1", now, transport=StdTransport(), dns=_act_as_dns(addr))


def test_refresh_act_as_grant_surfaces_server_error():
    from linkkeys_local_rp.act_as import refresh_act_as_grant
    from linkkeys_local_rp.rpc import ServerError

    now = datetime.datetime.now(datetime.timezone.utc)
    key_material = _fixed_key_material(now)
    addr = spawn_fake_idp(DOMAIN_SIGNING_SEED, 1, lambda s, o, p: _encode_error_response(7, "grant store unavailable"))
    with pytest.raises(ServerError) as excinfo:
        refresh_act_as_grant(key_material, USER_DOMAIN, "grant-1", now, transport=StdTransport(), dns=_act_as_dns(addr))
    assert excinfo.value.status == 7
