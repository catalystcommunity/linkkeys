# linkkeys-local-rp (Python)

Python SDK for LinkKeys' **DNS-less local RP identity** mode — see
`dns-less-local-rp-design.md` at the repo root for the full design; this
package implements its "SDK API Shape" section. It lets a locally installed
app (a LAN jukebox, a desktop tool, a self-hosted service with no public
DNS) use LinkKeys for login without running its own DNS-pinned relying
party. The app's identity is the fingerprint of a locally-generated signing
key (SSH-host-key style), not a domain.

Mirrors the Rust reference SDK (`sdks/local-rp/rust/`) module-for-module —
read that crate's README first if you want the fullest picture; this one
notes only where Python differs.

## Package layout

```
sdks/local-rp/python/
  pyproject.toml
  linkkeys_local_rp/
    __init__.py       # public API surface (re-exports)
    identity.py        # generate_local_rp_identity, load_local_rp_identity
                        # (re-key of a classical identity), byte storage helpers
    begin.py           # begin_local_login
    act_as.py          # act-as grantee: begin_act_as, complete_act_as_callback,
                        # refresh_act_as_grant, present_act_as
    browser.py         # _linkkeys_apis https= discovery, browser URL and form
                        # POST builders, auto-submit page, callback token reader
    complete.py         # complete_local_login (the full verification chain)
    local_rp.py         # pure protocol helpers (envelope sign/verify, callback
                        # seal/open, timestamp/expiration checks) -- mirrors
                        # crates/liblinkkeys/src/local_rp.rs
    claims.py            # claim signature/revocation/expiry verification --
                        # mirrors crates/liblinkkeys/src/claims.rs
    revocation.py         # sibling-signed key revocation certificate
                        # verification + application to the trusted key set
                        # -- mirrors crates/liblinkkeys/src/revocation.rs
    crypto.py            # ML-DSA-65, X-Wing (ML-KEM-768 + X25519), AEAD, HKDF,
                        # fingerprint -- over the `cryptography` package
    dns.py                # _linkkeys/_linkkeys_apis TXT parsing, key pinning,
                        # the DnsResolver seam + SystemDnsResolver (dnspython)
    channel_binding.py    # TCP channel binding proofs (pure) -- mirrors
                        # crates/liblinkkeys/src/channel_binding.rs
    tls.py                 # TLS 1.3 over pyOpenSSL, with the TLS exporter
    transport.py            # the TCP dial seam + AddressPolicy
    rpc.py                   # CSIL-RPC framing, the Handshake/bind step,
                        # fetch_domain_keys /
                        # redeem_claim_ticket / refresh_act_as_grant
    encoding.py               # base64url-unpadded URL-parameter helpers
    timeutil.py                # UTC and signed-time (whole Unix seconds) helpers
    generated/                   # csilgen-generated CSIL types + CSIL-RPC
                        # client (checked in, never hand-edited -- see
                        # "Code generation" below)
  tests/
    conftest.py
    test_conformance_*.py    # one file per conformance vector JSON file
    test_flow.py               # fake-IDP end-to-end flow tests
    test_act_as.py             # act-as grantee vectors, begin, callback
    test_identity.py           # identity bundle and re-key of a classical identity
    test_pq_known_answers.py   # ML-DSA-65 and X-Wing known-answer tests
```

## Environment setup

System Python 3.10+ is fine; there is no repo-wide Python toolchain
precedent to follow beyond `csilgen/transports/python/` (a plain,
dependency-free package tested via `python3 -m unittest discover`) — this
SDK needs real third-party dependencies (`cryptography`, `pyOpenSSL`,
`dnspython`), so it adds a `pyproject.toml` and uses a venv.

The `cryptography` wheels bundle OpenSSL 3.5 or later, which has ML-DSA,
ML-KEM, and the X25519MLKEM768 TLS group. If you build `cryptography` from
source, link it to OpenSSL 3.5 or later.

```sh
cd sdks/local-rp/python
python3 -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
```

If the venv is from an earlier release, run `pip install -e '.[dev]'` again.
The post-quantum release adds `pyOpenSSL` and raises the `cryptography`
minimum.

## Running the tests

```sh
cd sdks/local-rp/python
source .venv/bin/activate
pytest
```

(Equivalently: `python -m pytest`, or `pytest sdks/local-rp/python` from the
repo root once the venv is active.) This is the command to wire into
`tools.sh test-local-rp-python` — this task's instructions say not to edit
`tools.sh` directly; see "Wiring into tools.sh" below.

## Code generation

Types + a CSIL-RPC-facing client are generated via:

```sh
csilgen generate --input csil/linkkeys.csil --target python-client \
  --output sdks/local-rp/python/linkkeys_local_rp/generated/
```

`python-client` was the right sub-target (over bare `python`, which also
emits a server surface this SDK never needs, or `python-typesonly`, which
would have meant hand-rolling the entire CBOR codec for ~15 local-RP
record types by hand). The generated `types.py` (dataclasses) +
`codec.py` (`to_cbor()`/`from_cbor()` methods, monkey-patched onto each
dataclass) turned out to produce **byte-identical canonical CBOR field
ordering** to the Rust `liblinkkeys` codec this whole protocol is specified
against — verified field-by-field against
`crates/liblinkkeys/src/generated/codec.gen.rs` before trusting it, and
confirmed by every conformance test in this package passing. `client.py` /
`client_async.py` are also generated and checked in (per "generate CSIL
types + client"), but this SDK's own `rpc.py` does not call through their
`DomainKeysClient`/`LocalRpClient` wrapper classes — historically because
their `Transport.call()` seam passed a lowercased service name (a csilgen
defect since fixed upstream; the regenerated client now passes verbatim CSIL
wire names, so switching to the wrappers is possible but optional).
`rpc.py` instead builds the two real `CsilRpcRequest`s directly, reusing
`generated/codec.py`'s `to_cbor()`/`from_cbor()` for the typed payloads —
mirroring exactly what the Rust reference SDK's own `rpc.rs` does, for an
analogous reason documented in its module doc.

Regenerate with the same command above; the output is fully reproducible
(re-running produces byte-identical files) and must never be hand-edited —
fix the generator or file a request instead.

## Dependency justification (AGENTS.md: "every dependency is a liability")

- **`cryptography`** (`>=49,<52`): the Python standard library has no
  ML-DSA, ML-KEM, X25519, AES-256-GCM, ChaCha20-Poly1305, or HKDF.
  `cryptography` is the de facto standard, maintained, audited library that
  covers this set. ML-DSA-65 and ML-KEM-768 need release 47 or later. It has
  no X-Wing, so `crypto.py` builds X-Wing from ML-KEM-768, X25519, and
  SHA3-256 (`hashlib`) as draft-connolly-cfrg-xwing-kem-06 specifies. The
  X-Wing known-answer vectors prove it.
- **`pyOpenSSL`** (`>=26.5,<27`): the TCP channel binding signs the TLS 1.3
  exporter (RFC 8446 §7.5). The standard library `ssl` module has no
  exporter API. `pyOpenSSL` has `Connection.export_keying_material`. The
  PyCA (the `cryptography` team) maintains it, and it uses the same bundled
  OpenSSL. This is decision D11 in `docs/post-quantum-migration.md`.
- **`dnspython`**: the standard library's `socket` module cannot perform DNS
  TXT queries (only address resolution). `dnspython` is the de facto
  standard pure-Python DNS library and is explicitly sanctioned by the
  design doc's matrix for this purpose.
- **`pytest`** (dev-only): this task's own instructions specify pytest as
  the test runner.

Nothing else. CBOR encode/decode reuses the generated `codec.py`'s
hand-rolled canonical encoder (no CBOR library dependency at all).

## App developer responsibilities

Same division of labor as every other LinkKeys SDK — this package returns
verified protocol facts; it never creates a session, writes to an app
database, or manages local user authorization:

- **Key material** (`LocalRpKeyMaterial` / the bytes from
  `local_rp_identity_to_bytes`): persist wherever your app stores its own
  secrets/configuration, with the same care as a database credential or API
  key — anyone holding these bytes can sign login requests and redeem claim
  tickets as your app.
- **`PendingLogin`**: persist it between `begin_local_login` and
  `complete_local_login` (`.to_dict()`/`.from_dict()` give you a JSON-safe
  round trip for an ordinary session store), and **discard it after one
  completion attempt**. This package owns no storage and cannot enforce
  single-use itself — replay protection at the app boundary is your job.
- **Sessions, local user records, authorization decisions**: entirely
  yours, using the verified facts `complete_local_login` returns.
- **The browser hand-off itself**: `begin_local_login` returns a form POST
  and a URL. This package never sends a response or opens a browser (a UX
  decision outside its scope — see the design doc's "Browser-only Flow").
  Serve `render_auto_submit_page(redirect.form)`.
- **The callback is a cross-site POST**: the IDP sends the browser with
  `POST` to `callback_url`. The browser does not send `SameSite=Lax` or
  `SameSite=Strict` cookies with this request. If your pending-login state
  needs a cookie, set that cookie `SameSite=None; Secure`. Or keep the state
  in a server-side store that does not need the cookie.
- **The identity file on upgrade**: see "Re-key on upgrade" below.

### Quickstart

```python
from datetime import datetime, timezone
from linkkeys_local_rp import (
    generate_local_rp_identity, load_local_rp_identity, begin_local_login,
    complete_local_login, GenerateLocalRpIdentityConfig, BeginLocalLoginConfig,
    local_rp_identity_to_bytes, render_auto_submit_page,
    encrypted_token_from_callback,
)

# At each start of the app: load the identity, or make one at first install.
config = GenerateLocalRpIdentityConfig(app_name="My LAN Jukebox", now=datetime.now(timezone.utc))
if stored_bytes is None:
    identity = generate_local_rp_identity(config)
    stored_bytes = local_rp_identity_to_bytes(identity)
    # ... write stored_bytes to your app's secret/config store ...
else:
    loaded = load_local_rp_identity(stored_bytes, config)
    identity = loaded.identity
    if loaded.replaced_fingerprint is not None:
        # A classical identity was re-keyed. Save the new bundle first,
        # then delete the old one. See "Re-key on upgrade".
        stored_bytes = local_rp_identity_to_bytes(identity)

# Per login attempt:
redirect, pending = begin_local_login(BeginLocalLoginConfig(
    key_material=identity,
    callback_url="http://jukebox.lan:8080/auth/callback",
    user_domain="alice@example.com", # a full login prefills alice; a bare domain only selects the IDP
    now=datetime.now(timezone.utc),
    # dns=my_dns_resolver,  # optional; defaults to SystemDnsResolver()
))
# Persist pending.to_dict() (e.g. in a server-side store), then answer the
# browser with the auto-submit page. Serve it with Cache-Control: no-store.
page = render_auto_submit_page(redirect.form)

# On callback, the IDP sends the browser with POST to callback_url. The form
# body carries `encrypted_token`. Give the raw body and the request URL:
encrypted_token = encrypted_token_from_callback(body=request_body, url=request_url)
verified = complete_local_login(
    identity, pending, encrypted_token, request_url, datetime.now(timezone.utc)
)
# verified.user_id, verified.user_domain, verified.claims, ... -- session
# creation, local user records, and authorization are all your app's job.
```

## Re-key on upgrade

Releases before the post-quantum release made classical identities: an
Ed25519 signing key and an X25519 encryption key (bundle magic `LKI1`). The
IDP does not accept these keys now. This SDK makes ML-DSA-65 + X-Wing
identities (bundle magic `LKI2`).

Call `load_local_rp_identity(stored_bytes, config)` at each start of the
app. It does these steps:

1. It reads a post-quantum bundle and returns it. `replaced_fingerprint` is
   `None`.
2. It does not change or delete a classical bundle. It makes a new
   identity from `config` and returns it. `replaced_fingerprint` is the
   fingerprint of the old identity.
3. It raises `IdentityError` for a bundle that it cannot read. It never
   replaces such a bundle, because the cause can be damage.

When `replaced_fingerprint` is not `None`, do these steps in this sequence:

1. Save the new bundle (`local_rp_identity_to_bytes(identity)`).
2. Make sure that the save is complete.
3. Delete the old bundle. Do not delete the old bundle before step 2.
4. Tell the operator. At the next login, the IDP shows the new descriptor.
   The operator must approve it again. The operator can revoke the old
   fingerprint at the IDP.

`local_rp_identity_from_bytes` raises `ClassicalIdentity` for a classical
bundle. It does not re-key.

## Wire types

- Every time field is a timezone-aware `datetime` in UTC. On the wire it is
  a CSIL `timestamp`: CBOR tag 0 over RFC 3339 text. The generated codec
  reads and writes it. Give `now` and other times with a timezone.
- A signed tuple payload (claim, key revocation, key vouch) carries its
  times as CBOR integers of whole Unix seconds. A signed time with a
  fraction of a second fails verification. It is not rounded.
- `AeadSuite`, `KeyAlgorithm`, `KeyUsage`, and the other closed vocabularies
  are the generated enums. On the wire each one is a CBOR unsigned integer.
  `supported_suites` takes `AeadSuite` values, for example
  `[AeadSuite.AES_256_GCM]`. `aead_suite_kdf_label(suite)` gives the text
  id (`aes-256-gcm`) that the callback box KDF binds.

## Browser endpoint discovery

`begin_local_login` does one DNS TXT lookup of `_linkkeys_apis.<domain>`
(the identity domain). The `https=` value of the first valid `v=lk1` record
names the browser-facing host. The form POST and the redirect URL use that
host. A path prefix in the `https=` value is kept. The identity domain stays in
`pending.user_domain`. Verification binds to the identity domain, never to
the discovered host.

Pass `dns=` to inject a `DnsResolver`. Omit it to use `SystemDnsResolver()`.

The lookup never fails the call. The hand-off falls back to
`https://<domain>` when:

- the DNS lookup fails,
- no valid record has an `https=` value, or
- the discovered base is not valid (not `https`, no host, or it carries
  userinfo, a query, or a fragment).

The helpers are exported for regular-RP glue too:
`resolve_browser_base(dns, identity_domain)` returns the base, and
`build_browser_endpoint(base, route, signed_request)` builds the URL for
`BROWSER_ROUTE_LOCAL_RP` or `BROWSER_ROUTE_AUTHORIZE`.

## Form POST hand-offs

A post-quantum signed request or sealed token is several KB of base64. Many
proxies refuse a request line over 8 KB, and a URL goes into logs and
browser history. Thus the browser carries these values in form bodies
(`application/x-www-form-urlencoded`):

- **Entry**: `redirect.form` is a `BrowserFormPost` (`action`, `fields`).
  The fields are `signed_request` and, for a full login, `username`.
  `render_auto_submit_page(form)` gives an HTML page that posts the form at
  once. Without JavaScript, the person selects the Continue button. The page
  escapes every value. Give your own localized text with `title`,
  `message`, `continue_label`, and `lang`. Give `script_nonce` when your
  Content Security Policy needs a nonce. `redirect.redirect_url` (GET) works
  only for small requests.
- **Return**: the IDP sends the browser with `POST` to `callback_url`,
  exactly as signed, with the form field `encrypted_token`.
  `encrypted_token_from_callback(body=..., url=...)` reads it. For one
  release it also reads a GET callback (`?encrypted_token=`). Give the URL
  that the request arrived at to `complete_local_login` as `arrived_url`.
- `build_browser_form_post` and `resolve_browser_form_post` build the form
  for regular-RP glue (`BROWSER_ROUTE_AUTHORIZE`).

## Act-as grants

An act-as grant lets this app act as a user at an enrolled application (the
audience). The user approves the grant at the user's home domain. The home
domain signs it. The protocol is in
[`docs/spec/reserved/act-as-grants.md`](../../../docs/spec/reserved/act-as-grants.md).
It is Reserved and can change.

A local RP can be a grantee only. A local RP can be a grantee only after its
home domain approved it. A local RP cannot be an audience, because a peer
cannot find its keys through DNS.

The descriptor signing key signs every request and presentation. The proof
carries the signed descriptor.

1. Get the audience's `SignedActAsScopeSet` as CBOR bytes. The format of
   that exchange is between this app and the audience.
2. Call `begin_act_as(BeginActAsConfig(key_material=..., user_domain=...,
   scope_set=..., callback_url=..., now=...))`. Optional fields:
   `requested_lifetime_seconds`, `requested_renewal_window_seconds`, `dns`,
   and `request_window_seconds` (default 300, maximum 900). Keep the returned
   `PendingActAs` (`to_dict()` / `from_dict()`). Send the browser with the
   form POST `redirect.form` (`render_auto_submit_page`).
   `redirect.redirect_url` is the same request as a GET URL. Browser
   endpoint discovery and its fallback are the same as for
   `begin_local_login`. The route is `/auth/act-as`.
3. On the callback, call `complete_act_as_callback(pending, arrived_url)`.
   It compares the `nonce` in constant time and returns `act_as_grant_id`.
   Use `pending` one time only.
4. Call `refresh_act_as_grant(key_material, pending.user_domain, grant_id,
   now)` to get the grant. It calls `ActAs/refresh-grant` over the same
   bound TCP path as claim-ticket redemption. It returns `grant` and
   `signed`. Call it again when less than half of the grant's life remains.
5. For each call to the audience, call `present_act_as(grant, audience,
   request_digest, now, nonce, key_material)`. Send `credential_cbor` with
   the call. The audience defines `request_digest`. Use a new random `nonce`
   for each call.

The SDK writes every request and presentation time in UTC and in whole
seconds (`act_as_time`).

The SDK does not verify the grant. The audience verifies it.

## Security notes

- **Key storage**: see "App developer responsibilities" above.
- **Revocation semantics**: revoking this local RP identity at a LinkKeys
  domain stops future logins there and kills that RP's outstanding claim
  tickets immediately (redemption re-checks approval status on every call).
  It does **not** reach into sessions the app already minted from a prior
  successful login — session lifecycle is the app's to manage.
- **No key continuity / rotation**: generating a new identity means a new
  fingerprint and re-approval at every LinkKeys domain that should allow the
  app. There is no "same app, new key" continuity story in this protocol
  version.
- **Algorithms**: ML-DSA-65 signatures (FIPS 204, hedged) and the X-Wing
  hybrid KEM for the callback box. The SDK verifies an Ed25519 signature
  only before 2027-01-21T00:00:00Z (`crypto.CLASSICAL_SUNSET_UNIX`), as
  liblinkkeys does. It never makes one.
- **Network trust anchor**: each TCP connection uses TLS 1.3. OpenSSL 3.5
  and later offer the X25519MLKEM768 group first. The server certificate is
  a throwaway certificate, and the SDK does not check it. Before the SDK
  sends a request, the server must prove its domain (`rpc.bind_connection`):
  the first frame is `Handshake/bind`, and the server signs the TLS exporter
  (label `EXPORTER-linkkeys-binding`, no context) with a key whose
  fingerprint is in the DNS `fp=` set. The SDK refuses a proof with the
  wrong role, a key outside the set, a bad signature (for example, a proof
  from another session that a relay forwards), or a client domain that it
  did not prove. Then it closes the connection and sends no request
  (`rpc.BindingRefused`). Domain public keys fetched over the network are
  only ever trusted after DNS `fp=` pinning.
- **No client proof**: this SDK never proves a domain on the connection
  (`client_proof` is null). The redemption request's own signature is the
  possession proof.
- **Default DNS resolver**: the OS-configured system resolver via
  `dnspython`. LAN resolver spoofing is an accepted, documented tradeoff for
  this mode (the design doc's "Decided" section). Inject a hardened
  `DnsResolver` (e.g. a DoH client) if your deployment needs more.
- **Address policy**: the default `Transport` (`StdTransport`) dials
  whatever address DNS returns, including private/loopback/LAN addresses —
  that is the entire point of this mode. Pass
  `StdTransport(policy=AddressPolicy.PUBLIC_ONLY)` to opt into a stricter
  SSRF-guard posture; nothing in this package applies that restriction by
  default.
- **Expiration**: `check_expirations(identity, now)` reports `notice` (180
  days remaining), `warning` (90 days), `critical` (30 days), and `expired`
  thresholds as facts — this package never blocks a login or forces
  rotation on its own; that decision is the app's.

## Testing

- `tests/test_conformance_*.py` consume every file under
  `sdks/local-rp/conformance/` (`keys`, `envelopes`, `callback_box`,
  `url_params`, `dns`, `tickets`, `expirations`, `revocations`, `claims`,
  `channel_binding`), positive and negative cases, exercising this SDK's own
  wrappers directly.
- The vector signatures are deterministic ML-DSA-65. This SDK signs in
  hedged mode, so tests that sign verify the signature and compare all
  other bytes. `cryptography` has no derandomized ML-KEM encapsulation, so
  the callback box vectors test the decapsulating side. A seal-then-open
  round trip tests the sealing side.
- `tests/test_pq_known_answers.py` runs the ML-DSA-65 (NIST ACVP) and X-Wing
  known-answer vectors from `crates/liblinkkeys/tests/data/pq_known_answers.json`.
- `tests/test_flow.py` runs `complete_local_login`'s full verification chain
  end-to-end against a real (but locally spun up) TLS 1.3 + channel binding
  + CSIL-RPC fake IDP, with a fake `DnsResolver` injected (no real DNS or
  network). It has a happy path (POST callback and legacy GET callback),
  one test per verification-chain failure, and the channel binding
  refusals (relayed proof, wrong role, key outside the DNS set, unproven
  client domain, bind error, DNS pin mismatch). Each refusal test checks
  that the fake IDP received no request after the bind.
- `tests/test_identity.py` tests the `LKI2` bundle and the re-key of a
  classical `LKI1` bundle.

Test count as of this writing: **139 passed**, no skips, no xfails.

## Wiring into `tools.sh`

`./tools.sh test-local-rp-python` runs:

```sh
cd sdks/local-rp/python && source .venv/bin/activate && python -m pytest -q
```

It needs the venv from "Environment setup".

## Revocation certificates

Sibling-signed key revocation certificates
(`crates/liblinkkeys/src/revocation.rs`; conformance authority:
`sdks/local-rp/conformance/revocations.json` + its README section) are fully
supported: `rpc.fetch_domain_keys` always fetches
`DomainKeys/get-revocations`. It does not use the server-asserted
`recent_revocations_available` hint to skip the fetch. It **applies** every quorum-verified certificate to the trusted key set — the
target key is dropped no matter what its own fetched entry says (its
`revoked_at` may well be unset; that is the whole point of the sibling
channel). Verification semantics (`revocation.py`): quorum of 2 distinct,
currently-valid sibling signing keys; the target's self-signature never
counts; each signature covers the five-element
`CBOR([tag, target_key_id, target_fingerprint, revoked_at, signing_domain])`
tuple (the older house tuple pattern — NOT the local-RP two-element envelope
framing; `revoked_at` is a CBOR integer of whole Unix seconds, and a
certificate whose `revoked_at` has a fraction of a second counts no
signatures) recomputed from that signature's own wire `domain` field; sibling
validity is a wall-clock check. A failed revocation fetch fails the login
(fail closed), the same as the Go and Rust SDKs. A certificate that arrives
and verifies is always applied.

## Known scope limits / follow-ups

- **Suite negotiation** only supports what the conformance vectors and Rust
  reference SDK exercise (`aes-256-gcm`, `chacha20-poly1305`); no other
  registry entries exist to add.
- Generator ambiguity encountered and resolved: see "Code generation" above
  for the `python-client` sub-target choice and the filed csilgen request
  about the generated `Transport` seam's service-name casing.
