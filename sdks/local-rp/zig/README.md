# linkkeys_local_rp (Zig)

Zig SDK for LinkKeys' **DNS-less local RP identity** mode — see
`dns-less-local-rp-design.md` at the repo root for the full design; this
module implements its "SDK API Shape" section. It lets a locally installed
app (a LAN jukebox, a desktop tool, a self-hosted service with no public
DNS) use LinkKeys for login without running its own DNS-pinned relying
party. The app's identity is the fingerprint of a locally-generated signing
key (SSH-host-key style), not a domain.

Module name: `linkkeys_local_rp` (see `build.zig`). Like the Go SDK, this is
a standalone package — there is no "liblinkkeys-zig"; this module *is* the
local-RP protocol implementation for Zig, reimplementing the pure
envelope/sealed-box/claims/revocation/DNS logic from
`crates/liblinkkeys/src/{local_rp,crypto,claims,revocation,dns,encoding}.rs`
directly, verified byte-for-byte against the shared conformance vectors in
`sdks/local-rp/conformance/`.

## Algorithms

- Signatures: ML-DSA-65 (FIPS 204, pure, empty context). The public key is
  1952 bytes. The signature is 3309 bytes. The private key is the 32-byte
  seed. The SDK signs in hedged mode. It accepts hedged and deterministic
  signatures.
- Encryption of the login callback: the X-Wing KEM
  (draft-connolly-cfrg-xwing-kem-06). The public key is 1216 bytes. The
  ciphertext is 1120 bytes. The private key is the 32-byte seed.
- Ed25519: the SDK verifies an Ed25519 signature from a domain only before
  `crypto.classical_sunset_unix` (1800489600, 2027-01-21T00:00:00Z). It
  never makes a new Ed25519 key. A local RP descriptor must use ML-DSA-65
  and X-Wing.
- `KeyAlgorithm` on the wire: `ed25519`=1, `x25519`=2, `ml_dsa_65`=3,
  `x_wing`=4.

## Dependency: the system OpenSSL

This SDK links the system `libssl` and `libcrypto` (OpenSSL 3.5 or later;
tested with 4.1.1). Install the OpenSSL development headers, for example
`openssl` on Arch Linux or `libssl-dev` on Debian.

Why this dependency is necessary:

- Zig 0.14.1 `std.crypto` has no ML-DSA.
- The Zig 0.14.1 std ML-KEM key generation does not give the FIPS 203 keys
  (it fails the X-Wing vectors). The SDK uses the OpenSSL ML-KEM-768 and
  builds X-Wing on it with std X25519, SHA3-256, and SHAKE256.
- `std.crypto.tls.Client` has no TLS exporter and no `X25519MLKEM768` key
  exchange. Channel binding needs the exporter.

The SDK uses OpenSSL only through `src/ossl.zig` (`@cImport`), `src/crypto.zig`
(ML-DSA-65, ML-KEM-768), and `src/tls.zig` (the TLS client). AES-GCM,
ChaCha20-Poly1305, HKDF-SHA256, SHA-256, X25519, and SHA-3 come from
`std.crypto`.

## Pinned Zig version

**Zig 0.14.1**, exactly the version `catalyst-tools` provides:

```sh
source "${CATALYST_TOOLS:-$HOME/.local/catalyst-tools}/env.sh"
```

`std.crypto` API names move between Zig versions (design doc, Language
Crypto Matrix, Zig row); this SDK's crypto mappings (`src/crypto.zig`) are
verified against 0.14.1's stdlib source specifically, not just "whatever
`zig` happens to be on `PATH`".

## Test command

```sh
cd sdks/local-rp/zig && zig build test
```

Runs, in one `test` step:

- in-source unit tests across every `src/*.zig` file (CBOR canonicalization,
  crypto primitives, timestamp arithmetic, DNS TXT parsing, claim and
  revocation verification, channel-binding proof checks, form POST helpers,
  and the re-key of a classical identity)
- `tests/conformance.zig`: every vector in `sdks/local-rp/conformance/`
  (`keys.json`, `envelopes.json`, `callback_box.json`,
  `channel_binding.json`, `url_params.json`, `dns.json`, `tickets.json`,
  `expirations.json`, `revocations.json`, `claims.json`), positive and
  negative cases, with the same case-count assertions as the Go and Rust
  SDKs. It also runs the X-Wing and ML-DSA-65 known-answer vectors in
  `crates/liblinkkeys/tests/data/pq_known_answers.json`.
- `tests/flow.zig`: `beginLocalLogin`/`completeLocalLogin` end to end
  against a fake IDP on a loopback socket. Channel binding runs on each
  connection. The socket has no TLS; a fixed value stands in for the TLS
  exporter. Tests: the form POST callback and the old GET callback, and
  channel-binding failures (relayed proof, wrong role, key not in the DNS
  `fp=` set, a client domain for an anonymous client) that send no request.
- `tests/act_as.zig`: act-as grantee support. It checks the exact bytes in
  `sdks/regular-rp/conformance/act_as_grantee_signing.json` (case
  `local_rp_grantee`), `beginActAs` URL discovery and fallback, the
  callback nonce check, and `refreshActAsGrant` against a fake IDP
- `tests/tls.zig`: the real TLS client against a local OpenSSL TLS 1.3
  server with a self-signed certificate. It checks that both sides get the
  same exporter, that the key exchange is `X25519MLKEM768`, and that a
  relayed proof sends no request.

Last run: **129/129 tests pass** (75 in-module unit tests, 22
conformance-vector tests, 21 flow tests, 9 act-as tests, 2 TLS tests). No
test does a live DNS request: every test injects a fake resolver.

## Browser endpoint discovery

`beginLocalLogin` does one DNS TXT lookup. It reads
`_linkkeys_apis.<identity-domain>` and selects the first valid LinkKeys v1
record with an `https=` endpoint. That endpoint is the browser-facing host
(see `docs/spec/trust-and-anchors.md`). The identity domain is a trust and
discovery domain. It is not always the host that serves the login routes.

The redirect URL is built from three parts:

1. The discovered base, for example `https://login.example.com/linkkeys`.
2. The route `/auth/local-rp` (`browser_route_local_rp`).
3. The `signed_request` parameter (and `username` for a full login).

The SDK gives the same request two ways:

- `redirect.form` (`FormPost`): use this. It is a form POST to the route
  with the fields `signed_request` and, for a full login, `username`. An
  ML-DSA-65 signed request is large (approximately 10 KB of base64url
  text), so a URL can be too long for some browsers and proxies.
  `FormPost.autoSubmitHtml` writes an HTML page that sends the form when it
  loads. It also has a **Continue** button for a browser with no
  JavaScript. `FormPost.encodedBody` gives the
  `application/x-www-form-urlencoded` body.
- `redirect.redirect_url`: the same request in the query. Use it only when
  a form POST is not possible.

A path prefix in the `https=` value is preserved. The base must use `https`,
must have a host, and must not carry userinfo, a query, or a fragment.
Records that fail these checks are skipped. The URL is parsed and emitted
with `std.Uri`.

Fallback rule: when the lookup fails, when no valid record carries `https=`,
or when the discovered base is invalid, the SDK uses
`https://<identity-domain>`. This keeps a domain that serves its browser
routes at the apex working without a `_linkkeys_apis` record.

Inject a resolver with `BeginLocalLoginConfig.dns`. `null` selects the
system resolver (`dns.SystemDnsResolver`). Tests inject a fake resolver so
that no live DNS request happens.

`PendingLogin.user_domain` always stays the identity domain.
`completeLocalLogin` binds verification to that domain, never to the
discovered host.

The helpers are exported for other glue (for example a regular RP building
`/auth/authorize`):

```zig
const base = try lrp.resolveBrowserBase(allocator, my_dns_resolver.resolver(), "example.com");
const url = try lrp.buildBrowserEndpoint(allocator, base, lrp.browser_route_authorize, signed_request_param);
```

## No csilgen Zig target — hand-written wire codec

No csilgen generator targets Zig. Per this repo's `AGENTS.md`, a request
for one has been filed in the csilgen repo's inbox
(`~/repos/catalystcommunity/csilgen/docs/csilgen-requests/zig-target.md`,
`Status: open`). Until it lands, `src/cbor.zig` is a hand-written, minimal
canonical-CBOR value-tree codec (unsigned/negative integers, bool, null,
text/byte strings, definite-length arrays/maps, tag-24 for CSIL-RPC
payloads — no floats, no indefinite-length items, matching the protocol's
actual needs) and `src/types.zig` hand-writes the CSIL struct + encode/
decode pairs the local-RP protocol needs, field-for-field against
`sdks/local-rp/go/generated/{types,codec}.gen.go`. Map keys are encoded
sorted bytewise by their own encoded bytes (RFC 8949 §4.2.1, canonical
CBOR) — decoding is always by key-name lookup, so this SDK stays wire-
compatible with the Go/Rust reference codecs even though their generated
encoders emit a fixed declaration order rather than a strictly sorted one
(both are valid CBOR encodings of the same map).

Wire forms that the hand-written codec writes and reads:

- A CSIL `timestamp` field is CBOR tag 0 that wraps RFC 3339 text in UTC
  (for example `2026-01-01T00:00:00Z`). The Zig structs keep the text. The
  decoder refuses a value without tag 0 and text that is not RFC 3339.
- A closed vocabulary is an unsigned integer on the wire. The Zig structs
  keep the text id. `KeyAlgorithm`: `ed25519`=1, `x25519`=2. `KeyUsage`:
  `sign`=1, `encrypt`=2, `agree`=3. `AeadSuite`: `aes-256-gcm`=1,
  `chacha20-poly1305`=2. The decoder refuses an unknown number.
- The callback-box KDF context binds the suite text id, not the number.
- A signed tuple payload (claim, key revocation, key vouch) holds each time
  as a CBOR integer of whole Unix seconds. A signed time with a fraction of
  a second is not rounded: verification fails
  (`error.FractionalSignedTimestamp`).

`src/rpc.zig` likewise hand-builds the CSIL-RPC request/response envelope
(`v`/`service`/`op`/`payload:#6.24(bstr)` and `v`/`status`/`variant`/
`error`/`payload`) and the 4-byte big-endian length-prefix stream framing,
directly against `~/repos/catalystcommunity/csilgen/docs/csil-rpc-transport.md`
and `csil-transport-conventions.md`.

## TCP transport: TLS 1.3 with channel binding

Each TCP call (`fetchDomainKeys`, `redeemClaimTicket`, `refreshActAsGrant`)
goes through `rpc.call`. The steps are:

1. `rpc.defaultSecureDial` (`src/tls.zig`) opens TLS 1.3 with the system
   OpenSSL. It offers `X25519MLKEM768` first and `X25519` second. It
   accepts any server certificate, because the certificate is not the
   trust anchor. OpenSSL still verifies the handshake signature.
2. The client exports 32 bytes with the label `EXPORTER-linkkeys-binding`
   and no context.
3. `rpc.bindChannel` sends `Handshake/bind` with an empty
   `ChannelBindRequest` as the first frame.
4. The client verifies the `server_proof` in the response:
   - the role is `server` (1);
   - the SHA-256 fingerprint of the proof key is in the DNS `fp=` set of
     the domain;
   - the algorithm can sign;
   - the signature verifies over CBOR
     `["linkkeys-tls-binding-v1alpha", domain, 1, bstr(exporter)]`;
   - `client_domain` is null.
5. Only then does the client send the request.

If a step fails, the client closes the connection and sends no request.
A man in the middle has another TLS session and thus another exporter, so a
relayed proof does not verify.

`CompleteLocalLoginConfig.secure_dial` and `RefreshActAsGrantConfig.secure_dial`
let tests replace the dialer. The replacement returns an `rpc.Channel` with
its exporter. `rpc.call` always does the channel binding, also with a
replacement dialer.

## Quickstart

```zig
const std = @import("std");
const lrp = @import("linkkeys_local_rp");

// Once, at install/setup time — persist the returned bytes with ordinary
// application-secret care (see "Security notes" below).
const identity = try lrp.generateLocalRpIdentity(allocator, .{
    .app_name = "My LAN Jukebox",
    .now = std.time.timestamp(),
});
const stored_bytes = try lrp.localRpIdentityToBytes(allocator, identity);
// ... write stored_bytes to your app's secret/config store ...

// Later, at each start. A classical (Ed25519/X25519) identity is re-keyed;
// see "Re-key of a classical identity" below.
const loaded = try lrp.loadLocalRpIdentity(allocator, stored_bytes, .{ .now = std.time.timestamp() });
if (loaded.rekeyed) {
    try saveDurably(loaded.stored_bytes); // first save the new identity
    try deleteOldIdentity(); // then delete the old one
}
const identity2 = loaded.identity;

// Per login attempt:
const result = try lrp.beginLocalLogin(allocator, .{
    .key_material = identity2,
    .callback_url = "http://jukebox.lan:8080/auth/callback",
    .user_domain = "alice@example.com", // a full login prefills alice; a bare domain only selects the IDP
    .now = std.time.timestamp(),
});
// Persist `result.pending` in a server-side session tied to the browser
// (see "Cookies" below). Then send the browser the auto-submit page:
const page = try result.redirect.form.autoSubmitHtml(allocator);
// ... send `page` as the text/html response body ...
// Do not change the form (see "Browser endpoint discovery" above). Set
// `.dns` to inject a resolver; null selects the system resolver.

// On callback, the IDP sends a form POST to the callback URL with the
// field `encrypted_token`. Read it from the request body. `arrived_url` is
// the URL the POST arrived at.
const encrypted_token = try lrp.parseCallbackForm(allocator, request_body);
const verified = try lrp.completeLocalLogin(allocator, .{
    .key_material = identity2,
    .pending = result.pending,
    .encrypted_token = encrypted_token,
    .arrived_url = arrived_url,
    .now = std.time.timestamp(),
    .transport = lrp.defaultTransport(),
    .dns = my_dns_resolver.resolver(),
});
// verified.user_id, verified.user_domain, verified.claims, ... — session
// creation, local user records, and authorization are all your app's job.
```

For one more release, the IDP can also send the callback as a GET with
`?encrypted_token=` in the query. Then pass the query value as
`encrypted_token` and the full URL as `arrived_url`. The SDK removes the
parameter before it compares the URL.

## Cookies

The callback is a cross-site form POST from the IDP. A browser sends a
`SameSite=Lax` or `SameSite=Strict` cookie on a cross-site GET navigation
but not on a cross-site POST. Thus the cookie that finds the pending login
must have `SameSite=None; Secure`. `Secure` needs an `https` callback URL.
Keep the cookie short-lived and remove it after one completion attempt.

## Re-key of a classical identity

An identity that this SDK stored before the post-quantum change has
Ed25519 and X25519 keys (bundle magic `LKI1`). A domain does not accept
such a descriptor. `loadLocalRpIdentity` makes a new ML-DSA-65 and X-Wing
identity from it. It keeps the app name, the local domain hint, and the
AEAD suites. `localRpIdentityFromBytes` refuses an `LKI1` bundle
(`error.ClassicalIdentity`).

When `loaded.rekeyed` is true, do these steps in this sequence:

1. Save `loaded.stored_bytes` durably.
2. Only after step 1 is complete, delete the old identity. If you delete
   it first and the save fails, the app has no identity.
3. Tell the operator. The fingerprint is new, so the operator must approve
   the app again at each LinkKeys domain. `loaded.previous_fingerprint` is
   the old fingerprint. The operator can revoke its approval.

If the app stops between step 1 and step 2, the next start loads the new
identity (it is not classical) and the app can delete the old one then.

## App responsibilities (this SDK owns none of these)

Per the design doc: *"SDKs must not own application storage, sessions,
database writes, or local user authorization."* Concretely, the app owns:

- **Key material** (`LocalRpKeyMaterial` / the bytes from
  `localRpIdentityToBytes`): persist it wherever the app stores its own
  secrets/configuration, with the care described below.
- **`PendingLogin`**: persist it between `beginLocalLogin` and
  `completeLocalLogin`, and **discard it after one completion attempt**.
  This module owns no storage and cannot enforce single-use itself —
  replay protection at the app boundary is the app's responsibility.
- **Cookies**: the pending-login cookie must be `SameSite=None; Secure`
  (see "Cookies" above).
- **Re-key storage**: save a re-keyed identity before you delete the old
  one (see "Re-key of a classical identity" above).
- **Sessions, local user records, authorization decisions**: entirely the
  app's, using the verified facts this SDK returns.
- **Memory**: every public entry point takes an explicit `allocator` and
  returns data owned by it (arena-friendly — pass an
  `std.heap.ArenaAllocator` scoped to one login attempt and free it in one
  shot when done, the idiomatic Zig pattern for this shape of API).

## Security notes

- **Key storage**: the private key fields inside `LocalRpKeyMaterial` don't
  directly identify a user, but they control this app's entire local RP
  identity — anyone holding them can sign login requests and redeem claim
  tickets as this app. Store them with ordinary application-secret care
  (the same tier as a database credential or API key), not merely as
  configuration.
- **Revocation semantics**: revoking this local RP identity at a LinkKeys
  domain stops future logins there and kills that RP's outstanding claim
  tickets immediately (redemption re-checks approval status on every
  call). It does **not** reach into sessions the app already minted from a
  prior successful login — session lifecycle is the app's to manage.
- **No key continuity / rotation**: a new identity (also a re-key) has a
  new fingerprint. The operator must approve it again at every LinkKeys
  domain that allows the app. This protocol version has no "same app, new
  key" continuity.
- **Network trust anchor**: domain public keys and revocation certificates
  fetched over the network (`rpc.fetchDomainKeys`) are only ever trusted
  after DNS `fp=` pinning (`dns.trustKeys`) — an unpinned/unauthenticated
  key can never reach the verification chain. The default DNS resolver
  (`dns.SystemDnsResolver`) is a hand-rolled, bounded UDP client discovering
  its nameserver from `/etc/resolv.conf` (Linux/POSIX only — inject your own
  `DnsResolver` on other platforms or for hardening, e.g. a DoH client). LAN
  resolver spoofing is an accepted, documented tradeoff for this mode
  (design doc, "Decided").
- **Channel binding**: each TCP connection is bound to a key in the DNS
  `fp=` set before the SDK sends a request (see "TCP transport" above). The
  TLS certificate is not checked; the binding proof is the trust anchor on
  the connection.
- **Address policy**: the default `Transport` (`StdTransport`) dials
  whatever address DNS returns, including private/loopback/LAN addresses —
  that is the entire point of this mode. Set `StdTransport.policy` to
  `.public_only` to opt into a stricter SSRF-guard posture if your
  deployment wants it; nothing in this package applies that restriction by
  default.
- **Expiration**: `checkExpirations(identity, now)` reports `notice` (180
  days remaining), `warning` (90 days), `critical` (30 days), and `expired`
  thresholds as facts — this package never blocks a login or forces
  rotation on its own; that decision is the app's.
- **Claim-signer domain fan-out is bounded**: `completeLocalLogin` caps the
  number of distinct claim-signer domains it will fetch keys for
  (`complete.max_claim_signer_domains = 8`), so a malicious/compromised
  home IDP cannot use an unbounded claim-signature domain list to make this
  SDK perform many outbound DNS/TCP calls to attacker-chosen targets (an
  SSRF/DoS amplification vector) before any signature is actually checked.

## Act-as grants

An act-as grant lets this local RP (the grantee) act as a user at an
enrolled application (the audience). The user approves the grant at the
user's home domain. The home domain signs it. See
`docs/spec/reserved/act-as-grants.md`.

Rules:

- A local RP can be a grantee only after its home domain approved it. The
  home domain refuses a request from a local RP that it did not approve.
- A local RP cannot be an audience. A peer cannot find its keys through DNS.
- The descriptor signing key signs every grantee message. The proof carries
  the signed descriptor.
- A local RP has no enrolling account. A grant request never sends
  `grantee_handle_claim`.
- The SDK copies the audience's `SignedActAsScopeSet` (`scope_set` bytes,
  `signer_instance_id`, and the `signatures` array) into the request
  without a change. It does not verify the audience signatures.

Steps (`src/act_as.zig`):

1. Get the audience's signed scope set (CBOR of `SignedActAsScopeSet`)
   through the audience's own protocol.
2. Call `beginActAs`. It signs an `ActAsGrantRequest` and returns a form
   POST to `<browser base>/auth/act-as` (field `signed_request`; send it as
   for a login), the same request as a URL, and a `PendingActAs`. The browser base comes from `_linkkeys_apis` discovery,
   with a fallback to `https://<domain>`. The request window is 300 seconds
   by default and 900 seconds at most. Keep `PendingActAs` for one callback.
3. When the browser comes back, call `completeActAsCallback` with the
   callback URL or query. It compares the `nonce` with the pending nonce in
   constant time and returns `act_as_grant_id`.
4. Call `refreshActAsGrant` to get the grant (`ActAs/refresh-grant` on the
   user's home domain, through the same discovery and `SecureDial` path as
   claim-ticket redemption). The SDK refuses a returned grant unless its
   `grant_id`, its local-RP grantee fingerprint, and its `subject_domain`
   match the request. The SDK does not verify the home domain's signature;
   the audience does. Call it again when less than half of the grant's life
   remains.
5. For each call to the audience, call `presentActAs`. It signs an
   `ActAsPresentation` and returns the `ActAsCredential` and its CBOR.

`refreshActAsGrant` uses the same TLS and channel binding as
`completeLocalLogin` (see "TCP transport" above).

## Layout

```text
sdks/local-rp/zig/
  build.zig, build.zig.zon    module + test wiring
  src/
    cbor.zig                  canonical CBOR value tree (encode/decode)
    types.zig                 CSIL structs + encode/decode pairs
    crypto.zig                ML-DSA-65, X-Wing, Ed25519 verify, AEADs, HKDF, SHA-256
    ossl.zig                  the OpenSSL @cImport
    local_rp.zig               envelope sign/verify, sealed box, timestamps
    claims.zig                 claim signature verification (+ test-only signing)
    revocation.zig             sibling-signed revocation certificate verification
    dns.zig                    TXT parsing/pinning + hand-rolled UDP DNS client
    encoding.zig                base64url URL-param helpers
    identity.zig               generateLocalRpIdentity, storage, re-key on load
    begin.zig                  beginLocalLogin
    browser.zig                _linkkeys_apis https= discovery, browser URL + form POST
    complete.zig                completeLocalLogin (full verification chain), callback form
    rpc.zig                    CSIL-RPC envelope + framing, bind, fetch/redeem
    transport.zig               Transport seam + default TCP dialer
    act_as.zig                  act-as grantee: begin, callback, refresh, present
    tls.zig                     OpenSSL TLS 1.3 client + exporter
    channel_binding.zig         Handshake/bind proof payload and checks
    root.zig                   module entry point / flat re-exports
  tests/
    conformance.zig            every sdks/local-rp/conformance/*.json vector
    flow.zig                   end-to-end begin/complete against a fake IDP
    act_as.zig                 act-as grantee vectors, begin, callback, refresh
    tls.zig                    real TLS client against a local OpenSSL server
    support.zig                plaintext test channel + fake-IDP bind handler
```
