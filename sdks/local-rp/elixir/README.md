# linkkeys_local_rp (Elixir)

Elixir SDK for LinkKeys' **DNS-less local RP identity** mode — see
`dns-less-local-rp-design.md` at the repo root for the full design; this
package implements its "SDK API Shape" section. It lets a locally installed
app (a LAN jukebox, a desktop tool, a self-hosted service with no public DNS)
use LinkKeys for login without running its own DNS-pinned relying party. The
app's identity is the fingerprint of a locally-generated signing key
(SSH-host-key style), not a domain.

All keys and signatures are post-quantum (docs/post-quantum-migration.md):
ML-DSA-65 (FIPS 204) signs, and the X-Wing hybrid KEM (ML-KEM-768 + X25519)
encrypts the callback. Each private key is a 32-byte seed.

Mirrors the Rust reference SDK (`sdks/local-rp/rust/`) and the Python SDK
(`sdks/local-rp/python/`) module-for-module — read those first if you want
the fullest picture; this one notes only where Elixir differs.

## Requirements

- **Elixir 1.17+** (developed/tested against Elixir 1.20.2)
- **Erlang/OTP 28.1 or later, linked to OpenSSL 3.5 or later**
  (developed and tested on OTP 29 with OpenSSL 4.1.1). The SDK uses:
  - `:crypto` with `:mldsa65` (sign and verify), `:mlkem768` (encapsulate
    and decapsulate), `:x25519`, `:sha3_256`, `:sha3_512`, `:shake128`,
    `:shake256`, and `:crypto_one_time_aead` for `:aes_256_gcm` and
    `:chacha20_poly1305`. Make sure that
    `:crypto.supports(:public_keys)` contains `:mldsa65` and
    `:crypto.supports(:kems)` contains `:mlkem768`.
  - `:ssl` for TLS 1.3, the `x25519mlkem768` key exchange group, and
    `:ssl.export_key_materials/4` (the TLS exporter for the channel
    binding).
  - `:inet_res` for DNS TXT lookups
  - OTP 27+'s built-in `:json` module (test-support only)
- **Zero hex dependencies.** Everything above ships in the Erlang/OTP
  standard distribution; `mix.exs` declares no runtime deps. The
  post-quantum decision D11 allows a dependency for PQ crypto or the TLS
  exporter. This SDK does not need one.

## Package layout

```
sdks/local-rp/elixir/
  mix.exs
  lib/
    linkkeys_local_rp.ex       # public API surface (delegates)
    linkkeys_local_rp/
      cbor.ex          # hand-written canonical CBOR codec (RFC 8949 §4.2.1)
      types.ex          # hand-written CSIL wire types + to_cbor/from_cbor
      crypto.ex           # sign/verify (ML-DSA-65; Ed25519 verify until the
                          # classical sunset), AEAD, HKDF, fingerprint
      pq.ex               # ML-DSA-65 and ML-KEM-768 public keys from seeds,
                          # X-Wing KEM over :crypto
      local_rp.ex           # pure protocol helpers (envelope sign/verify,
                            # callback seal/open, timestamp/expiration checks)
                            # -- mirrors crates/liblinkkeys/src/local_rp.rs
      claims.ex               # claim signature/revocation/expiry verification
                            # -- mirrors crates/liblinkkeys/src/claims.rs
      revocation.ex            # sibling-signed key revocation certificate
                            # verification + application to the trusted set
                            # -- mirrors crates/liblinkkeys/src/revocation.rs
      dns.ex                     # _linkkeys/_linkkeys_apis TXT parsing, key
                            # pinning, the DNS resolver seam + system default
      tls.ex                      # TLS 1.3 client, X25519MLKEM768, exporter
      channel_binding.ex          # Handshake/bind proof payload + verify
      transport.ex                  # the TCP dial seam + address policy
      rpc.ex                          # CSIL-RPC framing + fetch_domain_keys /
                            # redeem_claim_ticket
      encoding.ex                      # base64url-unpadded URL-parameter
                            # helpers
      browser.ex                        # _linkkeys_apis https= discovery +
                            # browser route URL building
      timeutil.ex                        # timestamp wire forms (tag 0,
                            # signed whole seconds) + RFC3339 parse/format
      identity.ex                          # generate_local_rp_identity +
                            # byte storage helpers
      begin.ex                              # begin_local_login
      complete.ex                            # complete_local_login (the full
                            # verification chain)
      act_as.ex                              # act-as grants, grantee side
  test/
    support/vectors.ex        # conformance-vector JSON loader (uses :json)
    conformance_*_test.exs    # one file per conformance vector JSON file
    flow_test.exs              # fake-IDP end-to-end flow tests
    begin_test.exs             # identity-input parsing in begin_local_login
    browser_test.exs           # browser endpoint discovery (fake resolver)
    wire_types_test.exs        # tag 0 timestamps and enum numbers
    act_as_test.exs            # act-as vectors, begin URL, callback nonce
    pq_test.exs                # ML-DSA-65 ACVP and X-Wing known answers
    identity_test.exs          # identity bytes, re-key of a classical identity
    callback_form_test.exs     # begin form POST and callback form body
    tls_test.exs               # TLS 1.3, exporter (OpenSSL interop)
```

## No csilgen Elixir target (yet)

There is no `csilgen` target for Elixir, unlike Rust/Go/TypeScript/Python.
`lib/linkkeys_local_rp/cbor.ex` and `lib/linkkeys_local_rp/types.ex` are
therefore hand-written where every sibling SDK gets the equivalent code
generated. Both are clearly marked as such in their module docs and are
verified byte-for-byte against `sdks/local-rp/conformance/` (every struct's
canonical field encoding, every envelope signature input, and the callback
sealed-box KDF/AAD construction were checked against the fixed conformance
vectors before being relied on — see "Crypto and CBOR verification" below).

A request for an `elixir`/`elixir-client` csilgen target has been filed at
`~/repos/catalystcommunity/csilgen/docs/csilgen-requests/elixir-target-does-not-exist.md`.
Once available, `cbor.ex`/`types.ex` (and the CSIL-RPC envelope framing
portion of `rpc.ex`) can be dropped in favor of generated output.

## Wire format: timestamps and enums

`lib/linkkeys_local_rp/types.ex` follows these rules (see
`docs/UPGRADING.md`, "Wire format: timestamps and enums"):

- Each CSIL `timestamp` field is CBOR tag 0 that contains RFC 3339 text in
  UTC, for example `c0 74 "2026-01-01T00:00:00Z"`. The structs keep a
  `DateTime.t()`. The decoder rejects a time without tag 0. The SDK
  removes the fraction of a second from each time that it makes from
  `now`.
- In a signed tuple payload (claim, key revocation, key vouch), a time is
  a CBOR integer of whole Unix seconds. A time with a fraction of a second
  cannot be signed. Verification of such a claim or certificate fails. The
  SDK does not round the time.
- Each closed vocabulary is a CSIL named-number enum. On the wire it is a
  CBOR unsigned integer: `KeyAlgorithm` (`ed25519` 1, `x25519` 2,
  `ml_dsa_65` 3, `x_wing` 4), `ChannelBindingRole` (`server` 1, `client` 2),
  `KeyUsage` (`sign` 1, `encrypt` 2, `agree` 3), and `AeadSuite`
  (`aes-256-gcm` 1, `chacha20-poly1305` 2). The structs keep the text id
  (for example `"aes-256-gcm"`). The decoder rejects a number that is not
  in the registry.
- The callback-box KDF context still contains the suite TEXT id. Only the
  header field `suite` is a number.

## Running the tests

```sh
cd sdks/local-rp/elixir
mix test
```

That's the exact command — no setup step, no dependency install, no
environment variables required (`mix.exs` declares zero deps, and OTP's
`:ssl` application is started automatically by `test/test_helper.exs`).

Test count: **125 passed, 0 skipped** (OTP 29, OpenSSL 4.1.1, with the
`openssl` CLI on `PATH`). The suite has:

- One conformance test file for each file in `sdks/local-rp/conformance/`,
  including `channel_binding.json`. Each file runs every positive and
  every negative case.
- `pq_test.exs`: the NIST ACVP ML-DSA-65 key generation and signature
  verification cases and the X-Wing draft vectors
  (`crates/liblinkkeys/tests/data/pq_known_answers.json`).
- `flow_test.exs`: a fake IDP on a loopback TLS 1.3 socket. It does the
  real channel binding. Hostile binding cases (wrong exporter, wrong role,
  key not in the DNS set, a confirmed client domain, a bind error) prove
  that the SDK sends no request.
- `tls_test.exs`: the exporter against `openssl s_server -keymatexport`
  (skipped when the `openssl` CLI is not on `PATH`), the selected
  `x25519mlkem768` group, and a server whose key does not match its
  certificate (the handshake signature check).
- `identity_test.exs`: the re-key of a classical identity.
- `callback_form_test.exs`: the form POST on both sides.

## Crypto and CBOR verification

The SDK checks each primitive against fixed vectors:

- **ML-DSA-65**: `:crypto.sign(:mldsa65, :none, msg, {:seed, seed})` signs
  (hedged: OpenSSL adds fresh randomness to each signature).
  `:crypto.verify(:mldsa65, :none, msg, sig, public_key)` verifies (pure
  mode, empty context). The conformance vectors use deterministic
  signatures, so tests that build a signed envelope check that the fresh
  signature verifies, then put the vector signature in its place and
  compare the bytes.
- **Public keys from seeds**: on OTP 29 with OpenSSL 4.1,
  `:crypto.generate_key(:mldsa65, [], {:seed, seed})` and the ML-KEM
  equivalent fail. Thus `LinkkeysLocalRp.Pq` runs the FIPS 204 and FIPS
  203 key generation in Elixir, only to get the public key (and the
  expanded ML-KEM decapsulation key) from the seed. The ACVP key
  generation cases and the X-Wing vectors prove it. OpenSSL then does
  every signature, encapsulation and decapsulation.
- **X-Wing**: built from ML-KEM-768 (OpenSSL), X25519 (OpenSSL) and
  SHA3-256, exactly per draft-connolly-cfrg-xwing-kem-06. Decapsulation
  rejects an all-zero X25519 shared secret and a ciphertext that is not
  1120 bytes.
- **HKDF-SHA256**: hand-rolled over `:crypto.mac(:hmac, :sha256, ...)`.
  `conformance_callback_box_test.exs` checks the KEM shared secret, the
  KDF context and the AAD of each vector separately, then the full open.
- **AEAD**: `:crypto.crypto_one_time_aead/6,7` for `aes-256-gcm` and
  `chacha20-poly1305`.
- **TLS exporter**: `:ssl.export_key_materials(sock, ["EXPORTER-linkkeys-binding"],
  [:no_context], [32])`. `tls_test.exs` compares it with OpenSSL's
  `SSL_export_keying_material` without a context. Note: OTP consumes the
  exporter secret on the first call, so the SDK reads the exporter one
  time for each connection.
- **Canonical CBOR map-key ordering**: `LinkkeysLocalRp.Cbor`'s map encoder
  sorts entries by the bytewise lexicographic order of each key's own
  encoded bytes (RFC 8949 §4.2.1).
- **OTP's `:json` module** parses the vector files. `:json.decode/1` maps
  JSON `null` to `:null`; `test/support/vectors.ex` changes it to `nil`.

## TCP channel binding

The TLS certificate of a LinkKeys TCP endpoint is a throwaway certificate.
The SDK does not pin it and does not check its path. OTP `:ssl` still
checks the handshake signature. For each RPC call, the SDK:

1. Opens TLS 1.3 and offers `x25519mlkem768` first, then `x25519`.
2. Reads 32 bytes of TLS exporter output (label
   `EXPORTER-linkkeys-binding`, no context).
3. Sends `Handshake/bind` with an empty `ChannelBindRequest` as the first
   frame.
4. Verifies the server proof: role `server`, the key fingerprint is in
   the DNS `fp=` set, a signing algorithm, and a signature over
   `["linkkeys-tls-binding-v1alpha", domain, 1, exporter]`. The response
   must confirm no client domain.
5. Sends the request only when step 4 succeeds. Otherwise it closes the
   connection and returns `{:error, %LinkkeysLocalRp.Rpc.BindingError{}}`.

## Flow tests

`test/flow_test.exs` runs a fake IDP on a loopback TLS 1.3 socket. The
throwaway certificate comes from `:public_key.pkix_test_root_cert/2`, so the
flow tests do not need the `openssl` CLI. The fake IDP signs the channel
binding with the fixed test domain key and answers one request on each
connection.

## Code generation

None — see "No csilgen Elixir target (yet)" above.

## App developer responsibilities

Same division of labor as every other LinkKeys SDK — this package returns
verified protocol facts; it never creates a session, writes to an app
database, or manages local user authorization:

- **Key material** (`LinkkeysLocalRp.Identity.LocalRpKeyMaterial` / the
  bytes from `local_rp_identity_to_bytes/1`): persist wherever your app
  stores its own secrets/configuration, with the same care as a database
  credential or API key — anyone holding these bytes can sign login
  requests and redeem claim tickets as your app.
- **`PendingLogin`**: persist it between `begin_local_login/1` and
  `complete_local_login/1` (`LinkkeysLocalRp.Begin.PendingLogin.to_map/1` /
  `from_map/1` give you a JSON-safe round trip for an ordinary session
  store), and **discard it after one completion attempt**. This package
  owns no storage and cannot enforce single-use itself — replay protection
  at the app boundary is your job.
- **Sessions, local user records, authorization decisions**: entirely
  yours, using the verified facts `complete_local_login/1` returns.
- **The browser step itself**: `begin_local_login/1` returns a form target
  and fields. This package never sends the browser (a UX decision outside
  its scope — see the design doc's "Browser-only Flow").
- **The callback cookie**: the IDP sends the browser to your callback URL
  with a cross-site form POST. The browser does not send `SameSite=Lax` or
  `SameSite=Strict` cookies with it. If you keep `PendingLogin` in a
  session that a cookie selects, set that cookie with `SameSite=None;
  Secure`. Or, keep `PendingLogin` in a server-side store and find it by
  its `state` value.
- **Registration after a new identity**: when
  `load_or_create_identity_file/2` returns `:created` or `:rekeyed`, the
  fingerprint is new. Show it to the operator. The operator approves it at
  each LinkKeys domain.

### Quickstart

```elixir
alias LinkkeysLocalRp, as: LocalRp

# At each start: load the identity file, or make it (file mode 0600).
config = [app_name: "My LAN Jukebox", now: DateTime.utc_now()]

identity =
  case LocalRp.load_or_create_identity_file("/var/lib/jukebox/linkkeys-identity", config) do
    {:current, identity} -> identity
    # A new fingerprint: the operator must approve it at the LinkKeys domain.
    {:created, identity} -> identity
    {:rekeyed, identity, _old_fingerprint} -> identity
  end

{redirect, pending} =
  LocalRp.begin_local_login(
    key_material: identity,
    callback_url: "http://jukebox.lan:8080/auth/callback",
    user_domain: "alice@example.com",
    now: DateTime.utc_now()
  )

# Persist LinkkeysLocalRp.Begin.PendingLogin.to_map(pending) (e.g. in a
# server-side session tied to the browser). Then send this HTML page to the
# browser (Content-Type: text/html). It does a form POST of
# redirect.form_fields to redirect.form_action:
page = LinkkeysLocalRp.Begin.LocalLoginRedirect.auto_submit_page(redirect)

# The IDP sends the browser back with a form POST to the callback URL.
# Read the `encrypted_token` field of the form body:
{:ok, encrypted_token} = LocalRp.encrypted_token_from_request("POST", body, query_string)

{:ok, verified} =
  LocalRp.complete_local_login(
    key_material: identity,
    pending: pending,
    encrypted_token: encrypted_token,
    arrived_url: "http://jukebox.lan:8080/auth/callback",
    now: DateTime.utc_now()
  )

# verified.user_id, verified.user_domain, verified.claims, ... -- session
# creation, local user records, and authorization are all your app's job.
```

## Form POST (browser steps)

A post-quantum signed request is large: an ML-DSA-65 signature is 3309
bytes, and the login request carries the signed descriptor. Thus the
browser steps use a form POST (`application/x-www-form-urlencoded`), not a
URL query.

- **Begin**: `LocalLoginRedirect` (and `ActAsRedirect`) has `form_action`
  (for example `https://example.com/auth/local-rp`) and `form_fields`
  (`signed_request`, and `username` when the input had one).
  `auto_submit_page/1` makes an HTML page that a script submits at once,
  with a Continue button for a browser that runs no script. The IDP still
  accepts a GET of `redirect_url` for a small request.
- **Callback**: the IDP sends the browser with a POST to `callback_url`
  exactly as signed. The form field is `encrypted_token`.
  `encrypted_token_from_request/3` reads it. For one release it also reads
  `?encrypted_token=` from a GET. Give `complete_local_login/1` the
  callback URL as `arrived_url`.
- **Act-as callback**: no change. It is still a GET with
  `?act_as_grant_id=&nonce=`.

## Re-key on upgrade

Releases before the post-quantum release stored a classical identity: an
Ed25519 signing key and an X25519 encryption key. LinkKeys domains refuse
that identity now. The SDK makes a new identity in its place
(docs/post-quantum-migration.md, decision D14):

1. Call `load_or_create_identity_file/2` (or `load_identity/2` if your app
   stores the bytes itself) at each start.
2. When the stored identity is classical, the SDK makes new ML-DSA-65 and
   X-Wing keys. The new descriptor keeps `app_name`, `local_domain_hint`
   and `supported_suites`. The function returns
   `{:rekeyed, identity, old_fingerprint}`.
3. `load_or_create_identity_file/2` writes the new identity to a temporary
   file and then renames it over the old file. Thus the old identity stays
   on disk until the new one is fully saved. If you call `load_identity/2`,
   save the new bytes before you remove the old bytes.
4. The fingerprint is new. Register the new descriptor at each LinkKeys
   domain again. The operator approves it again. The old approval does not
   move to the new key.

`local_rp_identity_from_bytes/1` raises `ClassicalIdentityError` for a
classical identity. It does not re-key.

## Browser endpoint discovery

`begin_local_login/1` does one DNS TXT lookup. It reads
`_linkkeys_apis.<identity domain>` and uses the `https=` value as the
browser-facing base URL (`docs/spec/trust-and-anchors.md`). The identity
domain is a trust domain. It is not always the host that serves the login
routes.

The rules are:

- The first valid `v=lk1` record with an `https=` value wins.
- A base is valid only when it uses `https`, has a host, and has no
  userinfo, query, or fragment. A path prefix is allowed and is kept:
  `https=login.example.com/linkkeys` gives
  `https://login.example.com/linkkeys/auth/local-rp?signed_request=...`.
- If the lookup fails, if no record has a valid `https=` value, or if the
  base is invalid, the redirect falls back to `https://<identity domain>`.
- `PendingLogin.user_domain` is always the identity domain. It is never the
  discovered host. Verification binds to the identity domain.

Inject a resolver with the `:dns` key. The default is
`&LinkkeysLocalRp.Dns.system_resolver/1`. Any 1-arity function of the
`t:LinkkeysLocalRp.Dns.resolver/0` shape works, so tests can supply canned
answers:

```elixir
dns = fn
  "_linkkeys_apis.example.com" -> {:ok, ["v=lk1 https=login.example.com/linkkeys"]}
  name -> {:error, {:no_record, name}}
end

{redirect, pending} =
  LocalRp.begin_local_login(
    key_material: identity,
    callback_url: "http://jukebox.lan:8080/auth/callback",
    user_domain: "alice@example.com",
    now: DateTime.utc_now(),
    dns: dns
  )
```

Send the browser to `redirect.form_action` with a form POST of
`redirect.form_fields` (see "Form POST" above), or to `redirect.redirect_url`
with a GET. Do not parse or rewrite them.

The helpers are public in `LinkkeysLocalRp.Browser`:
`resolve_browser_base/2`, `build_browser_endpoint/3`,
`browser_route_local_rp/0`, and `browser_route_authorize/0`. Regular-RP
application glue can use them to build `/auth/authorize` URLs with the
same discovery.

## Act-as grants

An act-as grant lets this local RP act as a user at an enrolled
application. The local RP is the grantee. The application is the audience.
The specification is `docs/spec/reserved/act-as-grants.md`. It is Reserved
and can change.

A local RP can be a grantee only. It cannot be an audience, because a peer
cannot find its keys through DNS. The user's home domain accepts a local-RP
grantee only after the home domain approved that local RP. Do a normal
`begin_local_login/1` approval first.

The local RP signs each request with its descriptor signing key. Each proof
carries the signed descriptor.

```elixir
alias LinkkeysLocalRp.ActAs.PendingActAs

# 1. Get the signed scope set from the audience (application protocol).
#    Keep the CBOR bytes exactly as you received them.
{redirect, pending} =
  LinkkeysLocalRp.begin_act_as(
    key_material: identity,
    user_domain: "alice@example.com",
    scope_set: signed_scope_set_cbor,
    callback_url: "http://jukebox.lan:8080/act-as/callback",
    requested_lifetime_seconds: 3600,
    now: DateTime.utc_now()
  )

# 2. Persist PendingActAs.to_map(pending). Send the browser with a form
#    POST to redirect.form_action (route /auth/act-as):
#    LinkkeysLocalRp.ActAs.ActAsRedirect.auto_submit_page(redirect).

# 3. On the callback, check the nonce and read the grant id.
{:ok, grant_id} = LinkkeysLocalRp.complete_act_as(pending, arrived_url)

# 4. Fetch the grant. Use the same call later to renew it.
{:ok, {grant, _newly_signed}} =
  LinkkeysLocalRp.refresh_act_as_grant(
    key_material: identity,
    user_domain: pending.user_domain,
    grant_id: grant_id,
    now: DateTime.utc_now()
  )

# 5. For each call to the audience, sign one presentation.
{_credential, credential_cbor} =
  LinkkeysLocalRp.present_act_as(
    grant: grant,
    audience: audience_ref,
    request_digest: digest,
    nonce: :crypto.strong_rand_bytes(16),
    now: DateTime.utc_now(),
    key_material: identity
  )
```

Rules:

- `begin_act_as/1` finds the browser host with the same discovery and
  fallback as `begin_local_login/1`. The request window is 300 seconds by
  default. The maximum is 900 seconds.
- `complete_act_as/2` accepts the callback URL, its query string, or a map
  of its query parameters. It compares the nonce in constant time. Use the
  pending state one time only.
- `refresh_act_as_grant/1` calls `ActAs/refresh-grant` on the home domain.
  It uses the same channel-bound TCP CSIL-RPC path as the claim-ticket
  redemption. The home domain renews a grant only when less than one half
  of its life remains. Refresh at that time.
- `present_act_as/1` binds the SHA-256 of the grant bytes, the audience,
  your request digest, the time, and your nonce. The audience defines the
  request digest and the replay rules.
- The SDK does not verify the grant. The audience verifies it.

## API return-value convention

Fallible protocol operations return `{:ok, result}` / `{:error, reason}`
(never raise for ordinary protocol failures — a tampered signature or an
expired timestamp is an expected outcome the app must branch on, not an
exceptional program state): `complete_local_login/1` is the main example.
Pure input-shape violations (a caller passing a 31-byte "32-byte" key, an
empty `app_name`, a `callback_url` with a non-http(s) scheme) raise a typed
exception (`LinkkeysLocalRp.Identity.IdentityError`,
`LinkkeysLocalRp.Begin.BeginLoginError`, etc.), because those indicate an
integration bug in the calling app rather than a protocol-verification
failure. This mirrors ordinary Elixir/OTP convention (`File.read/1` vs.
`File.read!/1`-style reasoning) rather than forcing one uniform scheme
across genuinely different situations.

Transport/DNS seams are plain 1-arity functions (`(host_port -> {:ok,
socket} | {:error, term})` and `(name -> {:ok, [String.t()]} | {:error,
term})` respectively) — the idiomatic Elixir shape for a swappable
capability — rather than behaviours or protocols. Any function of the
right arity/shape can be injected via the `:transport` / `:dns` keys in
`complete_local_login/1`'s config (and `:dns` in `begin_local_login/1`'s);
`LinkkeysLocalRp.Transport.dial/1` and `LinkkeysLocalRp.Dns.system_resolver/1`
are the OTP-backed defaults.

## Security notes

- **Key storage**: see "App developer responsibilities" above.
- **Revocation semantics**: revoking this local RP identity at a LinkKeys
  domain stops future logins there and kills that RP's outstanding claim
  tickets immediately (redemption re-checks approval status on every
  call). It does **not** reach into sessions the app already minted from a
  prior successful login — session lifecycle is the app's to manage.
- **No key continuity / rotation**: generating a new identity means a new
  fingerprint and re-approval at every LinkKeys domain that should allow
  the app. There is no "same app, new key" continuity story in this
  protocol version. The post-quantum re-key is such a new identity.
- **Algorithms**: every key that this SDK makes is ML-DSA-65 or X-Wing.
  A domain's classical Ed25519 key verifies only before
  2027-01-21T00:00:00Z (`Crypto.classical_sunset_unix/0`), the same rule
  as liblinkkeys.
- **Network trust anchor**: domain public keys fetched over the network
  (`LinkkeysLocalRp.Rpc`) are only ever trusted after DNS `fp=` pinning —
  an unpinned/unauthenticated key can never reach the verification chain.
  The TLS connection itself is trusted only after the channel binding (see
  "TCP channel binding"): a DNS-pinned domain key signs the TLS exporter of
  this connection. The TLS certificate carries no trust, and the SDK sends
  no request before the binding verifies.
- **No client TLS certificate**: this SDK never presents a client
  certificate — public domain-key fetch and ticket redemption must not
  require mutual TLS (the redemption request's own signature is the
  possession proof instead).
- **Default DNS resolver**: the OS-configured system resolver via OTP's
  `:inet_res`. LAN resolver spoofing is an accepted, documented tradeoff
  for this mode (the design doc's "Decided" section). Inject a hardened
  resolver function (e.g. a DoH client) if your deployment needs more.
  `begin_local_login/1` uses the same resolver for browser endpoint
  discovery. A spoofed `https=` value can only change where the browser is
  sent. It cannot change which domain's keys verify the login, because
  `PendingLogin.user_domain` stays the identity domain.
- **Address policy**: the default transport (`LinkkeysLocalRp.Transport.dial/1`)
  dials whatever address DNS returns, including private/loopback/LAN
  addresses — that is the entire point of this mode. Pass `opts:
  [policy: :public_only]` (via a wrapper closure passed as `:transport`)
  to opt into a stricter SSRF-guard posture; nothing in this package
  applies that restriction by default.
- **Expiration**: `check_expirations/2` reports `:notice` (180 days
  remaining), `:warning` (90 days), `:critical` (30 days), and `:expired`
  thresholds as facts — this package never blocks a login or forces
  rotation on its own; that decision is the app's.
- **Claim-signer domain fan-out cap**: `complete_local_login/1` caps the
  number of distinct claim-signer domains it will fetch keys for per
  completion (8) — a malicious/compromised home IDP cannot use an
  attacker-chosen claim set to make this SDK perform unbounded outbound
  DNS/TCP calls (an SSRF/DoS amplification vector).
- **Redemption/claim identity binding**: the ticket-redemption response and
  every returned claim carry no signature of their own — they are trusted
  only because they were fetched over the TLS channel that a DNS-pinned key
  of the domain the SIGNED callback payload named bound to itself. `complete_local_login/1`
  cross-checks the redemption's `user_id`/`user_domain` and each claim's
  `user_id` against the signature-verified payload's, unconditionally, and
  treats any mismatch as fatal — never a success return. The identity
  `complete_local_login/1` ultimately returns is always sourced from that
  signed payload, never from the redemption response.
- **`required_claims` enforcement**: `PendingLogin` carries the
  `required_claims` set the login was begun with, and
  `complete_local_login/1` re-checks it against only the claims that
  passed full verification (subject binding + signature quorum +
  revocation/expiry) — an empty or insufficient claim set against a
  non-empty requirement is fatal.
- **Constant-time nonce/state comparison**: `LocalRp.verify_nonce_state/4`
  compares the pending login's nonce/state against the callback payload's
  via `Crypto.constant_time_equal?/2` (hand-rolled over `Bitwise`, since
  this package has zero hex dependencies and `Plug.Crypto.secure_compare/2`
  isn't available) rather than binary `==`.

## Revocation certificates

Sibling-signed key revocation certificates
(`crates/liblinkkeys/src/revocation.rs`; conformance authority:
`sdks/local-rp/conformance/revocations.json` + its README section) are
fully supported: `LinkkeysLocalRp.Rpc.fetch_domain_keys/3` **always**
fetches `DomainKeys/get-revocations` — regardless of `get-domain-keys`'s
`recent_revocations_available` flag, which is merely a server-side
optimization hint and never a trust decision this client relies on (a
compromised/malicious IDP could otherwise simply omit or clear that flag to
suppress delivery of a revocation targeting one of its own keys) — and
**applies** every quorum-verified certificate to the trusted key set: the
target key is dropped no matter what its own fetched entry says (its
`revoked_at` may well be unset; that is the whole point of the sibling
channel). Verification semantics (`LinkkeysLocalRp.Revocation`): quorum of
2 distinct, currently-valid sibling signing keys; the target's
self-signature never counts; each signature covers the five-element
`CBOR([tag, target_key_id, target_fingerprint, revoked_at,
signing_domain])` tuple (the older house tuple pattern — NOT the local-RP
two-element envelope framing) recomputed from that signature's own wire
`domain` field; sibling validity is a wall-clock check (`DateTime.utc_now/0`
default, override accepted for tests). Delivery is **fail-closed**: a
`get-revocations` fetch or decode failure fails the whole
`fetch_domain_keys/3` call (and therefore the whole login) — an empty
*list* is a legitimate, successful "nothing revoked" answer, but a failure
to even ask is not, since revocation delivery is exactly the mechanism that
lets a verifier learn a key it would otherwise trust has been compromised.

## Known scope limits / follow-ups

- **Suite negotiation** only supports what the conformance vectors and
  Rust reference SDK exercise (`aes-256-gcm`, `chacha20-poly1305`); no
  other registry entries exist to add.
- No csilgen Elixir target exists yet; see "No csilgen Elixir target
  (yet)" above and the filed request.
- `LinkkeysLocalRp.Transport`'s `:public_only` address policy and
  `LinkkeysLocalRp.Rpc.NoTrustedDomainKeys` are implemented and reachable
  but not independently unit-tested in this pass (the flow tests exercise
  the default `:permissive` policy and the DNS-pin-mismatch path, which
  fails earlier in the channel binding before that particular error path is
  reached); the underlying protocol properties they exist to enforce are
  covered.
- **Key succession**: the SDK does not walk `GetDomainKeysResponse.successions`.
  It keeps no pins between logins: it reads the DNS `fp=` set for each
  login, so it never holds an old pin that a succession chain would move.
