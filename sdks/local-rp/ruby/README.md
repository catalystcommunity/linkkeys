# linkkeys_local_rp (Ruby)

Ruby SDK for LinkKeys' **DNS-less local RP identity** mode — see
`dns-less-local-rp-design.md` at the repo root for the full design; this gem
implements its "SDK API Shape" section. It lets a locally installed app (a
LAN jukebox, a desktop tool, a self-hosted service with no public DNS) use
LinkKeys for login without running its own DNS-pinned relying party. The
app's identity is the fingerprint of a locally-generated signing key
(SSH-host-key style), not a domain.

Mirrors the Rust reference SDK (`sdks/local-rp/rust/`) and the Python SDK
(`sdks/local-rp/python/`) module-for-module — read the Rust crate's README
first if you want the fullest protocol picture; this one notes only where
Ruby differs.

**One gem dependency: `openssl` >= 4.1.** All keys are post-quantum:
ML-DSA-65 (FIPS 204) signs, and the X-Wing hybrid KEM (ML-KEM-768 + X25519)
encrypts. The SDK uses the `openssl` gem for ML-DSA-65, ML-KEM-768, X25519,
SHAKE256, SHA3-256, AES-256-GCM, ChaCha20-Poly1305, HKDF, SHA-256, TLS 1.3
and the TLS exporter. It builds X-Wing from ML-KEM-768, X25519, SHAKE256 and
SHA3-256, as draft-connolly-cfrg-xwing-kem-06 specifies. It uses stdlib
`resolv` for DNS TXT lookups. There is no csilgen Ruby target yet, so the
CSIL-RPC wire codec and framing are hand-written in this gem. See "No
generated code" below.

## Requirements

- **Ruby >= 3.1**. Tested with Ruby 3.4.13.
- **The `openssl` gem >= 4.1**, linked to **OpenSSL >= 3.5**. Tested with
  gem 4.1.0 and OpenSSL 4.1.1. The default gem of Ruby 3.4 (3.3.x) has
  ML-DSA, but it has no `PKey#encapsulate` / `PKey#decapsulate` (ML-KEM)
  and no `Digest#squeeze` (SHAKE256 of any length). The gemspec declares
  the dependency. Without Bundler, install the gem once:

  ```sh
  gem install --user-install openssl -v '~> 4.1'
  ```

  The gem compiles against the system OpenSSL. `require
  "linkkeys_local_rp"` activates the newer gem before it loads `openssl`.
  If your app loads the old default gem first, the SDK stops with a
  `LoadError` that tells you this. Require `linkkeys_local_rp` before
  `openssl`, or put `gem "openssl", "~> 4.1"` in your Gemfile.
- `Gemfile`/`bundle` are not necessary. Add `lib/` to `$LOAD_PATH` (or
  install the gem), then `require "linkkeys_local_rp"`.

## Package layout

```
sdks/local-rp/ruby/
  linkkeys_local_rp.gemspec
  lib/
    linkkeys_local_rp.rb        # public API surface (re-exports + top-level
                                 # helper methods)
    linkkeys_local_rp/
      version.rb
      cbor.rb                   # hand-written canonical/deterministic CBOR
                                 # codec -- see "No generated code" below
      types.rb                  # hand-written CBOR struct codecs for the
                                 # ~19 CSIL types this SDK touches (exact
                                 # wire field order verified against every
                                 # conformance fixture)
      openssl_gem.rb             # activates the openssl gem >= 4.1
      identity.rb                # generate_local_rp_identity,
                                 # load_local_rp_identity (re-key of a
                                 # classical identity) + byte storage
                                 # helpers
      begin.rb                   # begin_local_login
      act_as.rb                  # act-as grantee: begin_act_as,
                                 # complete_act_as_callback,
                                 # refresh_act_as_grant, present
      browser.rb                 # _linkkeys_apis https= discovery, browser
                                 # URL and form POST builders, form_field
      complete.rb                 # complete_local_login (the full
                                 # verification chain)
      local_rp.rb                  # pure protocol helpers (envelope
                                 # sign/verify, callback seal/open,
                                 # timestamp/expiration checks) -- mirrors
                                 # crates/liblinkkeys/src/local_rp.rs
      claims.rb                    # claim signature/revocation/expiry
                                 # verification -- mirrors
                                 # crates/liblinkkeys/src/claims.rs
      revocation.rb                 # sibling-signed key revocation
                                 # certificate verification + application
                                 # to the trusted key set -- mirrors
                                 # crates/liblinkkeys/src/revocation.rs
      crypto.rb                     # ML-DSA-65, X-Wing, AEAD, HKDF and
                                 # fingerprint over the `openssl` gem
      dns.rb                         # _linkkeys/_linkkeys_apis TXT
                                 # parsing, key pinning, the DnsResolver
                                 # duck-type seam + SystemDnsResolver
                                 # (stdlib Resolv::DNS)
      tls.rb                          # TLS 1.3 + the channel binding (the
                                 # server proves its DNS-pinned key over
                                 # the TLS exporter)
      transport.rb                     # the TCP dial seam + AddressPolicy
      rpc.rb                            # hand-rolled CSIL-RPC framing +
                                 # fetch_domain_keys / redeem_claim_ticket /
                                 # refresh_act_as_grant
      url_params.rb                     # base64url-unpadded URL-parameter
                                 # helpers (named to avoid colliding with
                                 # Ruby's built-in `Encoding` class)
      timeutil.rb                        # RFC3339 parse/format shared by
                                 # every module
  test/
    test_helper.rb
    test_conformance_*.rb          # one file per conformance vector JSON
                                 # file
    fake_idp.rb                     # the fake IDP: TLS 1.3, channel
                                 # binding, CSIL-RPC
    test_flow.rb                    # fake-IDP end-to-end flow tests
    test_channel_binding.rb         # channel_binding.json + live binding
                                 # tests (good and bad proofs)
    test_identity.rb                # identity bundle + re-key
    test_pq_known_answers.rb        # ML-DSA-65 ACVP and X-Wing vectors
    test_act_as.rb                  # act-as grantee vectors, begin, callback
    run_all.rb                       # loads and runs every test_*.rb file
```

## No generated code

CSIL types and the CSIL-RPC client are normally csilgen-generated for each
SDK language; **no csilgen Ruby target exists yet**. Per this task's
instructions, `lib/linkkeys_local_rp/cbor.rb` and `types.rb` hand-write the
minimal wire codec instead: a canonical/deterministic CBOR core (RFC 8949
§4.2.1 — map entries sorted by the bytewise lexicographic order of their
*encoded* keys, exactly mirroring the Java SDK's `Cbor.java` and the Rust
reference codec's baked-in field order) plus hand-written `to_cbor`/
`from_cbor` pairs for the ~19 struct types this SDK actually touches.
`lib/linkkeys_local_rp/rpc.rb` likewise hand-rolls the CSIL-RPC envelope +
4-byte-big-endian-length-prefixed TCP framing directly — the same approach
the Rust and Python reference SDKs take. (Historically the generated client
wrappers in other languages also passed a lowercased service name unusable
for the real wire; that csilgen defect has since been fixed, but no Ruby
generator target exists yet, so hand-rolling remains the Ruby path
regardless.)

Wire forms in `types.rb`:

- In memory, a CSIL `timestamp` field is an RFC 3339 String. On the wire it
  is CBOR tag 0 that wraps RFC 3339 text in UTC with a `Z` suffix. The
  decoder rejects a timestamp without tag 0.
- In memory, a CSIL enum field (`KeyAlgorithm`, `KeyUsage`, `AeadSuite`) is
  its text label, for example `'sign'` or `'aes-256-gcm'`. On the wire it is
  a CBOR unsigned integer. The decoder rejects an unknown number.
- In a signed tuple payload (claim, key revocation, key vouch), a timestamp
  is whole Unix seconds as a CBOR integer. A timestamp with a fraction of a
  second cannot be signed, so its verification fails.
- The callback box KDF context binds the suite text id (`aes-256-gcm`) and
  the KEM text id (`x_wing`), not their numbers in the header.

Every byte-level construction here (envelope signature inputs, the callback
sealed box, revocation-certificate payloads, claim payloads, CBOR struct
field order, base64url encoding) was verified directly against
`sdks/local-rp/conformance/`'s fixed test vectors before being relied on
elsewhere in this SDK — see the test suite. The conformance signatures use
the FIPS 204 deterministic variant. This SDK signs in the hedged
(randomized) variant. The tests use `Crypto.with_deterministic_signatures`
to compare signatures byte for byte. Production code must not call it.

A request for a csilgen Ruby target has been filed at
`~/repos/catalystcommunity/csilgen/docs/csilgen-requests/`.

## Quickstart

```ruby
require "linkkeys_local_rp"

# Once, at install/setup time -- persist the returned bytes with ordinary
# application-secret care.
identity = LinkkeysLocalRp.generate_local_rp_identity(
  LinkkeysLocalRp::Identity::GenerateLocalRpIdentityConfig.new(
    app_name: "My LAN Jukebox", now: Time.now.utc
  )
)
stored_bytes = LinkkeysLocalRp.local_rp_identity_to_bytes(identity)

# At each start: load the bundle. An old classical bundle gives a new
# post-quantum identity (see "Upgrade from a classical identity").
loaded = LinkkeysLocalRp.load_local_rp_identity(
  stored_bytes,
  LinkkeysLocalRp::Identity::GenerateLocalRpIdentityConfig.new(
    app_name: "My LAN Jukebox", now: Time.now.utc
  )
)
if loaded.rekeyed?
  save_bundle(LinkkeysLocalRp.local_rp_identity_to_bytes(loaded.identity))
  delete_old_bundle # only after the new bundle is saved
end
identity = loaded.identity

# Per login attempt:
redirect, pending = LinkkeysLocalRp.begin_local_login(
  LinkkeysLocalRp::Begin::BeginLocalLoginConfig.new(
    key_material: identity,
    callback_url: "http://jukebox.lan:8080/auth/callback",
    user_domain: "alice@example.com",
    now: Time.now.utc
    # dns: my_dns_resolver  # optional; defaults to Dns::SystemDnsResolver.new
  )
)
# App: persist `pending` (e.g. pending.to_h into a session). Then send this
# page to the browser, with `Cache-Control: no-store`. It posts the signed
# request to the IDP.
html = redirect.form.auto_submit_html

# On callback: the IDP posts the form field `encrypted_token` to the
# callback URL. `body` is the request body. `arrived_url` is the full
# request URL.
encrypted_token = LinkkeysLocalRp.callback_encrypted_token(body, arrived_url)
verified = LinkkeysLocalRp.complete_local_login(
  identity, pending, encrypted_token, arrived_url, Time.now.utc
)
# verified.user_id, verified.user_domain, verified.claims, ... -- session
# creation, local user records, and authorization are all the app's own
# responsibility.
```

## Browser form POST

A post-quantum signed request is about 13 KB. That is too long for a URL on
many proxies. Thus the browser sends the request and the sealed token in
form bodies (`application/x-www-form-urlencoded`).

- **Begin.** `begin_local_login` returns `redirect.form`, a
  `Browser::BrowserForm`. `form.action` is the IDP route URL with no query.
  `form.fields` is `signed_request` and, if the input has a user name,
  `username`. Serve `form.auto_submit_html`. The page posts the form when it
  loads. Without JavaScript, the user selects "Continue". You can also post
  the fields from your own page. `redirect.redirect_url` is the same request
  as a GET URL. Use it only for a client that cannot post a form.
- **Callback.** The IDP sends the browser with `POST` to `callback_url`
  exactly as signed. The form field `encrypted_token` holds the sealed
  token. `LinkkeysLocalRp.callback_encrypted_token(body, arrived_url)` reads
  it from the body. For one release, it also reads the old
  `?encrypted_token=` query parameter of a GET callback.
- **Cookies.** The callback POST is a cross-site top-level navigation. The
  browser does not send `SameSite=Lax` or `SameSite=Strict` cookies with
  it. If a cookie finds the pending login, set it with `SameSite=None;
  Secure`. Or keep the pending state in a way that does not need a cookie.
- `LinkkeysLocalRp.build_browser_form(base, route, signed_request,
  username)` and `LinkkeysLocalRp.form_field(body, field)` are exported for
  regular-RP glue.

## Upgrade from a classical identity

Older versions of this SDK made Ed25519 signing keys and X25519 encryption
keys (bundle magic `LKI1`). The IDP refuses those keys now.

1. Call `LinkkeysLocalRp.load_local_rp_identity(stored_bytes, config)` at
   each start of the app. Do not call `local_rp_identity_from_bytes` for
   this. That function raises `Identity::ClassicalIdentity` for an old
   bundle.
2. If the stored bundle is classical, the function makes a new ML-DSA-65
   and X-Wing identity from `config`. It does not change the old bundle.
   `loaded.rekeyed?` is true, and `loaded.replaced_fingerprint` is the
   fingerprint of the old identity.
3. Save the new bundle (`local_rp_identity_to_bytes(loaded.identity)`).
   Delete the old bundle only after the new bundle is saved.
4. On the next login, the IDP shows the new descriptor. The operator
   approves it again. The old fingerprint stays at the IDP. The operator
   can revoke it.

The function does not replace a bundle that it cannot read. A damaged
bundle raises `Identity::Error`, so that damage does not become a silent
new identity.

## App developer responsibilities

- **Key material**: persist the bytes from `local_rp_identity_to_bytes`
  with ordinary application-secret care (same tier as a database credential
  or API key) — see `Identity` module docs. The private key fields don't
  directly identify a user, but they control this app's entire local RP
  identity.
- **`PendingLogin`**: persist it (e.g. via `.to_h`/`.from_h`, which
  hex-encodes the byte fields for JSON-safety) between `begin_local_login`
  and `complete_local_login`, and discard it after one completion attempt.
  This gem owns no storage and cannot enforce single-use itself. The
  callback is a cross-site POST (see "Browser form POST" for cookies).
- **Sessions, local user records, authorization**: entirely the app's. This
  gem returns verified protocol facts (`VerifiedLocalLogin`); it never
  creates a session or writes to an app database.
- **Transport/DNS seams**: `LinkkeysLocalRp::Transport::StdTransport` and
  `LinkkeysLocalRp::Dns::SystemDnsResolver` are the defaults, but
  `complete_local_login` accepts any duck-typed `transport:`/`dns:` object
  responding to `#dial(host_port) -> socket-like` /
  `#txt_lookup(name) -> Array<String>` respectively — inject your own for
  testing or hardened DNS (e.g. a DoH client).

## Browser endpoint discovery

`begin_local_login` does one DNS TXT lookup of `_linkkeys_apis.<domain>`
(the identity domain). The `https=` value of the first valid `v=lk1` record
names the browser-facing host. The form action and the redirect URL use
that host. A path
prefix in the `https=` value is kept. The identity domain stays in
`pending.user_domain`. Verification binds to the identity domain, never to
the discovered host.

Pass `dns:` to inject a resolver object that responds to
`txt_lookup(name) -> Array<String>`. Omit it to use
`Dns::SystemDnsResolver.new`.

The lookup never fails the call. The redirect falls back to
`https://<domain>` when:

- the DNS lookup fails,
- no valid record has an `https=` value, or
- the discovered base is not valid (not `https`, no host, or it carries
  userinfo, a query, or a fragment).

The helpers are exported for regular-RP glue too:
`LinkkeysLocalRp.resolve_browser_base(dns, identity_domain)` returns the
base, and `LinkkeysLocalRp.build_browser_endpoint(base, route,
signed_request)` builds the URL for `Browser::BROWSER_ROUTE_LOCAL_RP` or
`Browser::BROWSER_ROUTE_AUTHORIZE`.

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
carries the signed descriptor. The act-as types are hand-written in
`types.rb`. The conformance vectors in
`sdks/regular-rp/conformance/act_as_grantee_signing.json` check their bytes.

1. Get the audience's `SignedActAsScopeSet` as CBOR bytes. The format of
   that exchange is between this app and the audience.
2. Call `LinkkeysLocalRp.begin_act_as(ActAs::BeginActAsConfig.new(
   key_material:, user_domain:, scope_set:, callback_url:, now:))`.
   Optional fields: `requested_lifetime_seconds`,
   `requested_renewal_window_seconds`, `dns`, and `request_window_seconds`
   (default 300, maximum 900). It returns `[redirect, pending]`. Keep
   `pending` (`to_h` / `from_h`). Serve `redirect.form.auto_submit_html`
   (a form POST with `signed_request`). `redirect.redirect_url` is the same
   request as a GET URL. Browser endpoint discovery and its fallback are
   the same as for `begin_local_login`. The route is `/auth/act-as`.
3. On the callback, call
   `LinkkeysLocalRp.complete_act_as_callback(pending, arrived_url)`. It
   compares the `nonce` in constant time and returns `act_as_grant_id`. Use
   `pending` one time only.
4. Call `LinkkeysLocalRp.refresh_act_as_grant(key_material,
   pending.user_domain, grant_id, now)` to get the grant. It calls
   `ActAs/refresh-grant` over the same bound TCP path as claim-ticket
   redemption. It returns `grant` and `signed`. Call it again when less than
   half of the grant's life remains.
5. For each call to the audience, call
   `LinkkeysLocalRp.present_act_as(grant, audience, request_digest, now,
   nonce, key_material)`. Send `credential_cbor` with the call. The audience
   defines `request_digest`. Use a new random `nonce` for each call.

The SDK does not verify the grant. The audience verifies it.

## Security notes

- Revoking this local RP identity at the IDP kills future logins **and**
  any outstanding claim tickets immediately — but it does **not** reach
  into sessions the app already minted from a prior successful login.
- Key rotation is not supported as a continuity operation: generating a new
  identity means a new fingerprint and re-approval at every LinkKeys
  domain.
- Domain keys fetched over the network are only ever trusted after DNS
  `fp=` pinning (`Rpc` module) — an unpinned/unauthenticated key can never
  reach the verification chain.
- **TCP channel binding.** Each connection to the CSIL-RPC TCP port uses
  TLS 1.3 only. The client offers `X25519MLKEM768` first, then `X25519`.
  The server certificate is a throwaway self-signed certificate. The SDK
  does not check or pin it (`VERIFY_NONE`), but OpenSSL still verifies the
  handshake signature. After the handshake, both sides read 32 bytes of TLS
  exporter output (label `EXPORTER-linkkeys-binding`, no context). The
  first frame is `Handshake/bind`. The server answers with an ML-DSA-65
  signature over the exporter by a key in the domain's DNS `fp=` set. The
  SDK sends no request before that proof verifies. A failed proof closes
  the connection. There is no WebPKI/CA-chain trust anywhere in this SDK.
- Ed25519 signatures by domain keys verify only before the classical
  sunset (2027-01-21T00:00:00Z), as in `liblinkkeys`. This SDK makes no
  Ed25519 or X25519 keys.
- The default DNS resolver is the OS-configured system resolver via stdlib
  `Resolv::DNS`; LAN resolver spoofing is an accepted, documented tradeoff
  for this mode (design doc, "Decided"). Inject a hardened `dns:` object if
  your deployment needs more.
- `Transport::StdTransport`'s default `AddressPolicy` is **permissive**
  (will dial loopback/private/LAN addresses) — this is deliberate, not a
  bug: connecting from a LAN box to wherever `_linkkeys_apis` points is the
  entire point of this mode. `AddressPolicy::PUBLIC_ONLY` is available as
  an opt-in for integrators who want the stricter posture.
- Error messages never include private key material, nonces, tickets,
  session tokens, or claim values — only lengths, class names, and
  non-sensitive identifiers (domain names, key ids, hostnames).
- Every "current time" is an explicit `now:`/`now` parameter threaded
  through the whole call chain, never read from the system clock inside
  the pure protocol layer (`local_rp.rb`, `claims.rb`) — the one documented
  exception is `Revocation.count_valid_signers`'s sibling-key-validity
  check, which defaults to wall-clock time (with a test-only override)
  because that check is inherently "is this key valid *right now*," not a
  value being verified against a caller-supplied instant.

## Running the tests

```sh
cd sdks/local-rp/ruby
ruby -Ilib -Itest test/run_all.rb
```

Or run an individual conformance/flow file directly, e.g.:

```sh
ruby -Ilib -Itest test/test_flow.rb
```

The test suite loads `sdks/local-rp/conformance/*.json` directly (all ten
files, `channel_binding.json` included) and
`crates/liblinkkeys/tests/data/pq_known_answers.json`. It also starts a
real loopback TCP + TLS 1.3 "fake IDP" (`test/fake_idp.rb`). The flow tests
(`test/test_flow.rb`, which mirrors the Python and Rust suites) use it to
run the full verification chain of `complete_local_login` end to end: the
channel binding, CSIL-RPC framing, domain-key fetch, revocation fetch and
application, and ticket redemption. The fake IDP has a throwaway ML-DSA-65
domain key and a throwaway ECDSA certificate, as a LinkKeys server does. It
is not a real LinkKeys deployment.

`minitest` ships with system Ruby, so `ruby -Ilib -Itest test/run_all.rb`
is the complete test command. The only setup is the `openssl` gem >= 4.1
(see "Requirements").
