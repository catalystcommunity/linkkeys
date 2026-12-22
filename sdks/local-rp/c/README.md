# liblinkkeys_local_rp (C)

C SDK for LinkKeys' **DNS-less local RP identity** mode — see
`dns-less-local-rp-design.md` at the repo root for the full design; this
library implements its "SDK API Shape" section, C-idiomatically adapted
(big-config input structs, explicit out-parameters, explicit ownership
documented in `include/linkkeys_local_rp.h`). It lets a locally installed
app (a LAN jukebox, a desktop tool, a self-hosted service with no public
DNS) use LinkKeys for login without running its own DNS-pinned relying
party. The app's identity is the fingerprint of a locally-generated ML-DSA-65
signing key (SSH-host-key style), not a domain. The IDP seals each callback
to a separate X-Wing (ML-KEM-768 + X25519) encryption key of the app. The SDK
uses post-quantum algorithms only; see `docs/post-quantum-migration.md`.

## Layout

```
sdks/local-rp/c/
  include/linkkeys_local_rp.h   public API — read this first
  src/
    error.c/.h                  lrp_error / lrp_fail
    bytes.c                     lrp_bytes/lrp_str/lrp_txt_records ownership
    time_util.c/.h               RFC3339 <-> unix seconds, signed time (internal)
    cbor.c/.h                    hand-written CBOR writer + decoder (internal)
    encoding.c/.h                 base64url (unpadded) (internal)
    crypto.c/.h                   OpenSSL EVP wrappers: ML-DSA-65, X-Wing,
                                   HKDF, AEAD (internal)
    channel_binding.c/.h           TCP channel-binding proof codec + check (internal)
    types.c/.h                    CSIL type encode/decode (internal)
    local_rp.c/.h                 envelope sign/verify, callback sealed box,
                                   timestamp/expiration checks (internal)
    dns.c/.h                      _linkkeys[_apis] TXT parsing, key pinning,
                                   default libresolv resolver (internal)
    revocation.c/.h                sibling-signed revocation certs (internal)
    claims.c/.h                    claim signature/revocation/expiry (internal)
    transport.c                    default TCP Transport (public API type)
    rpc.c/.h                       CSIL-RPC v1 codec/framing + TLS 1.3 +
                                    channel binding (Handshake/bind) +
                                    fetch-domain-keys / redeem-claim-ticket
    identity.c                     generate_local_rp_identity, byte helpers,
                                    check_expirations
    begin.c                        begin_local_login, PendingLogin bytes
    browser.c/.h                   _linkkeys_apis https= discovery, browser URL +
                                    POST form building, callback form parsing
    complete.c                     complete_local_login (the full chain)
    act_as.c/.h                    act-as grantee: begin, callback, refresh, present
    identity_input.h               user@domain parsing shared by begin and act-as
  tests/
    json.c/.h                      minimal JSON parser — TEST HARNESS ONLY
    test_util.c/.h                  assertion macros + fixture hex helpers
    test_conformance.c              runs every sdks/local-rp/conformance/*.json
    test_pq.c                       ML-DSA/X-Wing known answers, channel_binding.json,
                                     classical sunset, identity re-key
    test_browser.c                  _linkkeys_apis discovery + browser URL tests (fake resolver)
    test_act_as.c                   act-as vector bytes, begin URL, callback nonce
    test_flow.c                     real loopback TLS 1.3 "fake IDP" (channel
                                     binding) + happy path + failure modes
    test_main.c
  Makefile
```

Only `include/linkkeys_local_rp.h` is the public surface. Every `src/*.h`
is an internal header (still reachable from `tests/` via `-Isrc`, which is
how the test suite reaches CBOR/crypto/protocol internals directly — e.g.
to recompute an envelope signature input and compare it byte-for-byte
against a conformance vector).

## Build

Requires system GCC (C11) and OpenSSL 3.5 or later with `pkg-config` able to
find it (`pkg-config --cflags --libs openssl`). OpenSSL 3.5 is the first
release with ML-DSA-65, ML-KEM-768, the `X25519MLKEM768` TLS group and the
needed seed-import parameters. The SDK has no other crypto dependency. No
cmake/autotools — a plain Makefile, per the design doc's "SDK Layout and
Tooling". The Makefile tracks header dependencies (`-MMD`).

```sh
cd sdks/local-rp/c
make           # build build/liblinkkeys_local_rp.a
make test      # build + run the ASan/UBSan-instrumented test suite
make clean
```

**Test command for CI/automation:** `cd sdks/local-rp/c && make test`

The test binary must be run from `sdks/local-rp/c/` (it loads fixtures via
paths relative to that directory, `../conformance/*.json`); `make test`
already does this.

`make test` compiles every `src/*.c` file a SECOND time (not against the
plain `.a`) with `-fsanitize=address,undefined
-fno-sanitize-recover=all`, so every line of the library — not just the
test harness — runs instrumented. A C SDK claim of correctness without
ASan is not credible; this repo does not make that claim without evidence.

### Linking against the library from your own app

```sh
cc your_app.c $(pkg-config --cflags openssl) \
   -Isdks/local-rp/c/include \
   sdks/local-rp/c/build/liblinkkeys_local_rp.a \
   $(pkg-config --libs openssl) -lresolv -lpthread -o your_app
```

(`-lpthread` is only required if *your* app or test harness spawns threads
that touch this library concurrently from more than one thread at a time —
see "Thread safety" below; the library itself does not spawn threads.)

## Quickstart

```c
#include <time.h>
#include <linkkeys_local_rp.h>

lrp_error err = {0};
lrp_generate_identity_config gen_cfg = {0};
gen_cfg.app_name = "My LAN Jukebox";
gen_cfg.now_unix = time(NULL);

/* At each start: load the stored bundle, or make a new identity on the
 * first start. A classical bundle is re-keyed (see "Re-key on upgrade"). */
lrp_loaded_identity loaded = {0};
if (have_stored_bundle) {
    if (lrp_load_local_rp_identity(stored_data, stored_len, &gen_cfg, &loaded, &err) != LRP_OK) {
        /* A damaged bundle. Do not delete it. */
    }
} else if (lrp_generate_local_rp_identity(&gen_cfg, &loaded.identity, &err) != LRP_OK) { /* ... */ }
if (!have_stored_bundle || loaded.replaced) {
    lrp_bytes stored = {0};
    lrp_local_rp_identity_to_bytes(&loaded.identity, &stored, &err);
    /* Save stored.data/stored.len with application-secret care. Only after
     * the save succeeds, delete the old (classical) bundle. */
    lrp_bytes_free_sensitive(&stored);
}
const lrp_identity *identity = &loaded.identity;

/* Per login attempt: */
lrp_begin_login_config begin_cfg = {0};
begin_cfg.identity = identity;
begin_cfg.callback_url = "http://jukebox.lan:8080/auth/callback";
begin_cfg.user_domain = "alice@example.com";
begin_cfg.now_unix = time(NULL);

lrp_login_redirect redirect = {0};
lrp_pending_login pending = {0};
if (lrp_begin_local_login(&begin_cfg, &redirect, &pending, &err) != LRP_OK) { /* ... */ }
/* Persist `pending` (e.g. in a server-side session). Then send the browser
 * to the IDP with a form POST: serve the auto-submit page. */
lrp_str page = {0};
lrp_browser_form_html(&redirect.form, &page, &err);
/* ... respond with Content-Type: text/html and page.data ... */
lrp_str_free(&page);

/* On the callback: the IDP POSTs the browser to callback_url with the form
 * field encrypted_token. */
lrp_str token = {0};
if (lrp_callback_token_from_form(request_body, &token, &err) != LRP_OK) { /* ... */ }
lrp_complete_login_config complete_cfg = {0};
complete_cfg.identity = identity;
complete_cfg.pending = &pending;
complete_cfg.encrypted_token = token.data;
complete_cfg.arrived_url = "http://jukebox.lan:8080/auth/callback"; /* as signed */
complete_cfg.now_unix = time(NULL);
/* complete_cfg.transport / .dns left NULL -> library defaults (real TCP +
 * system resolver via libresolv). */

lrp_verified_login verified = {0};
if (lrp_complete_local_login(&complete_cfg, &verified, &err) != LRP_OK) { /* ... */ }
/* verified.user_id / .user_domain / .claims / .domain_public_keys /
 * .local_rp_fingerprint / expirations. Session creation, local user
 * records, and authorization are entirely your app's responsibility. */

lrp_str_free(&token);
lrp_verified_login_free(&verified);
lrp_pending_login_free(&pending);
lrp_login_redirect_free(&redirect);
lrp_loaded_identity_free(&loaded); /* zeroizes both private keys before freeing */
```

## Browser flow: form POST

A post-quantum signed request is large (about 13 KB of base64url). Some
browsers, proxies and servers refuse a URL of that length. Thus the SDK
sends the request in a form POST (decision D8):

- `lrp_begin_local_login` and `lrp_begin_act_as` return
  `redirect.form`: the form `action` (`https://<browser base>/auth/local-rp`
  or `/auth/act-as`, with no query) and the fields `signed_request` and
  (for a full login) `username`.
- `lrp_browser_form_html` renders a complete page for that form. A small
  inline script submits the form at load. A browser with no JavaScript shows
  a Continue button. The function HTML-escapes all values. If your app sends
  a Content-Security-Policy, allow this inline script, or the user must
  click Continue.
- `redirect.redirect_url` is the same request as a GET URL. It still works
  for small requests.

The IDP sends the browser back with a `POST` to `callback_url`, exactly as
the request signed it. The body is `application/x-www-form-urlencoded` and
holds the field `encrypted_token`. Read it with
`lrp_callback_token_from_form`. Give `callback_url` (with no query) as
`arrived_url`. For one release, the SDK also accepts the old GET callback
(`?encrypted_token=` in the URL).

The callback POST is a cross-site top-level navigation. The browser does not
send `SameSite=Lax` or `SameSite=Strict` cookies with it. If you keep the
pending login in a cookie-bound session, set that cookie with
`SameSite=None; Secure`. Or do not tie the pending state to a cookie.

The act-as callback does not change: it is a GET with
`?act_as_grant_id=&nonce=`.

## Re-key on upgrade (D14)

An SDK before the post-quantum release stored an Ed25519 signing key and an
X25519 encryption key (bundle magic `LKI1`). The IDP refuses a classical
local RP descriptor. Thus:

1. At each start, call `lrp_load_local_rp_identity` with the stored bundle
   and your identity config.
2. If the bundle is post-quantum (`LKI2`), the function returns it.
   `replaced` is 0.
3. If the bundle is classical, the function makes a new ML-DSA-65 + X-Wing
   identity and sets `replaced`. `replaced_fingerprint` holds the old
   fingerprint. The function does not change the old bundle.
4. When `replaced` is set, save the new bundle first. Only after the save
   succeeds, delete the old bundle. Do not delete the old bundle before.
5. On the next login, the IDP shows the new descriptor. The operator
   approves it again. Then the operator can revoke the old fingerprint.

A bundle that the SDK cannot read is an error. The SDK never replaces it,
because it can be damage and not an old format.
`lrp_local_rp_identity_from_bytes` alone returns
`LRP_ERR_CLASSICAL_IDENTITY` for a classical bundle.

## Wire format: timestamps and enums

- A CSIL `timestamp` field is CBOR tag 0 that wraps RFC 3339 text in UTC.
  This SDK writes whole seconds with `Z`. The decoder refuses a value
  without tag 0 and text that is not RFC 3339. The public structs
  (`lrp_claim`, `lrp_domain_public_key`) keep the RFC 3339 text from the
  wire unchanged.
- A CSIL enum is a CBOR unsigned integer: `KeyAlgorithm` (ed25519=1,
  x25519=2, ml_dsa_65=3, x_wing=4), `KeyUsage` (sign=1, encrypt=2, agree=3),
  and `AeadSuite`
  (aes-256-gcm=1, chacha20-poly1305=2). The public structs and the
  `supported_suites` input keep the text ids. An unknown number is a
  decode error.
- The callback KDF context still binds the suite TEXT id
  (`aes-256-gcm`, `chacha20-poly1305`) and the KEM TEXT id (`x_wing`). Only
  the header fields are numbers.
- Signed tuple payloads (claim, key revocation, key vouch) carry each time
  as a CBOR integer of whole Unix seconds. A time with a fraction of a
  second cannot be signed, so verification fails. The SDK does not round
  it.

## Ownership and lifetime rules

Read `include/linkkeys_local_rp.h`'s top-of-file comment in full before
calling anything; the summary:

- Every `lrp_*_free` function releases exactly what the matching allocating
  call returned, and is safe to call on a zero-initialized (`= {0}`),
  never-populated struct.
- `lrp_identity` (`lrp_generate_local_rp_identity`,
  `lrp_local_rp_identity_from_bytes`) holds both private keys; `lrp_identity_free`
  zeroizes them (`OPENSSL_cleanse`) before releasing the struct's heap
  fields. Treat the bytes from `lrp_local_rp_identity_to_bytes` with the
  same care as a database credential or API key (they control this app's
  entire local-RP identity), not merely as configuration.
- Output parameters of every allocating function are populated **only** on
  success (return `LRP_OK`); on failure they are left zeroed.
- `lrp_pending_login` (from `lrp_begin_local_login`) is **single-use**: this
  library owns no storage and cannot enforce that itself. Persist it (e.g.
  `lrp_pending_login_to_bytes`/`_from_bytes` into a server-side session),
  supply it unchanged to `lrp_complete_local_login`, and discard it after
  one completion attempt.

## App responsibilities

Per the design doc's "SDKs must not own application storage, sessions,
database writes, or local user authorization":

- **Sessions, local user records, authorization** are entirely the app's.
  This library returns verified protocol facts (`lrp_verified_login`) and
  never creates a session or writes to an app database.
- **Single-use enforcement** for `lrp_pending_login` (see above) is the
  app's job.
- **Key storage** for `lrp_identity`'s bytes is the app's job (this library
  only zeroizes its own in-memory copy on free).
- **Sending the browser to the IDP**: `lrp_begin_local_login` never sends
  an HTTP response or opens a browser itself. It returns
  `lrp_login_redirect.form` (and `redirect_url`). The app serves the form
  page (or a redirect), per the design doc's "Browser-only Flow".
- **The callback handler**: the app accepts `POST` at `callback_url`, reads
  the body, and calls `lrp_callback_token_from_form`.

## Security notes

- Revoking this local RP identity at the IDP kills future logins **and**
  any outstanding claim tickets immediately (redemption re-checks approval
  status every time) — but does **not** reach into sessions the app already
  minted from a prior successful login. Session lifecycle is the app's.
- Key rotation is not a continuity operation: generating a new identity
  means a new fingerprint and re-approval at every LinkKeys domain. There
  is no "same app, new key" story in this protocol version. The re-key on
  upgrade (above) is such a new identity.
- Domain keys and revocations fetched over the network are only ever
  trusted after DNS `fp=` pinning (`src/dns.c`, `src/rpc.c`) — an
  unpinned/unauthenticated key can never reach the verification chain.
  `lrp_fetch_domain_keys` fails closed (`LRP_ERR_NO_TRUSTED_KEYS`) when
  pinning yields nothing trustworthy.
- The default DNS resolver (`lrp_default_dns_resolver`, libresolv
  `res_query`) is the OS-configured system resolver; LAN resolver spoofing
  is an accepted, documented tradeoff for this mode (design doc,
  "Decided"). Inject a hardened `lrp_dns_resolver` (e.g. a DoH client) for
  deployments that need more.
- The default `lrp_transport` (`lrp_default_transport`) defaults to
  `LRP_ADDRESS_PERMISSIVE` — it will dial loopback/private/LAN addresses,
  which is the entire point of this mode (a local RP's `_linkkeys_apis`
  endpoint is routinely a private address). `LRP_ADDRESS_PUBLIC_ONLY` is
  available as an opt-in for integrators that specifically want the
  stricter, server-side-SSRF-guard-style posture.
- TCP transport uses TLS 1.3 only. The client offers `X25519MLKEM768`
  first and `X25519` as a fallback.
- The server certificate is a throwaway self-signed certificate. The SDK
  does not check the certificate chain (`SSL_VERIFY_NONE`) and does not pin
  the certificate. OpenSSL still verifies the handshake signature.
- Channel binding gives the trust (`src/rpc.c`'s `tls_connect_bound`,
  `src/channel_binding.c`). After the handshake, the SDK exports 32 bytes of
  keying material (label `EXPORTER-linkkeys-binding`, no context). The first
  frame is `Handshake/bind` with an empty `ChannelBindRequest` (the SDK does
  not speak for a domain). The server proof must have the server role, a key
  whose fingerprint is in the domain's DNS `fp=` set, a signing algorithm,
  and a signature over
  `CBOR(["linkkeys-tls-binding-v1alpha", domain, 1, bstr(exporter)])`. The
  reply must not name a client domain. If one check fails, the SDK closes
  the connection and sends no request. A relayed session has a different
  exporter, so its proof fails.
- Signature verification uses distinct, mandatory-per-structure context
  strings (`LRP_CTX_DESCRIPTOR`, `LRP_CTX_LOGIN_REQUEST`, `LRP_CTX_CALLBACK`,
  `LRP_CTX_TICKET_REDEMPTION`) so a signature over one structure can never
  verify as another.
- Signatures are ML-DSA-65 (FIPS 204, pure mode, empty context). The SDK
  signs in hedged (randomized) mode. It verifies hedged and deterministic
  signatures. It accepts an Ed25519 domain-key signature only before
  2027-01-21T00:00:00Z (`LRP_CLASSICAL_SUNSET_UNIX`), as liblinkkeys does.
  The local RP itself has no classical keys.
- The number of distinct claim-signer domains `lrp_complete_local_login`
  will fetch keys for per completion is capped
  (`MAX_CLAIM_SIGNER_DOMAINS`, 8, in `src/complete.c`) — an unbounded claim
  set naming attacker-chosen "signer domains" would otherwise be an
  SSRF/DoS amplification vector against the app's own process.
- This library performs no logging of its own. If your app logs
  `lrp_error`, note that `lrp_error.message` is written to deliberately
  avoid including key material, nonces, tokens, tickets, or claim values
  (AGENTS.md's error-handling rule) — but your app's own logging of request
  parameters, claims, etc. is your responsibility to keep equally careful.

## Crypto (OpenSSL EVP) API choices

See `src/crypto.h`'s module doc for the full rationale; summary:

- **ML-DSA-65**: the key comes from its 32-byte seed through
  `EVP_PKEY_fromdata` with `OSSL_PKEY_PARAM_ML_DSA_SEED`. Signing and
  verification use `EVP_PKEY_sign_message_init` /
  `EVP_PKEY_verify_message_init` (pure mode, empty context). Tests prove the
  key derivation and verification with NIST ACVP vectors
  (`crates/liblinkkeys/tests/data/pq_known_answers.json`).
- **X-Wing**: OpenSSL has no X-Wing. `src/crypto.c` builds it from
  ML-KEM-768 (seed import with `OSSL_PKEY_PARAM_ML_KEM_SEED`, derandomized
  encapsulation with `OSSL_KEM_PARAM_IKME`), X25519 and SHA3-256, exactly per
  draft-connolly-cfrg-xwing-kem-06. Tests prove it with the draft's own
  vectors. Decapsulation refuses a KEM ciphertext that is not 1120 bytes and
  an all-zero (non-contributory) X25519 part.
- **HKDF-SHA256**: `EVP_PKEY_CTX` with `EVP_PKEY_HKDF` (`<openssl/kdf.h>`),
  default `EXTRACT_AND_EXPAND` mode, empty (not NULL-length-mismatched)
  salt. This matches `Hkdf::<Sha256>::new(None, ikm).expand(info, 32)`
  byte-for-byte — HMAC treats a 0-length key identically to a
  hash-block-length all-zero key (both zero-pad to the same 64-byte HMAC
  block) — verified directly against `callback_box.json`'s
  `kdf_context_hex` in `tests/test_conformance.c`.
- **AES-256-GCM / ChaCha20-Poly1305**: `EVP_{En,De}cryptInit_ex` +
  `EVP_CIPHER_CTX_ctrl` for the IV length and 16-byte tag, through one
  `cipher_for(suite)` dispatch point shared by encrypt/decrypt (mirrors
  `liblinkkeys::crypto::aead_encrypt`/`aead_decrypt`'s single dispatch
  point, so a future suite is added in exactly one place). Ciphertext
  output is `ciphertext || 16-byte tag`, matching the conformance vectors'
  RustCrypto `Aead`-trait convention.
- **TLS exporter**: `SSL_export_keying_material` with `use_context = 0`
  (RFC 8446 §7.5 "no context", not an empty context).

## Browser endpoint discovery

`lrp_begin_local_login` does one DNS TXT lookup. It reads
`_linkkeys_apis.<identity-domain>` and selects the first valid LinkKeys v1
record with an `https=` endpoint. That endpoint is the browser-facing host
(see `docs/spec/trust-and-anchors.md`). The identity domain is a trust and
discovery domain. It is not always the host that serves the login routes.

The redirect URL is built from three parts:

1. The discovered base, for example `https://login.example.com/linkkeys`.
2. The route `/auth/local-rp` (`LRP_BROWSER_ROUTE_LOCAL_RP`).
3. The `signed_request` query parameter (and `username` for a full login).

A path prefix in the `https=` value is preserved. The base must use `https`,
must have a host, and must not carry userinfo, a query, or a fragment.
Records that fail these checks are skipped. C has no URL library, so
`src/browser.c` validates the base with a strict grammar and joins the parts
explicitly. The query value is percent-encoded with the unreserved set.
Base64url passes through unchanged.

Fallback rule: when the lookup fails, when no valid record carries `https=`,
or when the discovered base is invalid, the SDK uses
`https://<identity-domain>`. This keeps a domain that serves its browser
routes at the apex working without a `_linkkeys_apis` record.

Inject a resolver with `lrp_begin_login_config.dns`. `NULL` selects the
system resolver (`lrp_default_dns_resolver`). Tests inject a fake resolver so
that no live DNS request happens.

`lrp_pending_login.user_domain` always stays the identity domain.
`lrp_complete_local_login` binds verification to that domain, never to the
discovered host.

The helpers are exported for other glue (for example a regular RP building
`/auth/authorize`):

```c
lrp_dns_resolver dns = lrp_default_dns_resolver();
lrp_str base = {0}, url = {0};
if (lrp_resolve_browser_base(&dns, "example.com", &base, &err) == LRP_OK &&
    lrp_build_browser_endpoint(base.data, LRP_BROWSER_ROUTE_AUTHORIZE, signed_request_param, &url, &err) == LRP_OK) {
    /* redirect to url.data */
}
lrp_str_free(&url);
lrp_str_free(&base);
```

## Act-as grants

Status: Reserved (`docs/spec/reserved/act-as-grants.md`). The spec can
change.

A user can let this local RP act as the user at an enrolled application.
This local RP is the grantee. The application is the audience.

- A local RP can be a grantee only after its home domain approved it.
- A local RP cannot be an audience. A peer cannot resolve its keys through
  DNS.
- The descriptor signing key signs every grantee structure. Each signature
  covers `CBOR([tag, payload_bytes])`.

Steps:

1. Get the audience's signed scope set (CBOR of `SignedActAsScopeSet`).
   The audience's application protocol supplies it.
2. Call `lrp_begin_act_as`. It signs an `ActAsGrantRequest` and returns the
   POST form for `<browser base>/auth/act-as` (and the same request as the
   GET URL `<browser base>/auth/act-as?signed_request=...`). Discovery
   and fallback are the same as `lrp_begin_local_login`. Keep the returned
   `lrp_pending_act_as`. Use it one time only.
3. Send the browser to the IDP (serve `lrp_browser_form_html` of the form).
   The user approves at the home domain.
4. On the callback, call `lrp_complete_act_as_callback` with the pending
   state and the callback URL. It compares the nonce in constant time and
   returns the grant id.
5. Call `lrp_refresh_act_as_grant` with the identity domain and the grant
   id. It calls `ActAs/refresh-grant` over the same channel-bound TCP
   CSIL-RPC path as claim-ticket redemption. Call it again to renew the
   grant when less than one half of its life remains.
6. For each call to the audience, call `lrp_act_as_present`. Send
   `credential_cbor` to the audience.

Rules:

- The request window is 300 seconds by default. The SDK refuses a window
  longer than 900 seconds.
- A requested lifetime must be positive. A requested renewal window must
  not be negative. If you do not set a value, the request does not send it.
- A local RP has no enrolling account. The request never sends
  `grantee_handle_claim`.
- The SDK copies the audience's `SignedActAsScopeSet` (`scope_set` bytes,
  `signer_instance_id`, and the `signatures` array) into the request
  without a change. It does not verify the audience signatures.
- `lrp_refresh_act_as_grant` refuses a grant that does not have the
  requested grant id, this local RP as grantee, and the identity domain as
  `subject_domain`. It does not verify the domain signature. The audience
  verifies the grant.
- `lrp_act_as_present` needs a fresh random nonce for each call. The
  audience defines the request digest.
- The grant is not secret. Do not log the nonce.

Tests reproduce `sdks/regular-rp/conformance/act_as_grantee_signing.json`
(`local_rp_grantee`) byte for byte, and run refresh against the loopback
fake IDP in `tests/test_flow.c`. The vectors use deterministic ML-DSA
signatures. Thus that test turns on a test-only switch
(`lrp_test_set_deterministic_signing`, internal header `src/crypto.h`). An
app must not call it.

## DNS TXT lookups

The default resolver (`lrp_default_dns_resolver`) uses glibc's libresolv
(`res_query` + `ns_initparse`/`ns_parserr`, `<resolv.h>`/`<arpa/nameser.h>`,
linked via `-lresolv`). Known limitation: the legacy resolver API's global
`_res` state is not fully reentrant across concurrent lookups from multiple
threads on all glibc versions; if your app performs `lrp_complete_local_login`
calls from multiple threads simultaneously with the default resolver,
either serialize DNS lookups yourself or inject an `lrp_dns_resolver` built
on a thread-safe resolver library instead.

## Thread safety

No global mutable state is shared across calls except:

- OpenSSL's own global state, which OpenSSL 3.x initializes and manages
  safely for concurrent use without extra locking from this library.
- The libresolv-based default DNS resolver's caveat above.

Otherwise, every `lrp_identity`/`lrp_pending_login`/`lrp_verified_login`/etc.
is a plain caller-owned value with no hidden shared state; concurrent calls
operating on distinct instances are safe.

## Vendored test-only dependency

`tests/json.c`/`tests/json.h` is a small, hand-written JSON parser scoped
exactly to what `sdks/local-rp/conformance/*.json` needs (objects, arrays,
strings with `\uXXXX`/surrogate-pair escapes, numbers, booleans, null). It
is compiled only into the test binary — `include/linkkeys_local_rp.h` and
every `src/*.c` file have no JSON dependency, per the design doc's
constraint that "the library itself must not need JSON."

## Conformance coverage

`make test` runs:

- `tests/test_conformance.c` against all `sdks/local-rp/conformance/*.json`
  files: `keys.json`, `envelopes.json` (4 positive + 20 negative cases),
  `callback_box.json` (2 positive + 17 negative cases, and each X-Wing step
  separately), `tickets.json`, `url_params.json`, `dns.json`,
  `expirations.json`, `revocations.json` and `claims.json`.
- `tests/test_pq.c`: the ML-DSA-65 and X-Wing known answers,
  `channel_binding.json` (good proof, relayed exporter, wrong role, key not
  in the `fp=` set, a client domain for an anonymous client), the
  deterministic signatures of `envelopes.json`, the classical sunset, and
  the identity bundle with the re-key of a classical bundle.
- `tests/test_flow.c`: a real loopback TCP + TLS 1.3 "fake IDP" server
  written with the same OpenSSL this SDK uses (never a forked
  `openssl s_server`). It answers `Handshake/bind` with a proof over its own
  exporter. It runs the full `begin_local_login`/`complete_local_login`
  chain with the POST callback and the legacy GET callback, and checks that
  each connection used TLS 1.3 with `X25519MLKEM768`. Failure modes: a bad
  binding proof (relayed exporter, wrong role, unpinned key; the server sees
  no request), DNS `fp=` mismatch, wrong decryption key, nonce/state
  mismatch, hostile-IDP identity and claim cases, and revocation cases.
- `tests/test_browser.c`: browser discovery, the POST form page and the
  callback form parser.
- `tests/test_act_as.c`: the act-as grantee vectors and flows.
