# linkkeys-local-rp (PHP)

PHP SDK for LinkKeys' **DNS-less local RP identity** mode — see
`dns-less-local-rp-design.md` at the repo root for the full design; this
package implements its "SDK API Shape" section. It lets a locally installed
app (a LAN jukebox, a desktop tool, a self-hosted PHP web app — the
archetypal local RP, per the design doc's language matrix) use LinkKeys for
login without running its own DNS-published relying party. The app's identity
is the fingerprint of a locally-generated signing key (SSH-host-key style),
not a domain.

Mirrors the Rust reference SDK (`sdks/local-rp/rust/`) and the Python SDK
(`sdks/local-rp/python/`) module-for-module — read those first if you want
the fullest picture; this README notes only where PHP differs.

## Package layout

```
sdks/local-rp/php/
  composer.json
  run-tests.sh          # the test command — see "Running the tests"
  src/
    Generated/
      types.php          # csilgen-generated CSIL value classes (checked in,
      codec.php           # never hand-edited) -- codec.php has a confirmed
                          # generator bug (see "Code generation" below) and
                          # is NOT used by this SDK's runtime; kept checked
                          # in only for reproducibility/record.
    Cbor.php              # hand-written, correct CBOR encode/decode (works
                          # around the codec.php bug -- see its docblock)
    Wire.php               # hand-written CSIL wire-type (de)serialization,
                          # built on Cbor.php + the Generated/types.php
                          # classes (which ARE fine -- only the generated
                          # codec is broken)
    Crypto.php              # ML-DSA-65 / X-Wing / AEAD / HKDF /
                          # fingerprint; Ed25519 verify until the
                          # classical sunset
    OpenSsl.php              # ext-ffi binding to OpenSSL >= 3.5
                          # (libssl.so.3 + libcrypto)
    Pq.php                   # ML-DSA-65 (FIPS 204) and X-Wing
                          # (ML-KEM-768 + X25519) over OpenSsl.php
    Time.php                 # RFC 3339 parse/format, tag-0 wire form, and
                          # whole-second signed form, for every module
    LocalRp.php                # pure protocol helpers (envelope sign/verify,
                          # callback seal/open, timestamp/expiration checks)
                          # -- mirrors crates/liblinkkeys/src/local_rp.rs
    Claims.php                  # claim signature/revocation/expiry
                          # verification -- mirrors
                          # crates/liblinkkeys/src/claims.rs
    Revocation.php                # sibling-signed key revocation
                          # certificate verification -- mirrors
                          # crates/liblinkkeys/src/revocation.rs
    Dns.php                        # _linkkeys/_linkkeys_apis TXT parsing,
                          # key pinning, the DnsResolver seam +
                          # SystemDnsResolver (dns_get_record)
    Tls.php                         # TLS 1.3 client over memory BIOs
                          # (X25519MLKEM768 first) + the TLS exporter
    ChannelBinding.php              # Handshake/bind: the server's
                          # signed exporter proof (the trust anchor for
                          # every TCP peer this SDK talks to)
    Transport.php                    # the TCP dial seam + AddressPolicy
    Rpc.php                           # CSIL-RPC framing + fetchDomainKeys /
                          # redeemClaimTicket / refreshActAsGrant
    Encoding.php                       # base64url-unpadded URL-parameter
                          # helpers
    Identity.php                       # generateLocalRpIdentity + byte
                          # storage helpers + checkExpirations
    Begin.php                           # beginLocalLogin
    ActAs.php                           # act-as grantee: beginActAs,
                          # completeActAsCallback, refreshActAsGrant,
                          # present + ActAsWire (act-as CBOR)
    Browser.php                         # _linkkeys_apis https= discovery,
                          # browser form POST (BrowserForm) + URL builder
    Complete.php                        # completeLocalLogin (the full
                          # verification chain)
  tests/
    bootstrap.php          # dependency-free autoloader + require of TestKit
    TestKit.php             # tiny assertion/test-registration harness (no
                          # PHPUnit -- see "Running the tests")
    conformance/            # one file per conformance vector JSON file
    fixtures/               # fake-IDP test doubles (FakeRpc.php,
                          # binding_server.php) and
                          # pq_known_answers.json (a copy of the subset of
                          # crates/liblinkkeys/tests/data/ that the tests
                          # use: the container mounts only sdks/)
    ActAsTest.php            # act-as grantee vectors, begin, callback,
                          # refresh
    FlowTest.php             # fake-IDP end-to-end flow tests
    ChannelBindingTest.php    # real TLS 1.3 + channel binding against a
                          # separate server process
    PqTest.php                # ML-DSA-65 / X-Wing known answers, the
                          # classical sunset
    CborTest.php, IdentityTest.php, BeginTest.php, BrowserTest.php
```

## Requirements

- PHP **>= 8.1**.
- **OpenSSL >= 3.5** on the system (`libssl.so.3` and `libcrypto.so.3`).
  OpenSSL 3.5 is the first release with ML-DSA-65 and ML-KEM-768. Debian 13
  (trixie) and the official `php:*-cli` images have it.
- `ext-ffi`. `ext-openssl` has no ML-DSA, no ML-KEM and no TLS exporter.
  Thus the SDK calls OpenSSL through FFI (`src/OpenSsl.php`) for ML-DSA-65,
  X-Wing, TLS 1.3 and the exporter. The SDK builds X-Wing from ML-KEM-768,
  X25519 and SHA3-256, as `draft-connolly-cfrg-xwing-kem` specifies.
- `ffi.enable`. The CLI allows FFI by default (`ffi.enable=preload`). For
  php-fpm and mod_php, set `ffi.enable=true` in `php.ini`.
- `ext-sodium`: X25519 (in X-Wing), ChaCha20-Poly1305, Ed25519 verify.
- `ext-openssl`: AES-256-GCM. (Do not use sodium for AES-256-GCM: it needs
  AES-NI. See `src/Crypto.php`.)
- `ext-hash`: `hash_hkdf()` and SHA-256.

If the library is not at a standard path, set `LINKKEYS_LIBSSL` to the full
path of `libssl.so.3`. When FFI or OpenSSL 3.5 is not available, the first
crypto call throws `OpenSslUnavailableError`.

The official `php:*-cli` images do not include `ext-ffi`. To add it:

```sh
apt-get install -y --no-install-recommends libffi-dev
docker-php-ext-install ffi
```

Composer is optional. `composer.json` is provided (classmap autoload, since
several files declare more than one class — see its comment) for projects
that already use Composer, but nothing in this package or its tests
requires it: `tests/bootstrap.php` is a small dependency-free autoloader
used by every test file, and app code can `require` the files under `src/`
directly (respecting load order: `Cbor.php` and `Generated/types.php`
before anything that uses them — or just `require` every file, as
`bootstrap.php` does; there are no circular requires).

## Running the tests

No PHPUnit dependency (Composer may not be installed on the target system —
design doc, "SDK Layout and Tooling" — and this package targets plain
system PHP first). `tests/TestKit.php` is a ~70-line assertion/registration
harness; every test file is a plain, directly-executable PHP script.

```sh
cd sdks/local-rp/php
./run-tests.sh
```

If system PHP is not available, run the same script in a container. The
official images do not include `ext-ffi`. When `run-tests.sh` runs as root
in such an image, it installs `ext-ffi` first. This needs network access to
the Debian mirrors:

```sh
cd sdks
sudo nerdctl run --rm --network host -v "$(pwd)":/repo -w /repo/local-rp/php php:8.4-cli ./run-tests.sh
```

`run-tests.sh` runs every `tests/conformance/*Test.php` (one for each
`sdks/local-rp/conformance/*.json` vector file, with the positive and the
negative cases), then `PqTest.php`, `CborTest.php`, `IdentityTest.php`,
`BeginTest.php`, `BrowserTest.php`, `FlowTest.php` (a fake-IDP flow, with a
hostile-IDP part), `ActAsTest.php` and `ChannelBindingTest.php` (a real TLS
1.3 handshake and channel binding against a separate server process).

### Security-review hardening (identity binding, `required_claims`, revocation)

A review of the verification chain in `completeLocalLogin` found five gaps,
all now closed (mirrored across every local-RP SDK; see
`dns-less-local-rp-design.md`, "Post-implementation security review"):

1. **Identity source.** The verified identity `completeLocalLogin` returns is
   always `payload.user_id`/`payload.user_domain` from the signed,
   envelope-verified, issuer-bound callback payload — never the unsigned
   ticket-redemption response. The redemption response's `user_id`/
   `user_domain` are asserted equal to the payload's (fatal on mismatch,
   `LocalRpError::REDEMPTION_IDENTITY_MISMATCH`); the verified
   `payload.user_domain` (never the redemption's) is the subject-domain used
   for every downstream per-claim signature check.
2. **Claim ownership.** Every returned claim's `user_id` is asserted equal
   to the verified payload's `user_id` (fatal on mismatch,
   `LocalRpError::CLAIM_OWNERSHIP_MISMATCH`).
3. **`required_claims` enforcement.** `PendingLogin` now retains
   `required_claims` from `beginLocalLogin` (`toArray()`/`fromArray()`
   round-trip it too). `completeLocalLogin` verifies every required claim
   type is present among the *signature-verified* redemption claims — an
   empty or insufficient claim set is fatal
   (`LocalRpError::REQUIRED_CLAIMS_NOT_SATISFIED`), never a silent partial
   success.
4. **Unconditional revocation fetch.** `Rpc::fetchDomainKeys` always fetches
   `get-revocations` for every domain whose keys it uses — never gated on
   the server-advertised `recent_revocations_available` flag — and a
   `get-revocations` RPC/decode error is now fatal (`RevocationFetchError`):
   fail closed rather than verifying against a possibly-stale key set.
5. **Constant-time nonce/state comparison.** `LocalRp::verifyNonceState`
   compares both fields with `hash_equals()`.

### Channel binding (how the SDK trusts a TCP peer)

The SDK trusts a LinkKeys domain by the signing-key fingerprints in its
`_linkkeys` DNS TXT record (`fp=`). The TLS certificate is not a trust
anchor. Each connection does these steps (`Rpc::openBoundChannel`):

1. If the `fp=` set is empty, stop. Do not dial.
2. Open TLS 1.3. Offer the `X25519MLKEM768` key exchange first, then
   `X25519`. Accept any certificate, but keep the handshake signature check.
3. Export 32 bytes with the label `EXPORTER-linkkeys-binding` and no
   context.
4. Send `Handshake/bind` with `ChannelBindRequest { client_proof: null }` as
   the first frame. A non-zero status is an error.
5. Verify the server proof: the role is `server`, the key fingerprint is in
   the `fp=` set, the algorithm is ML-DSA-65 (or Ed25519 before the
   classical sunset), and the signature is correct over the CBOR array
   `["linkkeys-tls-binding-v1alpha", domain, 1, exporter]`. The response
   `client_domain` must be null.
6. If a step fails, close the connection. Send no request.

A relayed session has a different exporter, so its proof does not verify.

`src/Transport.php` defines `OpaqueTransport`. A transport that implements
it skips TLS only: it gives its own exporter, and the binding proof is
still checked. `tests/fixtures/FakeRpc.php`'s `FakeTransport` is the only
implementation. Nothing turns off the binding.

### Why `FlowTest.php` fakes the transport but `ChannelBindingTest.php` does not

The PHP CLI has no threads. Thus one PHP process cannot run a TLS server and
a client at the same time.

- `FlowTest.php` uses `tests/fixtures/FakeRpc.php`, a PHP stream wrapper
  (`fakerpc://`) that decodes each CSIL-RPC frame and returns an encoded
  reply. It answers `Handshake/bind` with a real ML-DSA-65 proof over the
  fake exporter. The CBOR, the CSIL-RPC framing, the binding check and the
  full verification chain run; only TLS is skipped.
- `ChannelBindingTest.php` starts `tests/fixtures/binding_server.php` in a
  separate process (`proc_open`). That server does a real TLS 1.3 handshake
  and answers the bind in one of these modes: a correct proof, a relayed
  exporter, the wrong role, an unexpected `client_domain`, or an error
  status. The test also checks that a key that is not in the DNS set makes
  the call fail before any request goes out.

The binding was also tested against the Rust (rustls) interop server
`crates/linkkeys-rpc-client` example `binding_interop_server`, with the
default and each TLS 1.3 cipher suite (`TLS_AES_256_GCM_SHA384`,
`TLS_AES_128_GCM_SHA256`, `TLS_CHACHA20_POLY1305_SHA256`). The group was
`X25519MLKEM768` each time.

## Code generation

Types are generated via:

```sh
csilgen generate --input csil/linkkeys.csil --target php-typesonly \
  --output sdks/local-rp/php/src/Generated/
```

**`php-typesonly` was the right sub-target** to generate from (the other
three — bare `php`, `php-client`, `php-server` — additionally emit a
generated `client.php`/router this SDK doesn't use; see below). When this
SDK was written, the generated `codec.php` had a confirmed bug — every
`[* T]` (list-typed) field's closure referenced an undefined variable,
silently round-tripping every list field as an empty array on both encode
and decode. That csilgen defect has since been fixed upstream and the
checked-in `codec.php` regenerated with the fix.

Per `AGENTS.md` ("Never hand-edit generated files — fix the generator or the
CSIL instead"), `src/Generated/codec.php` is checked in **exactly as
csilgen emits it**, and this SDK's runtime continues to use `src/Cbor.php`
+ `src/Wire.php`'s hand-written CBOR (de)serialization for the ~19 wire
structures it needs (written while the generated codec was broken;
byte-compatible with it now, and pinned by the conformance vectors either
way), reusing the generated `src/Generated/types.php` classes as plain
data holders. Migrating the runtime onto the fixed generated codec is now
possible but optional.

The `php-client` sub-target's generated `client.php` was evaluated too, and
not used, for a second, independent reason: at the time, its per-service
wrapper classes collapsed the verbatim CSIL `service`/`op` names into a
single pre-mangled route string before handing it to the injected
`Transport::call()` seam (the same defect class as the since-fixed
`python-client`/`go-client` issues — the PHP fix landed upstream alongside
them). `src/Rpc.php` hand-builds the two real `CsilRpcRequest`s this SDK needs
directly against `csil-rpc-transport.md`'s wire spec instead, mirroring what
the Rust/Python/Go reference SDKs' own `rpc.rs`/`rpc.py`/`revocation.go`
siblings independently arrived at. (Filed as a csilgen request at the time;
handled upstream since.)

A third, smaller finding at the time: the hand-maintained `csilgen/transport`
Composer package's `Rpc` helper class shipped an envelope shape that didn't
match `csil-rpc-transport.md` v1. (Filed as a csilgen request; handled
upstream since. This SDK's `Cbor.php`/`Rpc.php` remain independent of that
package regardless.)

Regenerate with the command above; the output is fully reproducible and must
never be hand-edited — fix the generator or file a request instead.

## Crypto mapping notes

See `src/Crypto.php`, `src/Pq.php` and `src/OpenSsl.php` for the details.

- **ML-DSA-65** (FIPS 204, pure mode, empty context). The stored private key
  is the 32-byte seed. The public key is 1952 bytes and a signature is 3309
  bytes. The SDK signs in hedged mode (randomized).
  `Pq::mlDsa65SignDeterministic` is for tests only: it makes the vector
  signatures again.
- **X-Wing** (`draft-connolly-cfrg-xwing-kem`). The stored private key is
  the 32-byte seed. The public key is 1216 bytes and a ciphertext is 1120
  bytes. Decapsulation refuses a non-contributory (all-zero) X25519 result.
- **Ed25519** verify only, and only before `Crypto::CLASSICAL_SUNSET_UNIX`
  (2027-01-21T00:00:00Z). The SDK makes no new Ed25519 signatures.
- **Callback box.** The header carries `kem` and `kem_ciphertext`. The key
  comes from HKDF-SHA256 over the KEM shared secret, with the context
  `tag || suite || kem || kem_ciphertext || recipient_public_key`. The AEAD
  associated data is that context followed by the header bytes.
- **AES-256-GCM** uses `ext-openssl`. **ChaCha20-Poly1305** uses sodium's
  IETF variant (12-byte nonce, `ciphertext || 16-byte tag`).
- **HKDF-SHA256** is `hash_hkdf()`. An empty salt is a zero-filled block
  (RFC 5869).
- **Fingerprint** is `hash('sha256', $publicKey)`, lowercase hex.

## App responsibilities (this SDK does NOT do these)

- **Key material storage.** Persist the bytes from
  `Identity::localRpIdentityToBytes()` with ordinary application-secret
  care (same tier as a database credential or API key) — see
  `src/Identity.php`'s class docblock.
- **`PendingLogin` storage and single-use enforcement.** Persist it (e.g. a
  PHP session) between `Begin::beginLocalLogin()` and
  `Complete::completeLocalLogin()`, and discard it after one completion
  attempt. This package owns no storage and cannot enforce single-use
  itself.
- **Sessions, local user records, authorization, database writes.** This
  package returns verified protocol facts (`VerifiedLocalLogin`); it never
  creates a session or writes to an app database.
- **Sending the browser to the IDP.** `Begin::beginLocalLogin()` returns a
  `LocalLoginRedirect`. Send `$redirect->form->autoSubmitHtml()` as the
  response body. It is a form POST of `signed_request` (and the optional
  `username`) to the IDP, which submits itself, with a Continue button for
  a browser with no JavaScript. Use the form, not `$redirect->redirectUrl`:
  a post-quantum signed request is about 13 KB, which is too long for a URL
  on many proxies.
- **Reading the callback.** The IDP posts the form field `encrypted_token`
  to the callback URL. Give `$_POST['encrypted_token']` to
  `CompleteLocalLoginConfig`, and give the callback URL as `$arrivedUrl`.
  For one release, an IDP can still send
  `GET <callback>?encrypted_token=...`. Then give the token from `$_GET` and
  the full arrived URL.
- **Cookies.** The callback POST is a cross-site navigation. A browser sends
  a cookie with it only when the cookie is `SameSite=None; Secure`. If the
  pending login is in a PHP session, start the session with
  `session_start(['cookie_samesite' => 'None', 'cookie_secure' => true,
  'cookie_httponly' => true])`. Or keep the pending state in a place that
  does not need a cookie.

## Upgrading a classical identity (re-key)

An SDK before the post-quantum release stored an Ed25519 + X25519 identity
(bundle magic `LKI1`). This SDK cannot use that identity.
`Identity::localRpIdentityFromBytes()` throws `ClassicalIdentityError` for
it.

At each start of the app, load the identity with
`Identity::loadLocalRpIdentity($bytes, $config)`:

1. For a post-quantum bundle (`LKI2`), it returns the identity and
   `replacedFingerprint` is null.
2. For a classical bundle, it makes a new ML-DSA-65 + X-Wing identity from
   `$config`. `replacedFingerprint` is the old fingerprint. The function
   does not change the old bundle.
3. When `replacedFingerprint` is not null, save the new bundle
   (`Identity::localRpIdentityToBytes()`) first. Make sure that the save is
   complete. Then delete the old bundle. If you delete the old bundle first
   and the save fails, the identity is lost.
4. Tell the operator. The new identity has a new fingerprint. On the next
   login, the IDP shows the new descriptor, and the operator must approve it
   again at each LinkKeys domain.

A bundle that the SDK cannot read, and that is not classical, is an error.
The function never replaces it, because it can be damage and not an old
format.

## Browser endpoint discovery

`Begin::beginLocalLogin()` does one DNS TXT lookup of
`_linkkeys_apis.<domain>` (the identity domain). The `https=` value of the
first valid `v=lk1` record names the browser-facing host. The form action
and the redirect URL use that host. A path prefix in the `https=` value is kept. The identity
domain stays in `PendingLogin::$userDomain`. Verification binds to the
identity domain, never to the discovered host.

Pass a `DnsResolver` as the last `BeginLocalLoginConfig` constructor
argument (`$dns`) to inject a resolver. Omit it to use
`new SystemDnsResolver()`.

The lookup never fails the call. The form action and the redirect URL fall
back to `https://<domain>` when:

- the DNS lookup fails,
- no valid record has an `https=` value, or
- the discovered base is not valid (not `https`, no host, or it carries
  userinfo, a query, or a fragment).

The helpers are public for regular-RP glue too:
`Browser::browserBaseOrApex($dns, $identityDomain)` returns the base with
the fallback, `Browser::buildBrowserForm($base, $route, $signedRequest,
$username)` makes the form POST, and `Browser::formField($body, $field)`
reads a field from a form body. `Browser::buildBrowserEndpoint()` still
builds the old GET URL.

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
carries the signed descriptor. `ActAsWire` (in `src/ActAs.php`) encodes the
act-as types in canonical key order. The vectors in
`sdks/regular-rp/conformance/act_as_grantee_signing.json` check the bytes.
`ActAsTest.php` reads that file from `sdks/regular-rp/conformance/`, so the
test run must mount all of `sdks/`. ML-DSA signing is hedged, thus a new
signature is not the vector signature. The test checks that the request
bytes are equal, that the new signature verifies, and that the
deterministic signer makes the vector signature. Then it puts the vector
signature in and compares the full envelope bytes.

1. Get the audience's `SignedActAsScopeSet` as CBOR bytes. The format of
   that exchange is between this app and the audience.
2. Call `ActAs::beginActAs(new BeginActAsConfig($keyMaterial, $userDomain,
   $scopeSet, $callbackUrl, $now))`. Optional arguments, in order:
   `$requestedLifetimeSeconds`, `$requestedRenewalWindowSeconds`, `$dns`,
   and `$requestWindowSeconds` (default 300, maximum 900). It returns
   `[$redirect, $pending]`. Keep `$pending` (`toArray()` / `fromArray()`).
   Send `$redirect->form->autoSubmitHtml()` to the browser (a form POST).
   Browser endpoint discovery and its fallback are the same as for
   `Begin::beginLocalLogin()`. The route is `/auth/act-as`.
3. On the callback, call `ActAs::completeActAsCallback($pending, $_GET)`
   (or the arrived URL). It compares the `nonce` in constant time and
   returns `act_as_grant_id`. Use `$pending` one time only.
4. Call `ActAs::refreshActAsGrant($keyMaterial, $pending->userDomain,
   $grantId, $now)` to get the grant. It calls `ActAs/refresh-grant` over the
   same channel-bound TCP path as claim-ticket redemption. It returns `grant` and
   `signed`. Call it again when less than half of the grant's life remains.
5. For each call to the audience, call `ActAs::present($grant, $audience,
   $requestDigest, $now, $nonce, $keyMaterial)`. Send `credentialCbor` with
   the call. The audience defines `$requestDigest`. Use a new random `$nonce`
   for each call.

The SDK does not verify the grant. The audience verifies it.

## Security notes

- Revoking this local RP identity at the IDP kills future logins AND any
  outstanding claim tickets immediately — but does **not** reach into
  sessions the app already minted from a prior successful login.
- Key rotation is not a continuity operation: a new identity has a new
  fingerprint and needs approval again at each LinkKeys domain. The
  post-quantum re-key above is such a rotation.
- The SDK trusts domain keys and revocations from the network only after
  the DNS `fp=` check (`src/Dns.php`, `src/Rpc.php`). The connection itself
  is channel-bound to a key in the same `fp=` set. A key that is not in the
  DNS set never gets to the verification chain.
- The default DNS resolver is PHP's own resolver via `dns_get_record()`
  (the OS-configured resolver on most systems); LAN resolver spoofing is an
  accepted, documented tradeoff for this mode (design doc, "Decided"
  section). Inject a hardened `DnsResolver` implementation if your
  deployment needs more.
- The default `Transport` (`StdTransport`) is deliberately **permissive**
  about destination addresses (loopback/private/LAN addresses are exactly
  where `_linkkeys_apis` is expected to point in this mode) — this is a
  documented, intentional difference from the server-side S2S path's SSRF
  guard. Pass `AddressPolicy::PUBLIC_ONLY` to `StdTransport`'s constructor
  if your deployment specifically wants that stricter posture.
