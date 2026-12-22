# linkkeys-local-rp (Java)

Java SDK for LinkKeys' DNS-less local RP identity mode. Read
`dns-less-local-rp-design.md` at the repo root first — this package implements
its "SDK API Shape" section verbatim, Java-idiomatically adapted, and follows
the same wire construction the Rust/Go/TypeScript reference SDKs use.

This mode lets a locally-installed app (a LAN jukebox, a desktop tool, a
self-hosted service with no public DNS) use LinkKeys for login without
running its own DNS-pinned relying party. The app's identity is the
fingerprint of a locally-generated ML-DSA-65 signing key (SSH-host-key style),
not a domain. The app also has an X-Wing key. The IDP encrypts the callback to
that key. The plan for this change is in `docs/post-quantum-migration.md`.

## Requirements

- **JDK 17**.
- **Gradle 8.10.2**, from the shared `catalyst-tools` bundle:

  ```sh
  source "${CATALYST_TOOLS:-$HOME/.local/catalyst-tools}/env.sh"
  cd sdks/local-rp/java
  gradle test
  ```

- **Runtime dependencies** (pinned in `build.gradle`):
  - `org.bouncycastle:bcprov-jdk18on:1.87`. JDK 17 has no ML-DSA and no
    ML-KEM. The SDK uses this library for ML-DSA-65 (FIPS 204), ML-KEM-768
    (FIPS 203) and SHAKE256. It builds X-Wing from ML-KEM-768, X25519 and
    SHA3-256.
  - `org.bouncycastle:bctls-jdk18on:1.87`. The JDK 17 TLS stack has no
    TLS 1.3 exporter API and no `X25519MLKEM768` group. The TCP channel
    binding needs both. The SDK uses the low-level `TlsClientProtocol` API,
    because the BouncyCastle JSSE layer gives the exporter only on JDK 25
    and later.

  The SDK does not add BouncyCastle to the JVM-wide provider list. It makes
  its own provider instances.
- **Test dependencies**: JUnit 5, and `org.bouncycastle:bcpkix-jdk18on:1.87`.
  The flow tests use `bcpkix` to make the throwaway TLS certificate of the
  fake IDP.

## Quickstart

```java
import java.nio.file.Path;
import java.time.Instant;
import community.catalyst.linkkeys.localrp.*;

// At each start: load the identity file, or make it. When the file holds a
// classical identity of an older release, this makes a new PQ identity and
// replaces the file (see "Re-key on upgrade" below).
var loaded = Identity.loadOrCreateIdentityFile(
    Path.of("/var/lib/jukebox/linkkeys-identity.bin"),
    new Identity.GenerateLocalRpIdentityConfig("My LAN Jukebox", Instant.now()));
var identity = loaded.identity();
if (loaded.created() || loaded.rekeyed()) {
    // Tell the operator: approve fingerprint identity.fingerprint() at the IDP.
}

// For each login attempt:
var begun = Begin.beginLocalLogin(new Begin.BeginLocalLoginConfig(
    identity, "https://jukebox.lan:8443/auth/callback", "alice@example.com", Instant.now()));
// Keep begun.pending() (for example, in a server-side session). Then send the
// browser the page begun.form().autoSubmitHtml(), with
// Content-Type: text/html; charset=utf-8 and Cache-Control: no-store.
// Do not change the form: beginLocalLogin found the browser host already
// (see "Browser endpoint discovery").

// On the callback: the IDP posts the form field encrypted_token to the
// callback URL. formBody is the application/x-www-form-urlencoded request body.
var config = Complete.configFromFormPost(
    identity, begun.pending(), formBody, "https://jukebox.lan:8443/auth/callback", Instant.now());
var verified = Complete.completeLocalLogin(config);
// verified holds the user id and domain, the claims, the domain keys used,
// the local RP fingerprint, and the expirations. Sessions, local user records
// and authorization are the app's work.
```

## Browser form POST

A post-quantum signed request is too large for a URL query. Thus the browser
steps use a form POST.

- **Authorize side.** `Begin.BeginResult.form()` is a `Browser.FormPost`. Its
  action is `<browser base>/auth/local-rp`. Its fields are `signed_request`
  and, when the user gave one, `username`. `FormPost.autoSubmitHtml()` gives a
  full page that posts the form at once. The page escapes all values. When
  JavaScript is off, the page shows a **Continue** button. Use
  `FormPost.formBody()` when you make your own page.
  `Begin.BeginResult.redirect()` is the old GET URL. Use it only with an IDP
  that has not changed to the form POST.
- **Callback side.** The IDP posts the field `encrypted_token` to the
  callback URL. Give the request body to `Complete.configFromFormPost`, or
  read the field with `Complete.encryptedTokenFromFormBody`. Give the callback
  URL with no query as `arrivedUrl`. For one release, the SDK also accepts
  the old GET callback (`?encrypted_token=` in the URL): use
  `new Complete.CompleteLocalLoginConfig(...)` with the full arrived URL.
- **Cookies.** The callback is a cross-site POST. A browser does not send a
  cookie with `SameSite=Lax` or `SameSite=Strict` on it. When you keep the
  `PendingLogin` in a cookie, set that cookie with `SameSite=None; Secure`.
  Thus the callback URL must use `https`. Or keep the pending login on the
  server, with a key that does not need a cookie.
- **Act-as.** `ActAs.BeginActAsResult.form()` is the same kind of form for
  `/auth/act-as`. The act-as callback does not change: it is a GET with
  `nonce` and `act_as_grant_id`.

## Re-key on upgrade

Older releases of this SDK made classical identities (Ed25519 signing,
X25519 encryption). The IDP does not accept them. This release makes a new
PQ identity in their place:

- `Identity.loadOrCreateIdentityFile(path, config)` reads the file. When the
  file holds a classical identity, it makes a new identity, writes it to a
  temporary file in the same directory, flushes it to disk, and then moves it
  over the old file in one atomic step. The old identity stays on disk until
  the new identity is saved. The file gets owner-only permissions where the
  file system supports POSIX permissions.
- `Identity.loadOrRekeyIdentity(bytes, config)` does the same with no I/O,
  for an app that keeps the identity in a database or a secret store. When
  `rekeyed()` is `true`, save the new identity first. Then remove the old
  bytes.
- Fields of `config` that are `null` take their values from the old
  descriptor: `appName`, `localDomainHint` and `supportedSuites`.
- `LoadedIdentity.previousFingerprint()` is the fingerprint of the old
  identity. The new identity has a new fingerprint. An administrator must
  approve it at each IDP again. You can revoke the old fingerprint at the IDP.
- `Identity.localRpIdentityFromBytes` refuses a classical identity with an
  `SdkException` of kind `INVALID_INPUT`. Use `Identity.isClassicalIdentity`
  to find one.

## TCP channel binding

The SDK calls the IDP over TCP with CSIL-RPC (domain keys, revocations,
claim-ticket redemption, act-as refresh). For each connection:

1. The SDK reads the DNS `fp=` set of the domain.
2. It does a TLS 1.3 handshake. It offers `X25519MLKEM768` first, then
   `x25519`. It accepts any server certificate, because the server uses a
   throwaway certificate. The TLS stack still verifies the handshake
   signature of that certificate. The SDK does not pin the certificate.
3. It reads 32 bytes of TLS exporter output, with the label
   `EXPORTER-linkkeys-binding` and no context.
4. It sends `Handshake/bind` as the first frame, with no client proof.
5. It verifies the server proof: the role is `server`, the domain is the
   domain it dialed, the key fingerprint is in the `fp=` set, and the
   ML-DSA-65 signature is correct over the CBOR array
   `["linkkeys-tls-binding-v1alpha", domain, 1, exporter]`. The reply must not
   confirm a client domain.

When a step fails, the SDK closes the connection and sends no request. The
error is an `SdkException` of kind `CHANNEL_BINDING` (or `TLS` for a failed
handshake). A man in the middle cannot relay the proof, because the proof
covers the exporter of one TLS session only.

## Browser endpoint discovery

`Begin.beginLocalLogin` performs one DNS TXT lookup. It reads
`_linkkeys_apis.<identity domain>` and selects the first valid LinkKeys v1
record with an `https=` endpoint. It builds the redirect URL from that
endpoint, the `/auth/local-rp` route, and the `signed_request` parameter. A
path prefix in `https=` stays in the URL.

The identity domain is a trust domain. It is not always the host that serves
the browser login routes. `docs/spec/trust-and-anchors.md` defines `https=` as
the browser-facing endpoint.

The fallback rule: when the lookup fails, when no valid record carries
`https=`, or when the discovered base is not a valid `https://host[:port][/path]`
URL, the SDK uses `https://<identity domain>`. The SDK never selects a
non-HTTPS scheme.

`Begin.PendingLogin.userDomain()` always holds the identity domain, never the
discovered host. `Complete.completeLocalLogin` binds verification to that
identity domain.

Inject a resolver through `Begin.BeginLocalLoginConfig.dns`. Set it to a
`dns.DnsResolver` of your own (a hardened resolver, or a canned resolver in
tests). Leave it `null` to use `LinkKeysLocalRp.defaultDnsResolver()`, the
same default `Complete` uses. Unit tests must inject a resolver; the default
performs a live DNS request.

```java
var config = new Begin.BeginLocalLoginConfig(
    reloaded, "http://jukebox.lan:8080/auth/callback", "alice@example.com", Instant.now());
config.dns = myResolver;   // optional; null = system resolver
var begun = Begin.beginLocalLogin(config);
```

The `Browser` class exports the two building blocks for application glue that
needs them (for example, regular-RP code that builds `/auth/authorize` URLs):

- `Browser.resolveBrowserBase(dns, identityDomain)` returns the browser base
  URL, or throws `SdkException` (kind `DNS`) when no record yields a valid
  base.
- `Browser.buildBrowserEndpoint(base, route, signedRequest)` joins the base,
  a route (`Browser.BROWSER_ROUTE_LOCAL_RP` or
  `Browser.BROWSER_ROUTE_AUTHORIZE`), and the `signed_request` query
  parameter with `java.net.URI`.

## Act-as grants

An act-as grant lets this local RP act as a user at an enrolled application.
The local RP is the grantee. The application is the audience. The user's home
domain signs the grant. The protocol is in
`docs/spec/reserved/act-as-grants.md`. That specification is Reserved, so this
API can change.

A local RP can be a grantee only after its home domain approved it. The home
domain policy for local RPs must also not be `disabled`. A local RP cannot be
an audience, because a peer cannot find its keys through DNS. This SDK has no
audience-side check.

The `ActAs` class has four steps:

1. Get a signed scope set (the CBOR of `SignedActAsScopeSet`) from the
   audience. The audience defines that exchange. Then call
   `ActAs.beginActAs`. It signs an `ActAsGrantRequest` with the descriptor
   signing key and returns the redirect URL, the form POST and a
   `PendingActAs`. Send the browser `form().autoSubmitHtml()`. The form uses the `/auth/act-as` route and the same browser endpoint
   discovery and fallback as `Begin.beginLocalLogin`. The request window is
   300 seconds by default. The maximum is 900 seconds.
2. Keep the `PendingActAs`. Use it one time only. When the browser comes back
   to your callback, call `ActAs.completeActAsCallback(pending, arrivedUrl)`.
   It compares the `nonce` parameter with the pending nonce in constant time
   and returns the `act_as_grant_id`. A different nonce is a `LocalRpError`
   of kind `NONCE_MISMATCH`.
3. Call `ActAs.refreshActAsGrant` with the grant id and
   `pending.userDomain()`. It sends a signed `ActAsRefreshRequest` to
   `ActAs/refresh-grant` over the same channel-bound TCP CSIL-RPC path as
   claim-ticket redemption. It returns the `SignedActAsGrant` and `signed`
   (true when the home domain signed a new grant). Call it again when less
   than half of the grant life remains. `ActAs.decodeGrantUnverified` reads
   `expires_at` from the grant. It does not verify the grant.
4. For each call to the audience, call `ActAs.present` with the grant, the
   audience `ApplicationRef`, the request digest, the time, and a fresh
   nonce. Send the bytes from `ActAs.encodeCredential` to the audience.

```java
var begin = new ActAs.BeginActAsConfig(identity, "alice@example.com", scopeSetCbor,
    "http://jukebox.lan:8080/act-as/callback", Instant.now());
begin.requestedLifetimeSeconds = 3600L;   // optional
var begun = ActAs.beginActAs(begin);
// Persist begun.pending(); send the browser begun.form().autoSubmitHtml().

String grantId = ActAs.completeActAsCallback(pending, arrivedUrl);
var refreshed = ActAs.refreshActAsGrant(
    new ActAs.RefreshActAsGrantConfig(identity, pending.userDomain(), grantId, Instant.now()));
var credential = ActAs.present(refreshed.grant(), audience, requestDigest, Instant.now(), nonce, identity);
byte[] wire = ActAs.encodeCredential(credential);
```

The tests check the signed bytes against the `local_rp_grantee` case of
`sdks/regular-rp/conformance/act_as_grantee_signing.json`.

## Project layout

```
src/main/java/community/catalyst/linkkeys/localrp/
  crypto/    Crypto adapter: ML-DSA-65, X-Wing (BouncyCastle), AEAD, HKDF, fingerprint
  dns/       DNS TXT parsing (_linkkeys / _linkkeys_apis), key pinning/vouching
  rpc/       CSIL-RPC envelope, TLS 1.3 + channel binding, TCP transport seam
  wire/      Hand-written CBOR codec + wire types (see "Hand-written codec" below)
  LocalRp.java       Pure protocol helpers: envelopes, callback sealed box, checks
  Claims.java        Claim signature verification (+ sign helper for test fixtures)
  Revocation.java    Sibling-signed key revocation certificate verification
  Identity.java      generateLocalRpIdentity, byte storage helpers, re-key on upgrade
  Begin.java         beginLocalLogin
  Browser.java       _linkkeys_apis https= discovery, browser route URLs, form POST page
  ActAs.java         Act-as grants, grantee side: begin, callback, refresh, present
  Complete.java      completeLocalLogin (the full verification chain)
  LinkKeysLocalRp.java  Facade: default seams, checkExpirations
  Encoding.java      URL-param (base64url-unpadded) helpers
  *Error.java, SdkException.java   Typed errors
src/test/java/community/catalyst/linkkeys/localrp/
  testutil/          Minimal JSON parser + fixture loader (no JSON dependency either)
  *ConformanceTest.java   One test class per sdks/local-rp/conformance/*.json file
  PqKnownAnswersTest.java ML-DSA-65 and X-Wing known answers (crates/liblinkkeys/tests/data)
  FlowTest.java      End-to-end test against a real (fake-identity) TLS+bind+CSIL-RPC IDP
  BeginTest.java, IdentityTest.java   SDK-surface unit tests
  BrowserTest.java   Browser endpoint discovery with a fake resolver (no live DNS)
  ActAsTest.java     Act-as grantee vectors, begin URL, callback nonce, refresh via the fake IDP
src/testFixtures/java/community/catalyst/linkkeys/localrp/testutil/
  FakeIdp.java       Loopback TLS 1.3 + channel binding + CSIL-RPC test server (also used by the Kotlin SDK tests)
```

## Post-quantum crypto

- **ML-DSA-65** signs all local RP envelopes. A key is a 32-byte seed. The
  public key is 1952 bytes. A signature is 3309 bytes. The SDK signs in
  hedged mode (FIPS 204 with fresh randomness). Thus two signatures of the
  same message are not equal. The conformance vectors use deterministic mode,
  so the tests verify the SDK signatures and compare the vector signatures
  with `Crypto.signMlDsa65Deterministic`.
- **X-Wing** (draft-connolly-cfrg-xwing-kem-06) encrypts the callback. A key
  is a 32-byte seed. The public key is 1216 bytes. A ciphertext is 1120
  bytes. The SDK expands the seed with SHAKE256 into an ML-KEM-768 key and an
  X25519 key. It refuses an all-zero X25519 shared secret.
- **Ed25519 domain keys** verify only before `Crypto.CLASSICAL_SUNSET`
  (2027-01-21T00:00:00Z, Unix 1800489600). After that time, an Ed25519
  signature never verifies. A KEM algorithm never verifies a signature.
- **Callback box**: `kem_box_kdf` gives the AEAD key from the X-Wing shared
  secret with HKDF-SHA256. The context is the tag, the suite id, the KEM id,
  the KEM ciphertext and the recipient public key. The header carries `kem`
  and `kem_ciphertext`.

`PqKnownAnswersTest` checks ML-DSA-65 key generation and signature
verification with NIST ACVP vectors, and X-Wing with the draft test vectors.

## HKDF-SHA256 (the documented JCA gap on JDK 17)

The standard `javax.crypto.KDF` API only lands in JDK 24. On JDK 17,
`Crypto.hkdfSha256` hand-rolls RFC 5869 HKDF-Extract + HKDF-Expand over
`Mac.getInstance("HmacSHA256")` — about 30 lines total including both steps
(the design doc's ballpark of "~15 lines" covers Expand alone; Extract is a
single `Mac.doFinal` call). Covered end-to-end by
`CallbackBoxConformanceTest`, which exercises the full seal/open path this KDF
feeds, plus `callback_box.json`'s published `kdf_context_hex` for isolating
the KDF/AAD-prefix construction from the AEAD step.

## Hand-written codec (pending a csilgen Java target)

**No csilgen generator targets Java today** — see the filed request,
`~/repos/catalystcommunity/csilgen/docs/csilgen-requests/java-target-does-not-exist.md`.
Every type and the CSIL-RPC envelope itself in the `wire`/`rpc` packages is
therefore hand-written rather than generated, and clearly marked as such in
each file's docs. Two things make this tractable and safe:

1. **Canonical CBOR map ordering is a sort, not manual bookkeeping.**
   `wire/Cbor.java`'s encoder always sorts map entries by the bytewise
   lexicographic order of their *encoded* keys (RFC 8949 §4.2.1) at encode
   time, rather than requiring each hand-written type's field-declaration
   order to already match canonical order (which is what the Go/Rust
   *generators* do, baking the order in at codegen time). This one sort rule,
   verified once, is what makes ~20 hand-written wire types safe without
   csilgen.
2. **Every wire type and the RPC envelope are byte-verified against the
   checked-in conformance vectors**, not merely internally self-consistent —
   see the `*ConformanceTest` classes.

The codec follows the CSIL wire rules (`docs/UPGRADING.md`, "Wire format:
timestamps and enums"):

- A CSIL `timestamp` is CBOR tag 0 that holds RFC 3339 text in UTC, for
  example `c0 74 "2026-01-01T00:10:00Z"`. The wire types use
  `java.time.Instant`. The decoder refuses a time with no tag 0 or with text
  that is not RFC 3339.
- A closed vocabulary is an unsigned integer on the wire: `KeyAlgorithm`
  (`ed25519` = 1, `x25519` = 2, `ml_dsa_65` = 3, `x_wing` = 4),
  `ChannelBindingRole` (`server` = 1, `client` = 2), `KeyUsage` (`sign` = 1, `encrypt` = 2,
  `agree` = 3), and `AeadSuite` (`aes-256-gcm` = 1, `chacha20-poly1305` = 2).
  The wire types keep the text label. `Cbor.WireEnum` writes the number and
  refuses an unknown number. The callback-box KDF context still uses the
  suite text id.
- A signed tuple payload (claim, key revocation, key vouch) holds each time
  as a CBOR integer of whole Unix seconds. A time with a fraction of a second
  fails verification. The SDK does not round it.

If csilgen gains a Java target, this SDK's `wire`/`rpc.RpcEnvelope` packages
should be replaced by the generated equivalent; `LocalRp`, `Claims`,
`Revocation`, `Identity`, `Begin`, `Complete` (the actual protocol logic) stay
as hand-written SDK runtime code, matching every other language's split.

## App responsibilities

SDKs must not own application storage, sessions, database writes, or local
user authorization (design doc). Concretely:

- **Key material**: persist the bytes from `Identity.localRpIdentityToBytes`
  with ordinary application-secret care (same tier as a database credential
  or API key) — see `Identity`'s class docs.
- **`Begin.PendingLogin`**: persist it (e.g. in a server-side session tied to
  the browser) between `beginLocalLogin` and `completeLocalLogin`, and discard
  it after one completion attempt. This SDK owns no storage and cannot enforce
  single-use itself.
- **Sessions, local user records, authorization**: entirely the app's. This
  SDK returns verified protocol facts; it never creates a session or writes to
  an app database.

## Security notes

- Revoking this local RP identity at the IDP kills future logins *and* any
  outstanding claim tickets immediately (redemption re-checks approval status
  every time) — but it does **not** reach into sessions the app already
  minted from a prior successful login. Session lifecycle is the app's to
  manage.
- Key rotation is not a continuity operation: generating a new identity means
  a new fingerprint and re-approval at every LinkKeys domain. There is no
  "same app, new key" story in this protocol version. The re-key on upgrade
  (above) is also a new identity.
- Domain keys and revocations fetched over the network are only ever trusted
  after DNS `fp=` pinning (`rpc.RpcClient`, `dns.Dns`) — an
  unpinned/unauthenticated key can never reach the verification chain.
- `rpc.ChannelBinding` accepts any TLS server certificate. The trust anchor
  is the server proof: a DNS-pinned domain key signs the TLS exporter of the
  session. The SDK sends no request before it verifies that proof. See
  "TCP channel binding" above and the class docs.
- The default DNS resolver (`dns.SystemDnsResolver`) uses JNDI's built-in DNS
  provider (the OS-configured resolver by default, or explicit servers if
  configured); LAN resolver spoofing is an accepted, documented tradeoff for
  this mode (design doc, "Decided"). Inject a hardened `DnsResolver` if your
  deployment needs more.
- The default `Transport` (`rpc.StdTransport`) is **permissive** by address
  policy (dials private/loopback/LAN addresses) by design — that is the
  entire point of this mode. `AddressPolicy.PUBLIC_ONLY` is available as an
  opt-in for integrators who want a stricter posture.
- The browser host that `Begin.beginLocalLogin` discovers from
  `_linkkeys_apis` is a service location only. It carries no authority. The
  SDK binds verification to the identity domain in `PendingLogin`, never to
  the discovered host.
- None of this SDK's exception types carry key material, nonces, tokens,
  tickets, or claim values in their messages.

## Running tests

```sh
source "${CATALYST_TOOLS:-$HOME/.local/catalyst-tools}/env.sh"
cd sdks/local-rp/java
gradle test
```
