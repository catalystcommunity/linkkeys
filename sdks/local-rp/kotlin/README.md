# linkkeys-local-rp-kotlin

Kotlin/JVM SDK for LinkKeys' DNS-less local RP identity mode. Read
`dns-less-local-rp-design.md` at the repo root first -- this package
implements its "SDK API Shape" section verbatim, Kotlin-idiomatically
adapted, and follows the same wire construction the Rust/Go/TypeScript/
Python/Java reference SDKs use.

This mode lets a locally-installed app (a LAN jukebox, a desktop tool, a
self-hosted service with no public DNS) use LinkKeys for login without
running its own DNS-pinned relying party. The app's identity is the
fingerprint of a locally-generated ML-DSA-65 signing key (SSH-host-key style),
not a domain. The app also has an X-Wing key. The IDP encrypts the callback to
that key. The plan for this change is in `docs/post-quantum-migration.md`.

## Architecture decision

The design doc offers two options for this SDK: (a) depend on the sibling
Java SDK (`../java`) and wrap it in an idiomatic Kotlin surface, or (b) a
standalone Kotlin implementation with its own hand-written CBOR codec and JCA
crypto adapter. **This project takes option (a).**

Rationale:

- The Java SDK's hardest, most failure-prone code -- the hand-written
  canonical CBOR codec (`wire/Cbor.java`), the CSIL-RPC envelope
  (`rpc/RpcEnvelope.java`), ML-DSA-65 and X-Wing on BouncyCastle, the
  hand-rolled HKDF-SHA256 (the JDK 17 JCA gap), and the TLS 1.3 channel
  binding (`rpc/ChannelBinding.java`) -- is already written, already
  byte-verified against every conformance vector, and runs on the exact same
  JVM this Kotlin project also targets (JDK 17). Kotlin and
  Java share a runtime; there is no cross-language FFI tax or packaging
  awkwardness the way there would be wrapping, say, the Rust or Go SDK.
  Re-implementing that code a second time in Kotlin would double the surface
  area for exactly the kind of subtle cross-implementation bug (map key
  ordering, byte-endianness, KDF context construction) the conformance
  vectors exist to catch, for zero behavioral benefit -- it would still be
  "the same JVM crypto/CBOR code," just typed twice.
- The cost of option (a) is packaging independence: this project always
  pulls in `linkkeys-local-rp` (the Java SDK) as a dependency, and with it
  BouncyCastle (`bcprov-jdk18on` and `bctls-jdk18on` 1.87; see the Java SDK
  README for why). For
  this SDK's audience -- JVM/Kotlin developers who already accept a Gradle
  dependency graph -- that cost is small and ordinary, not a meaningful
  deployment obstacle. (Contrast with, say, a Kotlin/Native or Kotlin/JS
  target, where pulling in a JVM-only dependency would be a hard blocker;
  this project is Kotlin/JVM only, matching the design doc's language matrix
  row's "Android provider availability needs separate verification" caveat --
  see "Android" below.)
- Consuming the Java SDK via a Gradle **composite build**
  (`settings.gradle`'s `includeBuild('../java')`, matching the pattern
  already used by `csilgen/tests/interop/harness/kotlin` for its own Kotlin
  transport library) rather than a published Maven coordinate means a local
  edit to the Java SDK is picked up immediately, with no separate publish/
  install step -- appropriate for a monorepo where both SDKs move together
  as CSIL/protocol changes land.

What this project actually contributes, then, is **not** a second crypto/CBOR
implementation. It is:

1. An idiomatic Kotlin surface over the five "SDK API Shape" entry points --
   `generateLocalRpIdentity`, `beginLocalLogin`, `completeLocalLogin`,
   `checkExpirations`, and the byte/hex helpers -- using Kotlin data classes,
   named/default arguments in place of Java's config-object pattern (Kotlin's
   named arguments *are* the "big-config, not fluent" idiom the design doc
   asks for), and a sealed exception hierarchy (`LocalRpException`) in place
   of Java's per-kind unchecked exception classes.
2. A `protocol` sub-package (`community.catalyst.linkkeys.localrp.kt.protocol`)
   exposing the lower-level pure verification primitives (envelope signature
   input, the callback sealed box's open half, revocation certificate
   verification, DNS TXT record parsing, URL-param envelope encoding) as this
   package's *own* public API, so this SDK's conformance test suite exercises
   every wire construction through Kotlin -- never by reaching past this
   package into the Java dependency's classes from test code. Most
   applications never need this sub-package; see "App responsibilities"
   below.
3. This SDK's own test suite, written entirely in Kotlin against (1) and (2).

If a csilgen Kotlin target is ever added and the Java SDK's hand-written
`wire`/`rpc` packages get replaced by generated code, this project's
dependency direction and public API are unaffected -- it would simply start
depending on a differently-implemented (but behaviorally identical, per the
same conformance vectors) Java SDK.

## Requirements

- **JDK 17**, same as the Java SDK it depends on.
- **Gradle 8.10.2** with the Kotlin JVM plugin (`org.jetbrains.kotlin.jvm`,
  resolved from Maven Central at build time), via the shared `catalyst-tools`
  bundle:

  ```sh
  source "${CATALYST_TOOLS:-$HOME/.local/catalyst-tools}/env.sh"
  cd sdks/local-rp/kotlin
  gradle test
  ```

- **Runtime dependencies**: the Java SDK, and through it BouncyCastle
  (`bcprov-jdk18on` and `bctls-jdk18on` 1.87). This project adds no others.
- **Test fixture**: `FlowTest` and `ActAsTest` use the Java SDK's `FakeIdp`
  (its `testFixtures` source set: TLS 1.3, channel binding and CSIL-RPC on
  loopback). Thus both SDKs test against one fake server.
- No JSON library dependency: the conformance-vector loader
  (`src/test/kotlin/.../testutil/MiniJson.kt`) is a small hand-rolled parser,
  ported from the Java SDK's own `testutil.MiniJson`, for the same reason the
  Java SDK avoids one -- keep the test-time dependency surface minimal and
  auditable.

## Quickstart

```kotlin
import java.nio.file.Path
import java.time.Instant
import community.catalyst.linkkeys.localrp.kt.*

// At each start: load the identity file, or make it. When the file holds a
// classical identity of an older release, this makes a new PQ identity and
// replaces the file (see "Re-key on upgrade" below).
val loaded = loadOrCreateIdentityFile(
    Path.of("/var/lib/jukebox/linkkeys-identity.bin"), Instant.now(), appName = "My LAN Jukebox",
)
val identity = loaded.identity
if (loaded.created || loaded.rekeyed) {
    // Tell the operator: approve fingerprint identity.fingerprint at the IDP.
}

// For each login attempt:
val begun = beginLocalLogin(
    identity = identity,
    callbackUrl = "https://jukebox.lan:8443/auth/callback",
    userDomain = "alice@example.com",
    now = Instant.now(),
)
// Keep begun.pending (for example, in a server-side session). Then send the
// browser the page begun.form.autoSubmitHtml(), with
// Content-Type: text/html; charset=utf-8 and Cache-Control: no-store.

// On the callback: the IDP posts the form field encrypted_token to the
// callback URL. formBody is the application/x-www-form-urlencoded body.
val verified = completeLocalLoginFromFormPost(
    identity = identity,
    pending = begun.pending,
    formBody = formBody,
    callbackUrl = "https://jukebox.lan:8443/auth/callback",
    now = Instant.now(),
)
// `verified` carries user id/domain, claims, domain keys used, the local RP
// fingerprint, and expirations -- session creation, local user records, and
// authorization are all the app's own responsibility.
```

## Browser form POST

A post-quantum signed request is too large for a URL query. Thus the browser
steps use a form POST.

- **Authorize side.** `BeginLoginResult.form` is a `FormPost` to
  `<browser base>/auth/local-rp`, with the fields `signed_request` and, when
  the user gave one, `username`. `FormPost.autoSubmitHtml()` gives a full
  page that posts the form at once. The page escapes all values. When
  JavaScript is off, the page shows a **Continue** button. Use
  `FormPost.formBody()` when you make your own page.
  `BeginLoginResult.redirect` is the old GET URL. Use it only with an IDP
  that has not changed to the form POST.
- **Callback side.** The IDP posts the field `encrypted_token` to the
  callback URL. Use `completeLocalLoginFromFormPost`, or read the field with
  `encryptedTokenFromFormBody`. For one release, the SDK also accepts the old
  GET callback: give the token and the full arrived URL to
  `completeLocalLogin`.
- **Cookies.** The callback is a cross-site POST. A browser does not send a
  cookie with `SameSite=Lax` or `SameSite=Strict` on it. When you keep the
  `PendingLogin` in a cookie, set that cookie with `SameSite=None; Secure`.
  Thus the callback URL must use `https`. Or keep the pending login on the
  server, with a key that does not need a cookie.
- **Act-as.** `BeginActAsResult.form` is the same kind of form for
  `/auth/act-as`. The act-as callback does not change: it is a GET.

## Re-key on upgrade

Older releases made classical identities (Ed25519 signing, X25519
encryption). The IDP does not accept them. This release makes a new PQ
identity in their place:

- `loadOrCreateIdentityFile(path, now, ...)` reads the file. When the file
  holds a classical identity, it makes a new identity, writes it to a
  temporary file in the same directory, flushes it to disk, and then moves it
  over the old file in one atomic step. The old identity stays on disk until
  the new identity is saved.
- `loadOrRekeyIdentity(bytes, now, ...)` does the same with no I/O. When
  `rekeyed` is `true`, save the new identity first. Then remove the old
  bytes.
- Parameters that are `null` take their values from the old descriptor:
  `appName`, `localDomainHint` and `supportedSuites`.
- `LoadedIdentity.previousFingerprint` is the fingerprint of the old
  identity. The new identity has a new fingerprint. An administrator must
  approve it at each IDP again.
- `localRpIdentityFromBytes` refuses a classical identity with
  `LocalRpException.InvalidInput`. Use `isClassicalIdentity` to find one.

## TCP channel binding

The SDK calls the IDP over TCP with CSIL-RPC. For each connection, the Java
SDK it wraps does a TLS 1.3 handshake (it offers `X25519MLKEM768` first, and
accepts any certificate), sends `Handshake/bind` as the first frame, and
verifies the server proof: role `server`, the dialed domain, a key in the DNS
`fp=` set, and an ML-DSA-65 signature over the TLS exporter of this session.
When a step fails, it closes the connection and sends no request. The error
is `LocalRpException.Network` with kind `CHANNEL_BINDING` (or `TLS`). See the
Java SDK README for the full steps. `protocol.ChannelBinding` exposes the
proof check for conformance tests.

Every optional field (`requestedClaims`, `requiredClaims`, `supportedSuites`,
`lifetime`, `clockSkewSeconds`, `transport`, `dns`, ...) is a named/default
Kotlin parameter with the design doc's documented default -- there is no
builder, and no fluent `request.requestClaim(...).requestClaim(...)` chain
(design doc: "Avoid fluent examples as the primary docs").

## Browser endpoint discovery

`beginLocalLogin` performs one DNS TXT lookup. It reads
`_linkkeys_apis.<identity domain>` and selects the first valid LinkKeys v1
record with an `https=` endpoint. It builds the redirect URL from that
endpoint, the `/auth/local-rp` route, and the `signed_request` parameter. A
path prefix in `https=` stays in the URL. The Java SDK implements the
discovery (`Browser.java`); this package exposes it.

The identity domain is a trust domain. It is not always the host that serves
the browser login routes. `docs/spec/trust-and-anchors.md` defines `https=`
as the browser-facing endpoint.

The fallback rule: when the lookup fails, when no valid record carries
`https=`, or when the discovered base is not a valid
`https://host[:port][/path]` URL, the SDK uses `https://<identity domain>`.
The SDK never selects a non-HTTPS scheme.

`PendingLogin.userDomain` always holds the identity domain, never the
discovered host. `completeLocalLogin` binds verification to that identity
domain.

Inject a resolver through the `dns` parameter of `beginLocalLogin`. A Kotlin
lambda SAM-converts to `DnsResolver`. Omit the parameter to use
`defaultDnsResolver()`, the same default `completeLocalLogin` uses. Unit
tests must inject a resolver; the default performs a live DNS request.

```kotlin
val begun = beginLocalLogin(
    identity = reloaded,
    callbackUrl = "http://jukebox.lan:8080/auth/callback",
    userDomain = "alice@example.com",
    now = Instant.now(),
    dns = DnsResolver { name -> myTxtLookup(name) },   // optional
)
```

Two helpers expose the building blocks for application glue that needs them
(for example, regular-RP code that builds `/auth/authorize` URLs):

- `resolveBrowserBase(identityDomain, dns)` returns the browser base URL, or
  throws `LocalRpException.Network` (kind `DNS`) when no record yields a
  valid base.
- `buildBrowserEndpoint(base, route, signedRequest)` joins the base, a route
  (`BrowserRoutes.LOCAL_RP` or `BrowserRoutes.AUTHORIZE`), and the
  `signed_request` query parameter with `java.net.URI`.

## Act-as grants

An act-as grant lets this local RP act as a user at an enrolled application.
The local RP is the grantee. The application is the audience. The user's home
domain signs the grant. The protocol is in
`docs/spec/reserved/act-as-grants.md`. That specification is Reserved, so this
API can change. These functions wrap the Java SDK's `ActAs` class.

A local RP can be a grantee only after its home domain approved it. The home
domain policy for local RPs must also not be `disabled`. A local RP cannot be
an audience, because a peer cannot find its keys through DNS. This SDK has no
audience-side check.

1. Get a signed scope set (the CBOR of `SignedActAsScopeSet`) from the
   audience. The audience defines that exchange. Then call `beginActAs`. It
   signs the request with the descriptor signing key and returns the redirect
   URL, the form POST and a `PendingActAs`. Send the browser
   `form.autoSubmitHtml()`. The form uses the `/auth/act-as` route
   and the same browser endpoint discovery and fallback as `beginLocalLogin`.
   The request window is 300 seconds by default. The maximum is 900 seconds.
2. Keep the `PendingActAs`. Use it one time only. When the browser comes back
   to your callback, call `completeActAsCallback(pending, arrivedUrl)`. It
   compares the `nonce` parameter with the pending nonce in constant time and
   returns the `act_as_grant_id`. A different nonce is a
   `LocalRpException.Protocol` of kind `NONCE_MISMATCH`.
3. Call `refreshActAsGrant` with the grant id and `pending.userDomain`. It
   calls `ActAs/refresh-grant` over the same channel-bound TCP CSIL-RPC path as
   claim-ticket redemption. It returns a `RefreshedActAsGrant`. Call it again
   when less than half of the grant life remains.
   `SignedActAsGrant.decodeUnverified()` reads `expiresAt`. It does not verify
   the grant.
4. For each call to the audience, call `presentActAs` with a fresh nonce.
   Send `ActAsCredential.bytes` to the audience.

```kotlin
val begun = beginActAs(identity, "alice@example.com", scopeSetCbor,
    "http://jukebox.lan:8080/act-as/callback", Instant.now(), requestedLifetimeSeconds = 3600)
// Persist begun.pending; send the browser begun.form.autoSubmitHtml().

val grantId = completeActAsCallback(pending, arrivedUrl)
val refreshed = refreshActAsGrant(identity, pending.userDomain, grantId, Instant.now())
val credential = presentActAs(refreshed.grant, audience, requestDigest, Instant.now(), nonce, identity)
send(credential.bytes)
```

`signActAsGrantRequest` and `signActAsRefreshRequest` sign with explicit
values. The tests use them to check the bytes against the `local_rp_grantee`
case of `sdks/regular-rp/conformance/act_as_grantee_signing.json`.

## Project layout

```
src/main/kotlin/community/catalyst/linkkeys/localrp/kt/
  LocalRpIdentity.kt   generateLocalRpIdentity, byte/hex storage helpers, re-key on upgrade
  Login.kt             beginLocalLogin, PendingLogin, FormPost, LocalLoginRedirect,
                        resolveBrowserBase, buildBrowserEndpoint, BrowserRoutes
  CompleteLogin.kt      completeLocalLogin(FromFormPost), VerifiedLocalLogin (the full verification chain)
  ActAs.kt              act-as grants, grantee side: beginActAs, completeActAsCallback,
                        refreshActAsGrant, presentActAs
  Expiration.kt         checkExpirations, ExpirationStatus, ExpirationLevel
  Seams.kt              Transport / DnsResolver seams, AddressPolicy, defaults
  Errors.kt              LocalRpException sealed hierarchy + the Java-exception translation boundary
  WireMapping.kt         Claim / ClaimSignature / DomainPublicKey idiomatic data classes (Instant times)
  protocol/Protocol.kt   lower-level pure helpers (envelope sig input, callback-box open,
                          revocation verification, DNS TXT parsing, URL-param codec,
                          channel-binding proof check) --
                          this package's own conformance-testing / advanced-interop surface
src/test/kotlin/community/catalyst/linkkeys/localrp/kt/
  testutil/              hand-rolled JSON parser + fixture loader (no JSON dependency)
  *ConformanceTest.kt    one test class per sdks/local-rp/conformance/*.json file
  FlowTest.kt             end-to-end test against the Java SDK's FakeIdp (TLS 1.3 + bind + CSIL-RPC)
  BeginTest.kt, IdentityTest.kt   SDK-surface unit tests
  BrowserTest.kt         browser endpoint discovery through the wrapper, with a fake resolver (no live DNS)
  ActAsTest.kt           act-as grantee vectors, begin URL, callback nonce, refresh via the fake IDP
```

## Error handling

Every public function in this package throws a subtype of the sealed
`LocalRpException` (never a Java exception type from the underlying
dependency) -- exhaustive `when` matching is available on the sealed
hierarchy:

```kotlin
try {
    completeLocalLogin(identity, pending, encryptedToken, arrivedUrl, Instant.now())
} catch (e: LocalRpException.Protocol) {
    // e.kind: ProtocolErrorKind -- signature/timestamp/nonce/audience/... failure
} catch (e: LocalRpException.ClaimVerification) {
    // e.kind: ClaimErrorKind
} catch (e: LocalRpException.Revocation) {
    // sibling-signed revocation certificate did not meet quorum
} catch (e: LocalRpException.Server) {
    // e.status: the peer's non-Ok RPC transport status
} catch (e: LocalRpException.Network) {
    // e.kind: NetworkErrorKind -- DNS/transport/TLS/channel-binding/protocol-framing/no-trusted-keys
} catch (e: LocalRpException.InvalidInput) {
    // a field the caller supplied was structurally invalid
}
```

As required by AGENTS.md ("Never log sensitive information"), no exception
message ever carries key material, nonces, tokens, tickets, or claim values --
only field names, algorithm ids, key ids, and domain names.

## App responsibilities

SDKs must not own application storage, sessions, database writes, or local
user authorization (design doc). Concretely:

- **Key material**: persist the bytes from `LocalRpIdentity.toBytes()` with
  ordinary application-secret care (same tier as a database credential or API
  key) -- see `LocalRpIdentity`'s class docs.
- **`PendingLogin`**: persist it (e.g. in a server-side session tied to the
  browser) between `beginLocalLogin` and `completeLocalLogin`, and discard it
  after one completion attempt. This SDK owns no storage and cannot enforce
  single-use itself.
- **Sessions, local user records, authorization**: entirely the app's. This
  SDK returns verified protocol facts; it never creates a session or writes
  to an app database.
- **The `protocol` sub-package**: almost no application needs it. It exists
  so this SDK's own conformance/interop tests don't have to reach past this
  package's boundary; the only realistic app-level use is pre-fetching/
  caching domain keys and revocations outside the `completeLocalLogin` call
  (e.g. `protocol.DnsRecords`), which remains an advanced, opt-in path.

## Security notes

- Revoking this local RP identity at the IDP kills future logins *and* any
  outstanding claim tickets immediately (redemption re-checks approval status
  every time) -- but it does **not** reach into sessions the app already
  minted from a prior successful login. Session lifecycle is the app's to
  manage.
- Key rotation is not a continuity operation: generating a new identity means
  a new fingerprint and re-approval at every LinkKeys domain. There is no
  "same app, new key" story in this protocol version. The re-key on upgrade
  is also a new identity.
- Domain keys and revocations fetched over the network are only ever trusted
  after DNS `fp=` pinning and the channel binding (inside the Java SDK's
  `rpc.RpcClient`/`rpc.ChannelBinding`/`dns.Dns`) -- an unpinned or
  unauthenticated key can never reach the verification chain. This Kotlin
  project does not re-implement that logic; it delegates to it (see
  "Architecture decision" above).
- The default `Transport` (`stdTransport()` / `defaultTransport()`) is
  **permissive** by address policy (dials private/loopback/LAN addresses) by
  design -- that is the entire point of this mode. `AddressPolicy.PUBLIC_ONLY`
  (re-exported as `PUBLIC_ONLY` in this package) is available as an opt-in
  for integrators who want a stricter posture.
- The default `DnsResolver` (`systemDnsResolver()` / `defaultDnsResolver()`)
  uses the OS-configured system resolver by default; LAN resolver spoofing is
  an accepted, documented tradeoff for this mode (design doc, "Decided").
  Inject a hardened `DnsResolver` (a Kotlin lambda SAM-converts to the
  underlying Java functional interface) if your deployment needs more.
- The browser host that `beginLocalLogin` discovers from `_linkkeys_apis` is
  a service location only. It carries no authority. The SDK binds
  verification to the identity domain in `PendingLogin`, never to the
  discovered host.
- `LocalRpException` messages never carry key material, nonces, tokens,
  tickets, or claim values (see "Error handling" above).
- Wire rules (`docs/UPGRADING.md`, "Wire format: timestamps and enums"): a
  CSIL `timestamp` is CBOR tag 0 that holds RFC 3339 text in UTC, and this
  package gives it to you as an `Instant`. Key algorithm, key usage, and AEAD
  suite are unsigned integers on the wire (`ed25519` = 1, `x25519` = 2,
  `ml_dsa_65` = 3, `x_wing` = 4, `sign` = 1, `encrypt` = 2,
  `aes-256-gcm` = 1, `chacha20-poly1305` = 2). Ed25519 domain keys verify
  only before `protocol.Crypto.CLASSICAL_SUNSET` (2027-01-21T00:00:00Z). This package
  keeps the text labels. A signed claim, key revocation, or key vouch holds
  each time as whole Unix seconds. A time with a fraction of a second fails
  verification, so `RevocationCertificate.revokedAt` and the claim times are
  `Instant`s and the SDK does not round them.

## Android

Out of scope for this project, per the design doc's language matrix row for
Kotlin/JVM: "Android provider availability needs separate verification."
This SDK targets JDK 17's `SunEC`/`SunJCE` providers and BouncyCastle (via
the Java SDK it depends on); Android's own crypto provider stack
(Conscrypt/BoringSSL, a different minimum API level per Android version, a
platform-bundled BouncyCastle that can conflict) has not been verified and would need its own
investigation before this SDK could be recommended on Android. Do not assume
this project works unmodified in an Android build.

## Running tests

```sh
source "${CATALYST_TOOLS:-$HOME/.local/catalyst-tools}/env.sh"
cd sdks/local-rp/kotlin
gradle test
```

This exercises, through this package's own public API only:

- all four `envelopes.json` positive cases and all twenty negative cases
- both `callback_box.json` suite positive cases (with the X-Wing shared
  secret) and all seventeen negative cases
- every `channel_binding.json` case: the bind request and response bytes, both
  payloads, the good proof, and the relayed-session, wrong-role,
  fingerprint-not-pinned, wrong-domain and confirmed-client-domain negatives
- every `dns.json` valid/invalid TXT-record case for both record types
- both `expirations.json` sections (`check_expirations`' eleven threshold
  cases via a real generated identity, and `check_timestamps`' four
  skew-boundary cases)
- both `keys.json` fingerprint checks, the ML-DSA-65 seed-to-public-key
  derivation and the X-Wing seed-to-public-key derivation
- all nine `revocations.json` certificate cases plus its application case
  (a revocation certificate must be *applied* to the fetched key set, not
  merely verified)
- the single `tickets.json` hash-pair case (times however many fixture
  tickets are present)
- both `url_params.json` round-trip cases and both negative cases
- an end-to-end fake-IDP flow test (`FlowTest`) covering the happy path
  (form POST callback, and the old GET callback), the rejection scenarios
  (wrong audience, wrong issuer, nonce mismatch, expired payload, revoked
  signing key, tampered claim signature, hostile redemption responses), and
  the channel-binding failures (key not in the DNS set, relayed exporter,
  wrong role, wrong domain, confirmed client domain, bind error status). Each
  binding failure also checks that the fake IDP got no request.
- `Begin`/`Identity` surface-level unit tests, with the form POST page and the
  re-key of a classical identity
- browser endpoint discovery in `beginLocalLogin` with a fake `DnsResolver`
  (`BrowserTest`): discovered host, path prefix, tcp-only and DNS-error
  fallback, invalid-record skipping, first-valid-record selection,
  `signed_request` round-trip, identity-domain retention

Nothing outside `sdks/local-rp/kotlin/` is modified by this project; the
dependency on `../java` (via `settings.gradle`'s `includeBuild`) is read-only.
