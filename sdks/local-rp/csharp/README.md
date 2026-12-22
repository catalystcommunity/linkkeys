# linkkeys-local-rp (C#/.NET)

This is the C#/.NET SDK for the DNS-less local RP identity mode of LinkKeys. Read
`dns-less-local-rp-design.md` at the repo root first. This package implements the "SDK
API Shape" section of that document. It uses the same wire construction as the Rust
reference (`crates/liblinkkeys`).

Use this mode when a local app (a LAN jukebox, a desktop tool, a self-hosted service
with no public DNS) must log users in with LinkKeys, but cannot operate a DNS-pinned
relying party. The identity of the app is the fingerprint of a local ML-DSA-65 signing
key, not a domain.

## Algorithms

- Signatures: ML-DSA-65 (FIPS 204, pure mode, empty context). The SDK signs in hedged
  (randomized) mode. A public key is 1952 bytes. A signature is 3309 bytes.
- Encryption: the X-Wing hybrid KEM (ML-KEM-768 + X25519,
  draft-connolly-cfrg-xwing-kem-06). A public key is 1216 bytes. A ciphertext is 1120
  bytes.
- Each private key is a 32-byte seed.
- AEAD: AES-256-GCM (mandatory) and ChaCha20-Poly1305 (optional).
- Domain keys: the SDK verifies ML-DSA-65 domain signatures. It verifies Ed25519 domain
  signatures only before 2027-01-21T00:00:00Z (`Crypto.ClassicalSunsetUnix`), the same
  as liblinkkeys. After that instant it refuses them.

The SDK makes no Ed25519 or X25519 keys.

## Requirements

- The .NET 8 SDK from the shared `catalyst-tools` bundle:

  ```sh
  source "${CATALYST_TOOLS:-$HOME/.local/catalyst-tools}/env.sh"
  cd sdks/local-rp/csharp
  dotnet test
  ```

- One runtime NuGet dependency: `BouncyCastle.Cryptography`, pinned to `[2.7.0]`. See
  "Dependency justifications".
- The `openssl` CLI on `PATH`, for one test only (`ExporterMatchesOpenSslWithNoContext`).
  It is not a runtime dependency.

## Quickstart

```csharp
using LinkKeys.LocalRp;

// At startup: load the identity file, or make one. A classical identity of an older
// SDK is replaced by a new PQ identity (see "Re-key on upgrade").
var loaded = Identity.LoadOrCreateIdentityFile(
    "/var/lib/jukebox/linkkeys-identity.bin",
    new Identity.GenerateLocalRpIdentityConfig("My LAN Jukebox", DateTimeOffset.UtcNow));
var identity = loaded.Identity;

// For each login:
var begun = Begin.BeginLocalLogin(new Begin.BeginLocalLoginConfig(
    identity, "https://jukebox.lan:8443/auth/callback", "alice@example.com", DateTimeOffset.UtcNow));
// Keep begun.Pending (for example, in a server-side session). Then send the browser
// the auto-submit page. It posts the signed request to the IDP.
string html = begun.Redirect.Form.AutoSubmitHtml();

// On the callback: the IDP posts the browser to the callback URL with the form
// field encrypted_token.
var callback = Complete.ReadCallback(request.Method, requestUrl, request.ContentType, requestBody);
var verified = Complete.CompleteLocalLogin(new Complete.CompleteLocalLoginConfig(
    identity, begun.Pending, callback.EncryptedToken, callback.ArrivedUrl, DateTimeOffset.UtcNow));
// verified has the user id and domain, the claims, the domain keys, the local RP
// fingerprint and the expirations. Sessions, local user records and authorization
// are the work of the app.
```

## Browser flows (form POST)

A signed request with ML-DSA-65 signatures is about 13 KB. That is too large for a URL
in many browsers and proxies. Thus the browser flows use form POSTs.

- **Begin.** `Begin.BeginLocalLogin` returns `Redirect.Form`, a `Browser.BrowserForm`.
  `Form.Action` is `https://<browser base>/auth/local-rp`. `Form.Fields` has
  `signed_request` and, when the user typed `name@domain`, `username`. The body type is
  `application/x-www-form-urlencoded`. `Form.AutoSubmitHtml()` gives a complete page
  that posts the form when it loads. Without JavaScript, the user clicks the Continue
  button. The page escapes every value. `Redirect.RedirectUrl` is the same request as a
  GET URL. The IDP still accepts GET. Use it only when the path to the IDP accepts long
  URLs.
- **Act-as.** `ActAs.BeginActAs` returns `Form` (route `/auth/act-as`) and `RedirectUrl`
  in the same way.
- **Callback.** The IDP sends the browser with `POST` to `callback_url` exactly as
  signed, with the form field `encrypted_token`. Give the request to
  `Complete.ReadCallback(method, url, contentType, body)`. It returns the token and the
  arrived URL for `CompleteLocalLogin`. For one release, `ReadCallback` also accepts the
  old `GET ...?encrypted_token=` form. The field must occur one time.
- **Cookies.** The callback POST is a cross-site top-level navigation. Browsers do not
  send `SameSite=Lax` or `SameSite=Strict` cookies with it. If a cookie keys the stored
  `PendingLogin`, set it with `Complete.PendingLoginCookieAttributes`
  (`Path=/; Secure; HttpOnly; SameSite=None`). You can also keep the pending state
  without a cookie.
- The act-as callback does not change. It is a GET with `?act_as_grant_id=&nonce=`.

## Browser endpoint discovery

`Begin.BeginLocalLogin` does one DNS TXT lookup. It reads
`_linkkeys_apis.<identity domain>` and selects the first valid LinkKeys v1 record that
has an `https=` endpoint. It builds the form action and the GET URL from that endpoint
and the route. A path prefix in `https=` stays in the URL.

The identity domain is a trust domain. It is not always the host that serves the
browser routes. `docs/spec/trust-and-anchors.md` defines `https=` as the
browser-facing endpoint.

The fallback rule: when the lookup fails, when no valid record has `https=`, or when
the base is not a valid `https://host[:port][/path]` URL, the SDK uses
`https://<identity domain>`. The SDK never selects a non-HTTPS scheme.

`Begin.PendingLogin.UserDomain` always holds the identity domain, never the discovered
host. `Complete.CompleteLocalLogin` binds verification to that identity domain.

Inject a resolver through the `Dns` parameter. Leave it `null` to use
`LinkKeysLocalRp.DefaultDnsResolver()`. Unit tests must inject a resolver, because the
default does a live DNS request.

The `Browser` class has the building blocks for other application code:

- `Browser.ResolveBrowserBase(dns, identityDomain)` returns the browser base URL, or
  throws `SdkException` (kind `Dns`).
- `Browser.BuildBrowserForm(base, route, signedRequest, username)` builds the form POST.
- `Browser.BuildBrowserEndpoint(base, route, signedRequest)` builds the GET URL.

## TCP channel binding

The SDK talks to the IDP over TCP CSIL-RPC (domain keys, revocations, claim-ticket
redemption, act-as refresh). `Rpc/BoundConnection.cs` makes each connection:

1. It does a TLS 1.3 handshake. It offers X25519MLKEM768 first, then X25519.
2. The server certificate is a throwaway self-signed certificate. The SDK accepts any
   certificate. The TLS library still verifies the handshake signature
   (CertificateVerify) with the key of the certificate. The SDK does not pin the
   certificate.
3. It reads 32 bytes of TLS exporter output with the label `EXPORTER-linkkeys-binding`
   and no context.
4. Its first frame is `Handshake/bind` with `ChannelBindRequest{client_proof: null}`.
   An SDK speaks for no domain.
5. It verifies the `server_proof` of the reply: the role is `server`, the domain is the
   domain that the SDK wants, the SHA-256 fingerprint of the public key is in the DNS
   `fp=` set of that domain, the algorithm is a signing algorithm, and the signature
   verifies over `CBOR(["linkkeys-tls-binding-v1alpha", domain, 1, exporter])`.
   `client_domain` must be absent. A non-zero reply status is an error.
6. Only then does it send the request on the same stream. On any failure, it closes the
   connection and sends nothing.

A man in the middle has two TLS sessions with two different exporter values. It cannot
relay a proof from one session to the other.

## Re-key on upgrade (D14)

An identity that an older SDK stored has classical keys (Ed25519 signing, X25519
encryption) in an `LKI1` bundle. LinkKeys refuses those keys. This SDK stores `LKI2`
bundles with ML-DSA-65 and X-Wing seeds.

- `Identity.LocalRpIdentityFromBytes` refuses an `LKI1` bundle with `SdkException`
  kind `ClassicalIdentity`.
- `Identity.LoadOrUpgradeLocalRpIdentity(bytes, config)` makes a new PQ identity for
  an `LKI1` bundle. It returns `Rekeyed = true` and the old fingerprint in
  `PreviousFingerprint`. Save the new bundle before you delete the old bundle.
- `Identity.LoadOrCreateIdentityFile(path, config)` does all of this for a file. It
  writes the new bundle to a temporary file in the same directory, flushes it to disk,
  and then moves it over the old file in one atomic rename. Thus the old file stays
  until the new file is saved. On Unix the file mode is owner read and write only.
- A bundle that is not valid and not `LKI1` causes an error. The SDK does not replace
  it.

After a re-key, the app has a new fingerprint. The operator of each LinkKeys domain
must approve the new descriptor again. Tell the operator the old fingerprint, so that
the operator can revoke it.

## Act-as grants

An act-as grant lets this local RP act as a user at an enrolled application. The local
RP is the grantee. The application is the audience. The home domain of the user signs
the grant. The protocol is in `docs/spec/reserved/act-as-grants.md`. That specification
is Reserved, so this API can change.

A local RP can be a grantee only after its home domain approved it. The home domain
policy for local RPs must also not be `disabled`. A local RP cannot be an audience,
because a peer cannot find its keys through DNS.

The `ActAs` class has four steps:

1. Get a signed scope set (the CBOR of `SignedActAsScopeSet`) from the audience. Then
   call `ActAs.BeginActAs`. It signs an `ActAsGrantRequest` with the descriptor signing
   key. It returns the form POST, the GET URL and a `PendingActAs`. The request window
   is 300 seconds by default. The maximum is 900 seconds.
2. Keep the `PendingActAs`. Use it one time only. When the browser comes back to your
   callback, call `ActAs.CompleteActAsCallback(pending, arrivedUrl)`. It compares the
   `nonce` parameter with the pending nonce in constant time and returns the
   `act_as_grant_id`.
3. Call `ActAs.RefreshActAsGrant` with the grant id and `pending.UserDomain`. It sends
   a signed `ActAsRefreshRequest` to `ActAs/refresh-grant` on a bound TCP connection.
   Call it again when less than half of the grant life remains.
   `ActAs.DecodeGrantUnverified` reads `ExpiresAt` from the grant. It does not verify
   the grant.
4. For each call to the audience, call `ActAs.Present` and send the bytes from
   `ActAs.EncodeCredential` to the audience.

The tests check the signed bytes against the `local_rp_grantee` case of
`sdks/regular-rp/conformance/act_as_grantee_signing.json`.

## Project layout

```text
src/LinkKeys.LocalRp/
  Crypto/      ML-DSA-65, X-Wing, Ed25519 verification (BouncyCastle) + BCL AEAD, HKDF,
               SHA-256, CSPRNG
  Dns/         Hand-written DNS TXT client (_linkkeys / _linkkeys_apis), key pinning and vouching
  Rpc/         CSIL-RPC envelope, channel binding, TLS 1.3 client (BoundConnection), TCP seam
  Wire/        Hand-written CBOR codec and wire types
  LocalRp.cs         Pure protocol helpers: envelopes, callback box, checks
  Claims.cs          Claim signature verification (and a sign helper for test fixtures)
  Revocation.cs      Sibling-signed key revocation certificate verification
  Identity.cs        GenerateLocalRpIdentity, byte storage, re-key on upgrade
  Begin.cs           BeginLocalLogin
  Browser.cs         https= discovery, form POST and GET URL builders
  ActAs.cs           Act-as grants, grantee side
  Complete.cs        ReadCallback and CompleteLocalLogin (the full verification chain)
  LinkKeysLocalRp.cs Facade: default seams, CheckExpirations
  UrlEncoding.cs     base64url-unpadded helpers
  *Error.cs, SdkException.cs   Typed errors
tests/LinkKeys.LocalRp.Tests/
  TestUtil/          Fixture loader, fake IDP (in-process BouncyCastle TLS 1.3 server)
  *ConformanceTests.cs   One test class for each sdks/local-rp/conformance/*.json file
  ChannelBindingTests.cs channel_binding.json, bound connections, exporter interop
  PqKnownAnswerTests.cs  NIST ACVP ML-DSA-65 and X-Wing draft vectors
  FlowTests.cs       End-to-end tests against the fake IDP
  CallbackInputTests.cs, BeginTests.cs, IdentityTests.cs, BrowserTests.cs, ActAsTests.cs
```

## Dependency justifications

`AGENTS.md` says that every dependency is a liability. This SDK has one runtime
dependency.

- **`BouncyCastle.Cryptography` `[2.7.0]`** (decision D11). .NET 8 has no ML-DSA,
  ML-KEM, X25519 or Ed25519. Its `SslStream` has no TLS exporter API and no
  X25519MLKEM768. BouncyCastle supplies all of these in one maintained package:
  ML-DSA-65 (FIPS 204), ML-KEM-768 (FIPS 203), X25519, Ed25519 verification, and a
  TLS 1.3 client with `ExportKeyingMaterial`. .NET 10 adds ML-DSA and ML-KEM, but not
  X-Wing or a TLS exporter, and the toolchain is .NET 8. The version is pinned to an
  exact value.
- **X-Wing is built in this SDK** (`Crypto/Crypto.cs`) from ML-KEM-768, X25519,
  SHAKE256 and SHA3-256, exactly as draft-06 specifies, because BouncyCastle has no
  X-Wing. `PqKnownAnswerTests` proves it with the draft vectors.
- **BCL `AesGcm`, `ChaCha20Poly1305`, `HKDF`, `SHA256`, `RandomNumberGenerator`.**
  `ChaCha20Poly1305.IsSupported` is checked at runtime. When a runtime does not
  support it, the SDK throws a `CryptoException` that names the suite.
- **DNS TXT: a hand-written UDP/TCP client, not a package.** The BCL has no TXT lookup.
  `Dns/SystemDnsResolver.cs` supports EDNS0 and falls back to TCP on a truncated reply.
- **Tests:** xUnit, and `System.Text.Json` from the shared framework.

## Hand-written codec (no csilgen C# target)

No csilgen generator targets C# (see
`~/repos/catalystcommunity/csilgen/docs/csilgen-requests/csharp-target-does-not-exist.md`).
The `Wire` types and the CSIL-RPC envelope are hand-written. The CBOR encoder sorts map
entries in RFC 8949 canonical order. The conformance vectors check every wire type byte
for byte.

- **Timestamps** are CBOR tag 0 with RFC 3339 text in UTC.
- **Closed vocabularies** are numbers on the wire: `KeyAlgorithm` (`ed25519` = 1,
  `x25519` = 2, `ml_dsa_65` = 3, `x_wing` = 4), `KeyUsage`, `AeadSuite`
  (`aes-256-gcm` = 1, `chacha20-poly1305` = 2), `ChannelBindingRole` (`server` = 1,
  `client` = 2). The wire types keep the text label. The decoder refuses an unknown
  number.
- **Signed tuples** (claims, key revocations, key vouches) sign their times as whole
  Unix seconds. A time with a fraction of a second cannot be signed.
- **Callback box.** The header has `kem` (`x_wing`) and the 1120-byte `kem_ciphertext`.
  The KDF context is `tag || suite_id || kem_id || kem_ciphertext || recipient_public`.
  The AAD is that context followed by the exact header bytes.

## App responsibilities

The SDK does not own application storage, sessions, database writes, or local user
authorization.

- **Key material.** Keep the identity bundle with the same care as a database
  credential or an API key.
- **`Begin.PendingLogin`.** Keep it between `BeginLocalLogin` and
  `CompleteLocalLogin`. Discard it after one completion attempt.
- **Sessions, local user records, authorization.** These are the work of the app.

## Security notes

- When the IDP revokes this local RP identity, future logins and open claim tickets
  stop. Sessions that the app already made do not stop.
- A new identity has a new fingerprint. Each LinkKeys domain must approve it again.
- The SDK trusts domain keys and revocations only after it checks them against the DNS
  `fp=` set (`Rpc/RpcClient.cs`, `Dns/Dns.cs`).
- The SDK sends a TCP request only after the channel binding proof of the server
  verifies (`Rpc/BoundConnection.cs`). The TLS certificate carries no trust.
- The default DNS resolver reads `/etc/resolv.conf`. LAN resolver spoofing is an
  accepted risk of this mode. Inject a hardened `IDnsResolver` if you need more.
- The default `ITransport` dials private and loopback addresses. That is the purpose of
  this mode. `AddressPolicy.PublicOnly` is an option for a stricter policy.
- The discovered browser host is a service location only. It has no authority.
- No exception of this SDK carries key material, nonces, tokens, tickets, or claim
  values in its message.

## Running tests

```sh
./tools.sh test-local-rp-csharp
```
