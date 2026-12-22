# linkkeys_local_rp (Dart)

Dart SDK for the DNS-less local RP identity mode of LinkKeys. Read
`dns-less-local-rp-design.md` at the repository root first. This package
implements its "SDK API Shape" section in Dart. It uses the same wire
construction as the Rust, Go, TypeScript, and Java SDKs. The tests verify
each wire statement in this README against the shared
`sdks/local-rp/conformance/` vectors.

This mode lets a locally installed app (a LAN jukebox, a desktop tool, a
self-hosted service with no public DNS) use LinkKeys for login. The app does
not operate its own DNS-pinned relying party. The identity of the app is
the fingerprint of a locally generated ML-DSA-65 signing key (as with an
SSH host key), not a domain.

## Algorithms

| Use | Algorithm | Sizes |
|---|---|---|
| Signatures (descriptor, requests, act-as messages) | ML-DSA-65 (FIPS 204), hedged | public key 1952 B, signature 3309 B, private key = 32-byte seed |
| Callback box key encapsulation | X-Wing (ML-KEM-768 + X25519) | public key 1216 B, ciphertext 1120 B, private key = 32-byte seed |
| Callback box encryption | AES-256-GCM or ChaCha20-Poly1305 | |
| TLS to LinkKeys servers | TLS 1.3, groups `X25519MLKEM768` then `X25519` | |

The descriptor names its algorithms: `signing_algorithm` = `ml_dsa_65` (3)
and `encryption_algorithm` = `x_wing` (4). The SDK refuses a descriptor
with other values.

The verifiers accept hedged and deterministic ML-DSA-65 signatures. The
conformance vectors use deterministic signatures, so the tests also sign
deterministically and compare the bytes.

Ed25519 is accepted only for domain signatures (domain keys, claims,
callback payloads, revocations, vouches), as liblinkkeys accepts them, and
only before `classicalSunsetUnix` (1800489600, 2027-01-21T00:00:00Z). After
that time a domain signature must be ML-DSA-65.

## Requirements

- Dart SDK `^3.7.0`, from the shared `catalyst-tools` bundle.
- OpenSSL 3.5 or later on the host (`libcrypto` and `libssl`). The SDK
  calls it through `dart:ffi`. It tries `libcrypto.so.4`/`libssl.so.4`,
  then `.so.3`, then the unversioned names (and the `.dylib` names on
  macOS). Set `LINKKEYS_LIBCRYPTO` and `LINKKEYS_LIBSSL` to use other
  paths. If the libraries are missing or older than 3.5, each crypto call
  throws `OpenSslUnavailable`.
- The `openssl` command on `PATH`, for the tests only. The test server
  makes throwaway TLS certificates with it.
- One runtime package: `ffi` (pinned to an exact version).

Why OpenSSL: no maintained pure-Dart ML-DSA, ML-KEM, or TLS 1.3 exporter
exists, and `dart:io`'s TLS (BoringSSL) cannot export keying material or
offer `X25519MLKEM768`. OpenSSL 3.5 has all of them and is a common,
audited system library. The FFI files are small and are in
`lib/src/ossl/`.

```sh
source "${CATALYST_TOOLS:-$HOME/.local/catalyst-tools}/env.sh"
cd sdks/local-rp/dart
dart pub get
dart test
```

## Quickstart

```dart
import 'dart:io';

import 'package:linkkeys_local_rp/linkkeys_local_rp.dart';

// At each start. This makes the identity on the first start, loads it
// after that, and replaces a classical identity of an older release
// (see "Upgrade from a classical identity").
Future<LocalRpKeyMaterial> loadIdentity() async {
  final file = await loadOrCreateLocalRpIdentityFile(
    '/var/lib/jukebox/linkkeys-identity.bin',
    GenerateLocalRpIdentityConfig(
      appName: 'My LAN Jukebox',
      now: DateTime.now().toUtc(),
    ),
  );
  return file.identity;
}

// For each login attempt. Keep the returned PendingLogin (for example in a
// server-side session), then serve the page: it sends the browser to the
// IDP with a form POST.
Future<PendingLogin> startLogin(
  LocalRpKeyMaterial identity,
  HttpRequest request,
) async {
  final begun = await beginLocalLogin(BeginLocalLoginConfig(
    keyMaterial: identity,
    callbackUrl: 'http://jukebox.lan:8080/auth/callback',
    userDomain: 'alice@example.com',
    now: DateTime.now().toUtc(),
  ));
  request.response
    ..headers.contentType = ContentType.html
    ..headers.set(HttpHeaders.cacheControlHeader, 'no-store')
    ..write(renderAutoSubmitPage(begun.form));
  await request.response.close();
  return begun.pending;
}

// In the HTTP handler of the callback URL.
Future<VerifiedLocalLogin?> finishLogin(
  LocalRpKeyMaterial identity,
  PendingLogin pending,
  HttpRequest request,
) async {
  final cb = await readCallbackRequest(request);
  if (cb == null) return null;
  // The result has the user id and domain, the claims, the domain keys
  // used, the local RP fingerprint, and the expirations. Sessions, local
  // user records, and authorization are the responsibility of the app.
  return completeLocalLogin(CompleteLocalLoginConfig(
    keyMaterial: identity,
    pending: pending,
    encryptedToken: cb.encryptedToken,
    arrivedUrl: cb.arrivedUrl,
    now: DateTime.now().toUtc(),
  ));
}
```

The default claim set of `beginLocalLogin` is the claim set of the design
document: requested `display_name`, `email`, `handle`; required `handle`.
Set `requestedClaims` and `requiredClaims` on `BeginLocalLoginConfig` to
change it.

## Browser steps: form POST

A signed request with an ML-DSA-65 signature is 5 KB to 13 KB. This is too
long for a URL in some browsers and proxies. Thus the browser steps use
form POSTs:

1. **To the IDP.** `beginLocalLogin` returns `form`, a `BrowserForm` with
   the `action` URL (`https://<browser base>/auth/local-rp`) and the fields
   `signed_request` and, when the user gave a name, `username`.
   `renderAutoSubmitPage(form)` makes an HTML page that posts the form at
   once. The page has a "Continue" button for browsers without scripts.
   Serve it with `Content-Type: text/html; charset=utf-8` and
   `Cache-Control: no-store`. If your Content-Security-Policy blocks inline
   scripts, give `scriptNonce`, allow the script by hash, or let the user
   push the button. `begun.redirect.redirectUrl` is the GET form of the
   same request. Use it only if you know that the URL is short enough.
2. **Back to the app.** The IDP sends the browser to the callback URL with
   a form POST that has one field, `encrypted_token`.
   `readCallbackRequest(request)` reads it from a `dart:io` `HttpRequest`
   (at most `maxCallbackBodyBytes`, 64 KiB). It also reads a GET with
   `?encrypted_token=`, which IDPs of the previous release send. This GET
   support stays for one release. `encryptedTokenFromForm(body)` reads the
   field from a body that you read yourself.

The callback POST is a cross-site top-level navigation. The browser does
not send a `SameSite=Lax` or `SameSite=Strict` cookie with it. If the app
finds the `PendingLogin` by a cookie, set that cookie with
`SameSite=None; Secure` (and `HttpOnly`). Another possibility is to keep
the pending state on the server under a key that does not come from a
cookie.

## Browser endpoint discovery

`beginLocalLogin` does one DNS TXT lookup. It reads
`_linkkeys_apis.<identity domain>` and uses the `https=` value as the
browser-facing base URL (`docs/spec/trust-and-anchors.md`). The identity
domain is a trust domain. It is not always the host that serves the login
routes.

The rules are:

- The first valid `v=lk1` record with an `https=` value wins.
- A base is valid only when it uses `https`, has a host, and has no
  userinfo, query, or fragment. A path prefix is allowed and is kept:
  `https=login.example.com/linkkeys` gives the form action
  `https://login.example.com/linkkeys/auth/local-rp`.
- If the lookup fails, if no record has a valid `https=` value, or if the
  base is invalid, the SDK uses `https://<identity domain>`.
- `PendingLogin.userDomain` is always the identity domain. It is never the
  discovered host. Verification binds to the identity domain.

Inject a resolver with `BeginLocalLoginConfig.dns`. The default is
`defaultDnsResolver()` (the hand-rolled `SystemDnsResolver`). Any
`DnsResolver` works, so tests can supply canned answers:

```dart
class CannedDns implements DnsResolver {
  @override
  Future<List<String>> txtLookup(String name) async {
    if (name == '_linkkeys_apis.example.com') {
      return ['v=lk1 https=login.example.com/linkkeys'];
    }
    throw SdkException(SdkExceptionKind.dns, 'no record for $name');
  }
}

final begun = await beginLocalLogin(BeginLocalLoginConfig(
  keyMaterial: reloaded,
  callbackUrl: 'http://jukebox.lan:8080/auth/callback',
  userDomain: 'alice@example.com',
  now: DateTime.now().toUtc(),
  dns: CannedDns(),
));
```

Send `begun.form` as returned. Do not parse or change it.

The helpers are public: `resolveBrowserBase`, `resolveBrowserForm`,
`buildBrowserForm`, `buildBrowserEndpoint`, `renderAutoSubmitPage`,
`browserRouteLocalRp`, and `browserRouteAuthorize` (`lib/src/browser.dart`).
Regular-RP application code can use them for `/auth/authorize` with the
same discovery (see `example.md`).

## Connections to LinkKeys servers

The SDK calls `DomainKeys/get-domain-keys`, `DomainKeys/get-revocations`,
`LocalRp/redeem-claim-ticket`, and `ActAs/refresh-grant` over TCP
CSIL-RPC. Each call uses a `BoundConnection`:

1. The SDK reads the `fp=` set (`_linkkeys.<domain>`) and the `tcp=`
   address (`_linkkeys_apis.<domain>`) from DNS. If the `fp=` set is
   empty, the SDK makes no connection.
2. It does a TLS 1.3 handshake through OpenSSL. TLS 1.2 is refused. The
   groups are `X25519MLKEM768`, then `X25519`. The SDK accepts any server
   certificate (there is no CA in this trust model), but OpenSSL verifies
   the handshake signature of that certificate.
3. It exports 32 bytes from the session: label
   `EXPORTER-linkkeys-binding`, no context.
4. The first frame is `Handshake/bind` with
   `ChannelBindRequest{client_proof: null}`.
5. It verifies the `server_proof` of the reply: the role is server (1);
   the SHA-256 fingerprint of the proof key is in the DNS `fp=` set; the
   algorithm is accepted; the signature is correct over the CBOR array
   `["linkkeys-tls-binding-v1alpha", domain, 1, bstr(exporter)]`. The
   `client_domain` of the reply must be null.
6. If a step fails, the SDK closes the connection and sends nothing more.
   The error is an `SdkException` of kind `channelBinding` (or `tls` for a
   handshake failure).

Thus a relayed connection fails: a proof from another TLS session has
another exporter. A server without a key from the DNS set cannot make a
proof.

`BoundConnection` is public. `BoundConnection.send` sends a request with
an optional envelope `auth` value and returns the full `RpcReply`. An app
can use it to call its own RP server (see `example.md`).

The interop of this code with the Rust (rustls) server was tested with
`crates/linkkeys-rpc-client/examples/binding_interop_server.rs` and the
three TLS 1.3 cipher suites. Each run negotiated `X25519MLKEM768`.

## Upgrade from a classical identity (D14)

An identity file of an older release has Ed25519 and X25519 keys. LinkKeys
domains do not accept such a descriptor now. Call
`loadOrCreateLocalRpIdentityFile(path, config)` at each start. It does
these steps:

- No file: it makes an identity and saves it. The outcome is `created`.
- A current file: it loads it. The outcome is `loaded`.
- A classical file: it makes a new identity and writes it to `<path>.tmp`.
  It copies the old bytes to `<path>.classical`. Then it renames the new
  file to `path`. A complete identity file exists at each step, so a crash
  loses no key. The outcome is `rekeyed`, and `previousFingerprint` is the
  old fingerprint.

After a re-key, the fingerprint of the app is new. Each LinkKeys domain
sees a new local RP and its operator must approve it again
(`linkkeys local-rp approve <fingerprint>`). Tell the operator the old
fingerprint, so that they can revoke the old approval. Remove
`<path>.classical` when you do not need it.

`localRpIdentityFromBytes` refuses a classical bundle.
`isClassicalLocalRpIdentity(bytes)` tells you if bytes are a classical
bundle.

## Act-as grants

An act-as grant lets a user give this local RP (the grantee) permission to
act as the user at an enrolled application (the audience). See
`docs/spec/reserved/act-as-grants.md`. The feature is Reserved and can
change.

A local RP can be a grantee only. Its home domain must approve the local RP
first. The home domain refuses an act-as request from a local RP that it did
not approve. A local RP cannot be an audience, because a peer cannot find
its keys through DNS.

The descriptor signing key signs every grantee message. The grantee is
`GranteeRef(localRpDescriptorFingerprint: <fingerprint>)`.

1. Get the signed scope set from the audience. The audience protocol does
   this, not this SDK. Keep the CBOR bytes as you received them.
2. Call `beginActAs`. It signs an `ActAsGrantRequest` and returns `form`
   (a `BrowserForm` to `/auth/act-as`) and a `PendingActAs`. Keep the
   `PendingActAs`. Send the browser with `renderAutoSubmitPage(form)`. The
   host comes from `_linkkeys_apis` discovery, with the same fallback as
   `beginLocalLogin`. `redirectUrl` is the GET form of the same request.
3. The home domain sends the browser to your callback URL with
   `act_as_grant_id` and `nonce`. Call `completeActAsCallback` with the
   `PendingActAs` and the callback URL. It compares the nonce in constant
   time and returns the grant id. Use each `PendingActAs` one time only.
4. Call `refreshActAsGrant` with the home domain and the grant id. It calls
   `ActAs/refresh-grant` on a `BoundConnection` (see "Connections to
   LinkKeys servers"). It returns
   the `SignedActAsGrant` and `signed` (true when the home domain signed a
   new grant). Call it again when less than half of the grant life remains.
5. For each call to the audience, call `presentActAsGrant` with the grant,
   the audience `ApplicationRef`, the request digest, the time, and a fresh
   nonce. Send `bytes` (the CBOR `ActAsCredential`) with the call.

```dart
final begun = await beginActAs(BeginActAsConfig(
  keyMaterial: identity,
  userIdentity: 'alice@example.com',
  signedScopeSet: scopeSetBytesFromAudience,
  requestedLifetimeSeconds: 3600,
  callbackUrl: 'http://jukebox.lan:8080/act-as/callback',
  now: DateTime.now().toUtc(),
));
// Keep begun.pending. Serve renderAutoSubmitPage(begun.form).

final grantId = completeActAsCallback(begun.pending, arrivedCallbackUrl);
final refreshed = await refreshActAsGrant(RefreshActAsGrantConfig(
  keyMaterial: identity,
  userDomain: begun.pending.userDomain,
  grantId: grantId,
  now: DateTime.now().toUtc(),
));
final presented = await presentActAsGrant(
  grant: refreshed.grant,
  audience: audienceRef,
  requestDigest: digest,
  now: DateTime.now().toUtc(),
  nonce: freshNonce,
  keyMaterial: identity,
);
// Send presented.bytes to the audience.
```

The request window of `beginActAs` is 300 seconds by default. The maximum is
900 seconds. The pure helpers are on `ActAs` (`signGrantRequest`,
`signRefreshRequest`, `grantHash`, and the tags). The wire types and
`ActAsCodec` are in `lib/src/wire/act_as_wire.dart`.
`test/act_as_test.dart` checks the bytes against the `local_rp_grantee`
case of `sdks/regular-rp/conformance/act_as_grantee_signing.json`.

## DNS TXT lookup: hand-rolled, not a pub package

`dart:io` has **no DNS TXT lookup at all**
(`InternetAddress.lookup` only returns A/AAAA records), unlike Java (JNDI's
built-in DNS provider) or Node (`dns.resolveTxt`). The design doc allows
either a minimal hand-rolled UDP DNS TXT client or a pub package "IF it is
genuinely well-maintained." This SDK health-checked the plausible pub.dev
candidates and none passed:

| Package | Verdict |
|---|---|
| `dns_client` | Its listed GitHub repository **does not resolve at all** (404 from the GitHub API) -- a dead homepage link is disqualifying on its own for a security-relevant dependency. Version history is also a 5+ year silent gap (2021 to 2026) followed by a one-day release burst with nothing since. |
| `dnsolve` | Resolves via native FFI (`res_query`/platform resolver bindings), not a portable DNS client -- adds FFI surface for a need this SDK can meet in ~150 lines of pure Dart. |
| `basic_utils` | DNS lookup is one small corner of a large, general-purpose "kitchen sink" package. Pulling in the whole package for TXT lookups violates AGENTS.md's "every dependency is a liability." |
| `multicast_dns` | mDNS (`.local` LAN discovery), not unicast DNS -- wrong protocol. |

`lib/src/dns/system_dns_resolver.dart` therefore hand-rolls a minimal,
bounded-scope DNS TXT client: one question, UDP first with a TCP fallback
on a truncated response, nameservers read from `/etc/resolv.conf`. This
mirrors the same calculus Go/Rust/Java made for their own protocol-level
gaps in this SDK family (hand-writing CBOR before a generated client
exists; Java hand-rolling HKDF). The `DnsResolver` interface is injectable,
so an app that wants a hardened resolver (e.g. DNS-over-HTTPS) can supply
one instead -- per the design doc's "Decided" section, LAN resolver
spoofing against the default resolver is an accepted, documented tradeoff
for this mode.

## App responsibilities

This SDK does not own application storage, sessions, or authorization:

- **Key material**: keep the identity file with the same care as a
  database password or an API key. The private keys do not identify a
  user, but they control the local RP identity of the app. A person with
  them can sign login requests and redeem claim tickets as this app.
- **`PendingLogin`**: keep it between `beginLocalLogin` and
  `completeLocalLogin` (for example in a server-side session for the
  browser). Discard it after one completion attempt. This SDK has no
  storage, so it cannot make sure that each `PendingLogin` is used one
  time only. The app must prevent replay.
- **Cookies**: a cookie that finds the pending state must be
  `SameSite=None; Secure` (see "Browser steps: form POST").
- **Sessions, local user records, authorization**: these belong to the
  app. This SDK returns verified protocol facts (`VerifiedLocalLogin`). It
  does not make a session or write to an app database.
- **Sending the browser**: `beginLocalLogin` returns a form. It does not
  send the browser. The app serves the auto-submit page, or shows its own
  page with the same form.

## Security notes

- If an IDP revokes this local RP identity, future logins and all open
  claim tickets fail at once. Sessions that the app made from earlier
  logins are not changed.
- A new identity is not a continuation of the old one. It has a new
  fingerprint and must be approved again at each LinkKeys domain.
- The SDK trusts a domain key from the network only after the DNS `fp=`
  check (`lib/src/dns/dns.dart`, `trustKeys`). An encryption key must have
  a vouch from a trusted signing key.
- The SDK sends no request to a LinkKeys server before the channel
  binding proof verifies (see "Connections to LinkKeys servers").
- The default `Transport` (`StdTransport`) accepts loopback, private, and
  LAN addresses, because this mode is for such networks.
  `AddressPolicy.publicOnly` is available for a stricter policy.
- `beginLocalLogin` uses the `_linkkeys_apis` `https=` value only as the
  browser host. A false value can change only where the browser goes. It
  cannot change which domain keys verify the login, because
  `PendingLogin.userDomain` stays the identity domain.
- The default `DnsResolver` uses the nameservers in `/etc/resolv.conf`
  without DNSSEC or DoH. The design document accepts LAN resolver spoofing
  for this mode. Give a stronger `DnsResolver` if your deployment needs
  one.
- Each signature uses the envelope pattern with a context string that is
  specific to the structure.
- The callback box: X-Wing encapsulates to the descriptor encryption key.
  HKDF-SHA-256 makes the AEAD key from the shared secret with the context
  `tag || suite id || "x_wing" || kem_ciphertext || recipient public key`.
  The AAD is that context followed by the header bytes. The header has
  `fingerprint, nonce, state, suite, kem, kem_ciphertext, aead_nonce,
  issued_at, expires_at`. The SDK refuses a suite that the descriptor does
  not list, a KEM other than X-Wing, and wrong lengths, before it
  decapsulates.
- Wire types follow the CSIL rules. A `timestamp` is CBOR tag 0 around
  RFC 3339 text in UTC. A closed vocabulary is a CBOR unsigned integer:
  `KeyAlgorithm` (ed25519=1, x25519=2, ml_dsa_65=3, x_wing=4), `KeyUsage`
  (sign=1, encrypt=2, agree=3), `AeadSuite` (aes-256-gcm=1,
  chacha20-poly1305=2). The decoder refuses a number that is not in the
  registry.
- A signed tuple payload (claim, key revocation, key vouch) has each
  timestamp as whole Unix seconds. A signed timestamp with a fraction of a
  second fails verification.
- The SDK accepts at most 8 claim-signer domains in a callback
  (`maxClaimSignerDomains`). This limits the DNS and TCP calls that a bad
  home IDP can cause.
- The exception messages of this SDK (`lib/src/errors.dart`) contain no
  key material, nonces, tokens, tickets, or claim values. They contain only
  field names, algorithm ids, key ids, and domain names.

## Test command

From the repository root:

```sh
./tools.sh test-local-rp-dart
```

This runs `dart pub get`, `dart analyze`, and `dart test` in this
directory. `dart analyze` must show no issues (strict-casts and
strict-inference are on). The tests include:

- Each `sdks/local-rp/conformance/*.json` vector file, positive and
  negative cases, and `channel_binding.json`.
- The `local_rp_grantee` case of
  `sdks/regular-rp/conformance/act_as_grantee_signing.json`.
- Known-answer tests for ML-DSA-65 (NIST ACVP), X-Wing (draft test
  vectors), HKDF, and the AEADs (`test/crypto/`).
- Channel binding over a real in-process TLS 1.3 server
  (`test/testutil/fake_server.dart`): a good proof, a relayed proof, a
  client-role proof, a key outside the DNS set, a bad signature, a
  `client_domain` in the reply, and no fingerprints. In each negative case
  the test makes sure that no request arrives.
- The full login (`test/flow_test.dart`) against the fake server, with a
  POST callback and a GET callback, and a domain that still signs with
  Ed25519.
- The callback reader, the form POST page, and the re-key of a classical
  identity file.

## Package layout

```
lib/
  linkkeys_local_rp.dart      # public API
  src/
    identity.dart             # identity generation, bytes, file + re-key
    begin.dart                # beginLocalLogin
    act_as.dart               # act-as grants, grantee side
    browser.dart              # _linkkeys_apis discovery, BrowserForm, auto-submit page
    complete.dart             # completeLocalLogin, callback reader
    local_rp.dart             # envelope sign/verify, callback box, expiry
    claims.dart               # claim signature verification
    revocation.dart           # sibling-signed revocation certificates
    encoding.dart             # base64url URL-param helpers
    errors.dart               # SdkException, LocalRpError, ClaimError, ...
    rfc3339.dart              # timestamp helpers
    wire/                     # hand-written CBOR codec + CSIL types
    crypto/                   # crypto API, X-Wing, AEAD suites, hex
    ossl/                     # OpenSSL FFI: native.dart, ossl_crypto.dart, ossl_tls.dart
    dns/                      # DNS TXT seam + hand-written resolver
    rpc/                      # CSIL-RPC: envelope, framing, transport, channel binding, client
test/
  conformance/                # one file per conformance vector file
  crypto/                     # known-answer tests
  testutil/                   # fixtures, fake TLS server
  act_as_test.dart, begin_test.dart, browser_test.dart, callback_test.dart,
  channel_binding_test.dart, flow_test.dart, identity_test.dart,
  wire_encoding_test.dart
```

`lib/src/wire/` and `lib/src/rpc/` are hand-written, because csilgen has
no Dart target yet (see `~/repos/catalystcommunity/csilgen/docs/csilgen-requests/`).
The tests verify `wire/` byte for byte against `sdks/local-rp/conformance/`.
