# @linkkeys/local-rp (TypeScript / Node)

TypeScript/Node SDK for LinkKeys' **DNS-less local RP identity** mode — see
`dns-less-local-rp-design.md` at the repo root for the full design; this
package implements its "SDK API Shape" section. It lets a locally installed
app (a LAN jukebox, a desktop tool, a self-hosted service with no public DNS)
use LinkKeys for login without running its own DNS-pinned relying party. The
app's identity is the fingerprint of a locally-generated signing key
(SSH-host-key style), not a domain.

## Node only — the browser is explicitly NOT a target

Quoting the design doc's own language matrix directly, because it should not
be softened:

> Node `crypto` covers the signature, encryption, AEAD, HKDF, and randomness primitives. **The
> browser is not a target.** Browser-based RP identities are an incredibly
> stupid idea and you should never do them: it would mean the RP private key
> lives in browser storage. Anyone who insists can compile liblinkkeys to
> WASM in a real language and own the consequences.

This package targets Node's `node:crypto`, `node:net`, `node:tls`, and
`node:dns` directly. It does not run in a browser, is not bundled for one,
and there is no supported path to make it do so. If your app is itself a
browser-facing web app, this SDK still runs on your **server**; the browser
only ever carries opaque signed/encrypted blobs through form POSTs (see the
design doc's "The Browser Is Only a Carrier").

## Algorithms

- Signatures: ML-DSA-65 (FIPS 204, pure, empty context). A public key is
  1952 bytes. A signature is 3309 bytes. The SDK signs in hedged mode.
- Encryption: the X-Wing KEM (ML-KEM-768 + X25519,
  draft-connolly-cfrg-xwing-kem-06). A public key is 1216 bytes. A
  ciphertext is 1120 bytes. Node has no X-Wing, so `src/crypto.ts` builds it
  from Node's ML-KEM-768, X25519 and SHA3-256. The draft's test vectors
  prove the result (`test/pq.test.ts`).
- Each private key is a 32-byte seed.
- The SDK verifies an Ed25519 domain signature only before the classical
  sunset, 2027-01-21T00:00:00Z. It never makes a classical key.
- Node 26 or later is necessary. Earlier versions do not have ML-DSA,
  ML-KEM, and raw seed import in `node:crypto`.

## Quickstart

```ts
import {
  generateLocalRpIdentity,
  beginLocalLogin,
  completeLocalLogin,
  localRpIdentityToBytes,
  loadLocalRpIdentity,
  renderAutoSubmitPage,
  encryptedTokenFromCallback,
} from "@linkkeys/local-rp";

// Once, at install/setup time — persist the returned bytes with ordinary
// application-secret care (see "Security notes" below).
const identity = generateLocalRpIdentity({
  appName: "My LAN Jukebox",
  now: new Date(),
});
const storedBytes = localRpIdentityToBytes(identity);
// ... write `storedBytes` to your app's secret/config store ...

// At each start of the app: load the identity. See "Re-key on upgrade".
const loaded = loadLocalRpIdentity(storedBytes, { appName: "My LAN Jukebox", now: new Date() });
if (loaded.replacedFingerprint !== undefined) {
  // Save the new bundle first. Then delete the old one.
  saveSecret(localRpIdentityToBytes(loaded.identity));
}
const restored = loaded.identity;

// Per login attempt:
const { form, pending } = await beginLocalLogin({
  keyMaterial: restored,
  callbackUrl: "http://jukebox.lan:8080/auth/callback",
  userDomain: "alice@example.com", // a full login prefills alice; a bare domain only selects the IDP
  now: new Date(),
  // dns: myDnsResolver, // optional; defaults to the system resolver
});
// Persist `pending` (it's plain JSON-serializable data — put it in a
// server-side session), then answer the browser with this page. It sends a
// form POST to the IDP (fields `signed_request` and `username`).
response.setHeader("Cache-Control", "no-store");
response.end(renderAutoSubmitPage(form));

// On callback, the IDP sends the browser with POST to the callback URL. The
// form body (application/x-www-form-urlencoded) has the field
// `encrypted_token`.
const verified = await completeLocalLogin({
  keyMaterial: restored,
  pending,
  encryptedToken: encryptedTokenFromCallback({ body: requestBodyText }),
  arrivedUrl, // the full URL the request arrived at
  now: new Date(),
});
// verified.userId, verified.userDomain, verified.claims, ... — session
// creation, local user records, and authorization are all your app's job.
```

## App responsibilities (what this SDK deliberately does NOT do)

Per the design doc: *"SDKs must not own application storage, sessions,
database writes, or local user authorization."* Concretely, the app owns:

- **Key material** (`LocalRpKeyMaterial` / the bytes from
  `localRpIdentityToBytes`): persist it wherever the app stores its own
  secrets/configuration, with the care described below.
- **`PendingLogin`**: persist it between `beginLocalLogin` and
  `completeLocalLogin` (it's a plain object of strings, so any
  session/serialization format works — `JSON.stringify` needs no special
  handling), and **discard it after one completion attempt**. This package
  owns no storage and cannot enforce single-use itself — replay protection
  at the app boundary is the app's responsibility.
- **Sessions, local user records, authorization decisions**: entirely the
  app's, using the verified facts this SDK returns.
- **Sending the browser**: `beginLocalLogin` returns a form POST (`form`)
  and a GET URL (`redirect.redirectUrl`). It never sends a response, opens a
  browser, or otherwise assumes how your app is shaped (server-rendered web
  app, LAN web UI, desktop app driving an embedded browser view, etc.).
  `renderAutoSubmitPage(form, { scriptNonce })` makes an HTML page that
  posts the form. Without JavaScript, the person selects "Continue".

## Browser hand-offs are form POSTs

A post-quantum signed request or sealed token is several KB of base64. Many
proxies refuse a URL that is longer than 8 KB. A URL also goes into logs and
browser history. Thus the browser carries these values in form bodies.

- **Entry.** Send the browser with `POST` to the IDP route. Use `form` from
  `beginLocalLogin` (route `/auth/local-rp`) or from `beginActAs` (route
  `/auth/act-as`). The GET URL still works for small requests.
- **Return.** The IDP sends the browser with `POST` to the callback URL,
  exactly as signed. The form field is `encrypted_token`. Read it with
  `encryptedTokenFromCallback({ body })`. Give `completeLocalLogin` the
  request URL as `arrivedUrl`. For one release, the SDK also accepts a GET
  callback with `?encrypted_token=`: give the full URL and use
  `encryptedTokenFromCallback({ url })`.
- **Cookies.** The return POST is a cross-site top-level navigation. The
  browser does not send `SameSite=Lax` or `SameSite=Strict` cookies with it.
  If your app finds `pending` through a cookie, set that cookie with
  `SameSite=None; Secure`. Alternatively, find `pending` without a cookie.
- **The act-as callback does not change.** It is a GET with
  `?act_as_grant_id=&nonce=`.

## Re-key on upgrade

An identity from an SDK before the post-quantum release has classical keys
(Ed25519 signing, X25519 encryption). The IDP refuses those keys. The SDK
makes a new identity on the first start after the upgrade:

1. Call `loadLocalRpIdentity(storedBytes, config)` at each start of the
   app. `config` is the same input as for `generateLocalRpIdentity`.
2. If the stored bundle is post-quantum, the function returns it, and
   `replacedFingerprint` is `undefined`.
3. If the stored bundle is classical, the function does not change it. It
   makes a new ML-DSA-65 + X-Wing identity and returns it.
   `replacedFingerprint` is the fingerprint of the old identity.
4. Save the new bundle (`localRpIdentityToBytes`). Make sure that the save
   is complete. Then delete the old bundle. Do not delete the old bundle
   before the new bundle is saved.
5. The new identity has a new fingerprint. On the next login, the IDP shows
   the new descriptor. The operator must approve it again. Tell the
   operator to revoke the old fingerprint at the IDP.

The function does not replace a bundle that it cannot read. A damaged
bundle is an error (`InvalidInputError`), not an old format.
`localRpIdentityFromBytes` throws `ClassicalIdentityError` for a classical
bundle.

## Browser endpoint discovery

`beginLocalLogin` is `async`. It does one DNS TXT lookup of
`_linkkeys_apis.<domain>` (the identity domain). The `https=` value of the
first valid `v=lk1` record names the browser-facing host. The redirect URL
uses that host. A path prefix in the `https=` value is kept. The identity
domain stays in `pending.userDomain`. Verification binds to the identity
domain, never to the discovered host.

Pass `dns` to inject a `DnsResolver`. Omit it to use the system resolver
(`defaultDnsResolver()`).

The lookup never fails the call. The redirect falls back to
`https://<domain>` when:

- the DNS lookup fails,
- no valid record has an `https=` value, or
- the discovered base is not valid (not `https`, no host, or it carries
  userinfo, a query, or a fragment).

The helpers are exported for regular-RP glue too: `resolveBrowserBase(dns,
identityDomain)` returns the base. `buildBrowserFormPost(base, route,
signedRequest, username)` builds the form POST, and `buildBrowserEndpoint(base,
route, signedRequest)` builds the GET URL, for `BROWSER_ROUTE_LOCAL_RP` or
`BROWSER_ROUTE_AUTHORIZE`.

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
2. Call `beginActAs({ keyMaterial, userDomain, scopeSet, callbackUrl, now })`.
   Optional fields: `requestedLifetimeSeconds`,
   `requestedRenewalWindowSeconds`, `dns`, and `requestWindowSeconds`
   (default 300, maximum 900). Keep the returned `pending`. Send the browser
   with the returned `form` (or to `redirect.redirectUrl` for a small
   request). Browser endpoint discovery and its fallback are
   the same as for `beginLocalLogin`. The route is `/auth/act-as`.
3. On the callback, call `completeActAsCallback(pending, arrivedUrl)`. It
   compares the `nonce` in constant time and returns `act_as_grant_id`. Use
   `pending` one time only.
4. Call `refreshActAsGrant({ keyMaterial, userDomain: pending.userDomain,
   grantId, now })` to get the grant. It calls `ActAs/refresh-grant` over the
   same bound TCP path as claim-ticket redemption. It returns
   `{ grant, signed }`. Call it again when less than half of the grant's life
   remains.
5. For each call to the audience, call `presentActAs({ grant, audience,
   requestDigest, now, nonce, keyMaterial })`. Send `credentialCbor` with the
   call. The audience defines `requestDigest`. Use a new random `nonce` for
   each call.

The SDK does not verify the grant. The audience verifies it.

## Security notes

- **Key storage**: the private key fields inside `LocalRpKeyMaterial` don't
  directly identify a user, but they control this app's entire local RP
  identity — anyone holding them can sign login requests and redeem claim
  tickets as this app. Store them with ordinary application-secret care (the
  same tier as a database credential or API key), not merely as
  configuration.
- **Raw key import**: every private key is a 32-byte seed. Node imports an
  ML-DSA-65 seed with `format: "raw-seed"`. The X-Wing seed expands with
  SHAKE256 into an ML-KEM-768 seed and an X25519 key, as the X-Wing draft
  specifies. See `src/crypto.ts`.
- **HKDF**: Node's `hkdfSync` refuses an `info` value longer than 1024
  bytes. The KEM box binds a 1120-byte ciphertext and a 1216-byte key into
  `info`. Thus `src/crypto.ts` does HKDF-SHA256 with HMAC (RFC 5869).
- **TCP channel binding, and why `rejectUnauthorized: false` is safe here**:
  a LinkKeys server presents a throwaway self-signed TLS certificate. The
  certificate carries no trust, so the SDK does not check it. OpenSSL still
  verifies the handshake signature, so the TLS session is real. The SDK uses
  TLS 1.3 only and offers X25519MLKEM768 first, then X25519. After the
  handshake, the SDK reads 32 bytes of TLS exporter output (label
  `EXPORTER-linkkeys-binding`, no context). The first frame is
  `Handshake/bind`. The server answers with a proof: an ML-DSA-65 signature
  over `["linkkeys-tls-binding-v1alpha", domain, 1, exporter]`. The SDK
  accepts the proof only when the role is `server`, the key fingerprint is
  in the DNS `fp=` set of the domain, and the signature verifies. A proof
  from another TLS session (a relay) does not verify. The SDK sends no other
  request before the proof verifies. On a failure, the SDK closes the
  connection. See `src/rpc.ts` and `src/channelBinding.ts`.
- **Revocation semantics**: revoking this local RP identity at a LinkKeys
  domain stops future logins there and kills that RP's outstanding claim
  tickets immediately (redemption re-checks approval status on every call).
  It does **not** reach into sessions the app already minted from a prior
  successful login — session lifecycle is the app's to manage.
- **No key continuity / rotation**: generating a new identity means a new
  fingerprint and re-approval at every LinkKeys domain that should allow the
  app. There is no "same app, new key" continuity story in this protocol
  version — see the design doc's "One Signing Key and One Encryption Key".
  The post-quantum re-key (see "Re-key on upgrade") is such a new identity.
- **Network trust anchor**: every connection is bound to a key in the DNS
  `fp=` set (see above). Domain public keys and revocation certificates
  fetched over the network (`src/rpc.ts`) are only ever trusted after DNS
  `fp=` pinning — an unpinned/unauthenticated key can never reach the
  verification chain. The default DNS resolver is Node's stdlib
  `dns.promises` (the OS-configured system resolver); LAN resolver spoofing
  is an accepted, documented tradeoff for this mode (the design doc's
  "Decided" section). Inject a hardened `DnsResolver` (e.g. a DoH client) if
  your deployment needs more.
- **Address policy**: the default `Transport` (`NodeTransport`) dials
  whatever address DNS returns, including private/loopback/LAN addresses —
  that is the entire point of this mode (a LAN box talking to wherever
  `_linkkeys_apis` points). Construct `new NodeTransport({ policy:
  "public-only" })` to opt into a stricter SSRF-guard posture if your
  deployment wants it; nothing in this package applies that restriction by
  default.
- **Expiration**: `checkExpirations(identity, now)` reports `"notice"` (180
  days remaining), `"warning"` (90 days), `"critical"` (30 days), and
  `"expired"` thresholds as facts — this package never blocks a login or
  forces rotation on its own; that decision is the app's.
- **Claim-signer fan-out cap**: `completeLocalLogin` bounds the number of
  distinct claim-signer domains it will fetch keys for per completion
  (`MAX_CLAIM_SIGNER_DOMAINS` in `src/complete.ts`) — a compromised home IDP
  cannot use an unbounded claim-signature domain list to drive this SDK into
  making arbitrary outbound DNS/TCP calls before a single signature is
  checked.

## Zero runtime dependencies

Crypto is `node:crypto` only (ML-DSA-65, ML-KEM-768, X25519, SHA3-256,
SHAKE256, Ed25519 verify, AES-256-GCM, ChaCha20-Poly1305, HMAC-SHA256,
SHA-256, CSPRNG bytes). Networking is
`node:net`/`node:tls`/`node:dns`. The CSIL-RPC envelope codec is a small,
hand-maintained, zero-dependency reference implementation vendored from
`catalystcommunity/csilgen`'s `transports/typescript` (see
`src/vendor/csilgen-transport/`) — the same pattern the Rust SDK uses for
its own `csilgen-transport` dependency, just vendored as source instead of a
crate. `typescript`/`@types/node` are devDependencies only (typechecking),
never a runtime dependency.

## Generated code

`src/generated/{types.gen.ts,codec.gen.ts}` are generated by csilgen:

```sh
csilgen generate --input csil/linkkeys.csil --target typescript-typesonly \
  --output sdks/local-rp/typescript/src/generated
```

`typescript-typesonly` was chosen over the bare `typescript` target (which
also emits a server router and an RPC client wrapper) because, like the Rust
SDK, this package hand-rolls its own CSIL-RPC calls over an injectable
`Transport`/`DnsResolver` seam rather than using a generated client — the
generated client would otherwise need to embed a transport-level default
this SDK must not have (see Wire Precision's "SDK endpoint discovery and
pinning": the generated CSIL-RPC client pattern is right for HTTP typed
clients, but this mode's TCP path needs address-policy control the
generated client doesn't expose). Never hand-edit these two files — fix the
generator or the CSIL instead, and file a request in
`~/repos/catalystcommunity/csilgen/docs/csilgen-requests/` for anything
that's wrong or missing.

## Testing

```sh
cd sdks/local-rp/typescript
npm install   # once, for the typescript/@types/node devDependencies
npm test      # node --test test/*.test.ts
npm run typecheck   # tsc --noEmit
```

- `test/conformance.test.ts` consumes every file under
  `sdks/local-rp/conformance/` (keys, envelopes, callback_box, url_params,
  dns, tickets, expirations, revocations, claims, channel_binding), positive
  and negative cases, exercising this package's own wrappers — including all
  nine revocation-certificate cases with exact counted-signer assertions and
  the application case proving a valid certificate flips the target key's
  envelope from verifying to failing.
- `test/pq.test.ts` checks ML-DSA-65 and X-Wing against the NIST ACVP and
  X-Wing draft vectors in `crates/liblinkkeys/tests/data/pq_known_answers.json`.
- `test/identity.test.ts` checks the identity bundle and the re-key of a
  classical identity.
- `test/flow.test.ts` runs `completeLocalLogin`'s full verification chain
  end-to-end against a real (but locally spun up) TLS 1.3 + channel binding
  + CSIL-RPC fake IDP, with fake `Transport`/`DnsResolver` implementations
  injected — a happy path, the POST and GET callbacks, one test per
  verification-chain failure (wrong audience, wrong issuer, nonce mismatch,
  expired callback, revoked signing key, tampered claim signature), and the
  channel binding failures (key not in the `fp=` set, relayed exporter,
  client role, error status). Each binding failure test asserts that the
  fake IDP received no request. Its fake IDP's throwaway ECDSA P-256 TLS
  certificate is minted with the system `openssl` CLI.

Requires Node 26 or later (the `catalyst-tools` Node):

```sh
source "${CATALYST_TOOLS:-$HOME/.local/catalyst-tools}/env.sh"
```

Or run `./tools.sh test-local-rp-typescript` from the repo root.
