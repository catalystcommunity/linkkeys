# linkkeys-local-rp (Go)

Go SDK for LinkKeys' **DNS-less local RP identity** mode — see
`dns-less-local-rp-design.md` at the repo root for the full design; this
package implements its "SDK API Shape" section. It lets a locally installed
app (a LAN jukebox, a desktop tool, a self-hosted service with no public
DNS) use LinkKeys for login without running its own DNS-pinned relying
party. The app's identity is the fingerprint of a locally-generated signing
key (SSH-host-key style), not a domain.

Module path: `github.com/catalystcommunity/linkkeys/sdks/local-rp/go`
(package name `localrp`; the generated CSIL types live in the `generated`
subpackage, package name `api`).

## Layout: why this is a standalone Go module

Unlike the Rust SDK (a workspace member that path-depends on `liblinkkeys`
directly), this package stands alone with its own `go.mod` and toolchain —
the pattern csilgen's `transports/README.md` documents for every
non-Rust transport library. There is no separate "liblinkkeys-go": this
package *is* the local-RP protocol implementation for Go, reimplementing the
pure envelope/sealed-box/claims/revocation/DNS logic from
`crates/liblinkkeys/src/{local_rp,crypto,claims,revocation,dns,encoding}.rs`
directly in Go (stdlib crypto, `golang.org/x/crypto/chacha20poly1305`, and
`github.com/cloudflare/circl` for ML-DSA-65 and X-Wing), and
verified byte-for-byte against the shared conformance vectors in
`sdks/local-rp/conformance/`.

Run tests:

```sh
cd sdks/local-rp/go && go test ./...          # from the crate directory
./tools.sh test-local-rp-go                    # via tools.sh (see below)
```

Requires the catalyst-tools Go (1.26.x):

```sh
source "${CATALYST_TOOLS:-$HOME/.local/catalyst-tools}/env.sh"
```

## Generation

CSIL types and the CBOR codec are generated with:

```sh
csilgen generate --input csil/linkkeys.csil --target go-typesonly --output sdks/local-rp/go/generated/
```

`go-typesonly` (rather than `go-client`/`go-server`/bare `go`) was chosen
when the `go-client` sub-target's generated `Transport.Call(ctx, service,
op, payload)` invocations still used a lowercased/re-cased name pair
(e.g. `"domainkeys"`/`"GetDomainKeys"`) instead of the verbatim CSIL names
the linkkeys TCP dispatch matches on. That csilgen defect has since been
fixed (the regenerated client emits `"DomainKeys"`/`"get-domain-keys"`
verbatim), so adopting `go-client` is now possible but optional; this SDK
continues to consume only the generated **types + codec**
(`Encode*`/`Decode*` functions) and builds its own CSIL-RPC calls directly
against `github.com/catalystcommunity/csilgen/transports/go`'s
`RpcRequest`/`RpcResponse`/`StreamCarrier`, with literal, correct service/op
strings — see `rpc.go`'s doc comment. This mirrors the Rust reference SDK's
`src/rpc.rs`, which also bypasses the generated client (for a different
reason: permissive address policy) and hand-builds requests over the
generated types + a shared transport library.

Generated files are checked in but must be reproducible: `gofmt -w
generated/` after regenerating (a separate, still-open csilgen defect —
`go-gofmt-clean-output.md` in the same inbox — means the raw generator
output isn't gofmt-clean on its own, the same situation the Rust generator
has for `rustfmt`).

## Keys and algorithms

- The signing key is ML-DSA-65 (FIPS 204, pure mode, empty context, hedged
  signing). The public key is 1952 bytes. The signature is 3309 bytes.
- The encryption key is X-Wing (ML-KEM-768 + X25519). The public key is
  1216 bytes. The KEM ciphertext is 1120 bytes.
- Each private key is a 32-byte seed. The SDK derives the public key from
  the seed.
- The identity fingerprint is the SHA-256 hex of the signing public key.
- The SDK verifies Ed25519 signatures from a domain only before
  `ClassicalSunset` (2027-01-21 00:00 UTC). After that time, an Ed25519
  signature is an unsupported algorithm.

## Quickstart

```go
import (
	"net/http"
	"time"

	localrp "github.com/catalystcommunity/linkkeys/sdks/local-rp/go"
)

// Once, at install/setup time — persist the returned bytes with ordinary
// application-secret care (see "Security notes" below).
config := localrp.GenerateLocalRpIdentityConfig{AppName: "My LAN Jukebox", Now: time.Now()}
identity, err := localrp.GenerateLocalRpIdentity(config)
storedBytes, err := localrp.LocalRpIdentityToBytes(identity)
// ... write storedBytes to your app's secret/config store ...

// At each start: load the stored bytes. See "Upgrade from classical keys".
loaded, err := localrp.LoadLocalRpIdentity(storedBytes, config)
if loaded.ReplacedFingerprint != nil {
	newBytes, err := localrp.LocalRpIdentityToBytes(loaded.Identity)
	// Save newBytes first. Then delete the old bundle.
}
identity = loaded.Identity

// Per login attempt:
redirect, pending, err := localrp.BeginLocalLogin(localrp.BeginLocalLoginConfig{
	KeyMaterial: identity,
	CallbackURL: "http://jukebox.lan:8080/auth/callback",
	UserDomain:  "alice@example.com", // a full login prefills alice; a bare domain only selects the IDP
	Now:         time.Now(),
})
// Persist `pending` (a plain, JSON-taggable struct — put it in a
// server-side session tied to the browser). Then send the browser to the
// IDP with a form POST: serve redirect.Form.AutoSubmitHTML() with
// `Cache-Control: no-store`, or post redirect.Form.Fields to
// redirect.Form.Action from your own page.

// On callback, the IDP posts the form field `encrypted_token` to your
// callback URL. EncryptedTokenFromRequest reads it (and, for one release,
// the GET query form):
func callback(w http.ResponseWriter, r *http.Request) {
	encryptedToken, err := localrp.EncryptedTokenFromRequest(r)
	verified, err := localrp.CompleteLocalLogin(localrp.CompleteLocalLoginConfig{
		KeyMaterial:    identity,
		Pending:        pending,
		EncryptedToken: encryptedToken,
		ArrivedURL:     arrivedURL, // the full URL the request actually arrived at
		Now:            time.Now(),
	})
	// verified.UserID, verified.UserDomain, verified.Claims, ... — session
	// creation, local user records, and authorization are all your app's job.
}
```

`ArrivedURL` is the absolute URL of the request (scheme, host, path, and
query), as the browser sent it. Build it from your server's own public base
URL and `r.URL.RequestURI()`. For a POST callback it has no token.

## Upgrade from classical keys (re-key)

An SDK before the post-quantum release made Ed25519 and X25519 keys. The
IDP refuses these keys. This SDK makes new keys automatically:

1. At each start, call `LoadLocalRpIdentity` with the stored bytes and your
   normal `GenerateLocalRpIdentityConfig`.
2. If the stored identity is post-quantum, the function returns it, and
   `ReplacedFingerprint` is nil.
3. If the stored identity is classical, the function makes a new ML-DSA-65
   and X-Wing identity. `ReplacedFingerprint` contains the old
   fingerprint. The function does not change or delete the old bytes.
4. Save the new bytes (`LocalRpIdentityToBytes`). Only after the save
   succeeds, delete the old identity.
5. The new identity has a new fingerprint. On the next login, the IDP shows
   the new descriptor. The operator must approve it again. Tell the operator
   to revoke the old fingerprint.

`LocalRpIdentityFromBytes` returns `ErrClassicalIdentity` for a classical
bundle (use `errors.Is`). It returns an `*InvalidInputError` or a
`*DecodeError` for a damaged bundle. `LoadLocalRpIdentity` never replaces a
damaged bundle.

## Browser hand-off: form POST

A post-quantum signed request is about 13 KB. That is too long for a URL on
many proxies. Thus the browser sends it in a form body
(`application/x-www-form-urlencoded`):

- **To the IDP.** `BeginLocalLogin` and `BeginActAs` return `Form`: the
  `Action` URL (`POST /auth/local-rp` or `POST /auth/act-as`, no query) and
  the `Fields` (`signed_request`, and `username` for a full login).
  `BrowserForm.AutoSubmitHTML` gives a page that posts the form on load.
  Without JavaScript, the person selects "Continue". `RedirectURL` is the
  same request as a GET URL. The IDP still accepts GET for small requests.
- **From the IDP.** The IDP posts `encrypted_token` to your callback URL.
  `EncryptedTokenFromRequest(r)` reads it. Pass the request URL as
  `ArrivedURL`; it has no token. For one release, an IDP can still send
  `GET <callback_url>?encrypted_token=...`. The SDK accepts that form too:
  pass the full URL, and the SDK removes the token before it compares the
  URL.
- **Cookies.** The callback POST is a cross-site navigation. The browser
  does not send `SameSite=Lax` or `SameSite=Strict` cookies with it. If a
  cookie finds the pending login, set it `SameSite=None; Secure`
  (`http.SameSiteNoneMode`, `Secure: true`). Or keep the state on the server
  and find it by a value in the callback URL.
- The act-as callback does not change. It is a GET with `act_as_grant_id`
  and `nonce`.

## Browser endpoint discovery

`BeginLocalLogin` does one DNS TXT lookup. It reads
`_linkkeys_apis.<identity-domain>` and selects the first valid LinkKeys v1
record with an `https=` endpoint. That endpoint is the browser-facing host
(see `docs/spec/trust-and-anchors.md`). The identity domain is a trust and
discovery domain. It is not always the host that serves the login routes.
When discovery fails, the SDK uses `https://<identity-domain>`. Set the
`DNS` field to inject a resolver (tests, hardened resolvers such as DoH);
nil selects the system resolver.

`PendingLogin.UserDomain` always stays the identity domain.
`CompleteLocalLogin` binds verification to that domain, never to the
discovered host.

Regular-RP glue can use the same discovery for `/auth/authorize`:

```go
base, err := localrp.ResolveBrowserBase(localrp.DefaultDNSResolver(), "example.com")
form, err := localrp.BuildBrowserForm(base, localrp.BrowserRouteAuthorize, signedRequestParam, "")
page := form.AutoSubmitHTML()
```

## Storage and single-use responsibilities this SDK assigns to the app

This SDK returns verified protocol facts. It never creates a session,
writes to an app database, or manages local user authorization — per the
design doc: *"SDKs must not own application storage, sessions, database
writes, or local user authorization."* Concretely, the app owns:

- **Key material** (`LocalRpKeyMaterial` / the bytes from
  `LocalRpIdentityToBytes`): persist it wherever the app stores its own
  secrets/configuration, with the care described below.
- **`PendingLogin`**: persist it between `BeginLocalLogin` and
  `CompleteLocalLogin` (it's a plain struct with JSON tags, so any
  session/serialization format works), and **discard it after one
  completion attempt**. This package owns no storage and cannot enforce
  single-use itself — replay protection at the app boundary is the app's
  responsibility.
- **Sessions, local user records, authorization decisions**: entirely the
  app's, using the verified facts this SDK returns.

## Act-as grants

An act-as grant lets this local RP act as a user at an enrolled
application. The local RP is the grantee. The application is the audience.
Read `docs/spec/reserved/act-as-grants.md` for the full protocol. The
protocol is Reserved and can change.

Rules:

- A local RP can be a grantee only after the user's home domain approved
  it. The home domain refuses a request from a local RP that it did not
  approve.
- A local RP cannot be an audience. A peer cannot find the keys of a local
  RP through DNS.
- The descriptor signing key signs every request and presentation. Each
  proof carries the signed descriptor.

Steps:

1. Get the signed scope set (`SignedActAsScopeSet` CBOR) from the audience.
   The audience protocol defines how. Do not change the bytes.
2. Call `BeginActAs`. Give the key material, the user's login or domain,
   the scope set bytes, the callback URL, and `Now`. You can also give a
   requested lifetime, a requested renewal window, a request window
   (default 300 s, maximum 900 s), and a DNS resolver. Persist the returned
   `PendingActAs`. Send the browser to the IDP with `Form` (a form POST,
   see "Browser hand-off: form POST"). The SDK finds the
   browser host with the same discovery and fallback as `BeginLocalLogin`.
3. When the browser comes back, call `CompleteActAsCallback` with the
   pending state and the callback URL or query. It compares the nonce in
   constant time and returns the grant id. Discard the pending state after
   one attempt.
4. Call `RefreshActAsGrant` with the key material, `PendingActAs.UserDomain`,
   and the grant id. It calls `ActAs/refresh-grant` on the home domain over
   the same channel-bound TCP connection as claim-ticket redemption. It
   returns the `SignedActAsGrant` and `signed` (true when the home domain
   signed a new grant during this call). Call it again when less than one
   half of the grant life remains. An expired grant cannot be renewed: ask
   the user again.
5. For each call to the audience, call `PresentActAs` with the grant, the
   audience `ApplicationRef`, the request digest, `Now`, and a fresh nonce.
   Send the returned `ActAsCredential` CBOR to the audience. The audience
   defines the request digest and does replay protection.

`RefreshActAsGrant` decodes the returned grant. It refuses the grant when
the grant id is not the requested id, when the grantee is not this local
RP, or when the subject domain is not the user's home domain (ASCII case
is ignored). The SDK does not verify the home-domain signature on the
grant. The audience verifies it.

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
- **No key continuity / rotation**: generating a new identity means a new
  fingerprint and re-approval at every LinkKeys domain that should allow
  the app. There is no "same app, new key" continuity story in this
  protocol version. The re-key of a classical identity (see "Upgrade from
  classical keys") follows the same rule.
- **Network trust anchor**: domain public keys and revocation certificates
  fetched over the network (`FetchDomainKeys`) are only ever trusted after
  DNS `fp=` pinning — an unpinned/unauthenticated key can never reach the
  verification chain. The default DNS resolver is the OS-configured system
  resolver; LAN resolver spoofing is an accepted, documented tradeoff for
  this mode. Inject a hardened `DnsResolver` if your deployment needs more.
- **Address policy**: the default `Transport` (`StdTransport`) dials
  whatever address DNS returns, including private/loopback/LAN addresses —
  that is the entire point of this mode (a LAN box talking to wherever
  `_linkkeys_apis` points). Set `StdTransport.Policy` to
  `AddressPolicyPublicOnly` to opt into a stricter SSRF-guard posture if
  your deployment wants it; nothing in this package applies that
  restriction by default.
- **Expiration**: `CheckExpirations(identity, now)` reports `notice` (180
  days remaining), `warning` (90 days), `critical` (30 days), and `expired`
  thresholds as facts — this package never blocks a login or forces
  rotation on its own; that decision is the app's.
- **Channel binding**: the TLS certificate of a LinkKeys server is a
  throwaway certificate. The SDK does not check it, and there is no CA
  chain. The TLS stack still verifies the handshake signature. Trust comes
  from the channel binding (`docs/post-quantum-migration.md` §2.1):
  1. The SDK uses TLS 1.3 only and offers `X25519MLKEM768` first.
  2. After the handshake, it exports 32 bytes of keying material (label
     `EXPORTER-linkkeys-binding`, no context).
  3. Its first frame is `Handshake/bind` with no client proof.
  4. It verifies the server proof: the role is `server`, the fingerprint
     of the proof key is in the DNS `fp=` set, and the key signed
     `["linkkeys-tls-binding-v1alpha", domain, 1, exporter]`. The server
     must not confirm a client domain.
  5. Only then does the SDK send a request on the same connection. On any
     failure, it closes the connection, sends nothing, and returns a
     `*TLSError`.
  A relayed session has a different exporter, so its proof fails.

## Testing

- `conformance_test.go` consumes `sdks/local-rp/conformance/`'s `keys.json`,
  `envelopes.json`, `callback_box.json`, `url_params.json`, `dns.json`,
  `tickets.json`, and `expirations.json`, positive and negative cases,
  exercising this package's public API.
- `pq_internal_test.go` checks ML-DSA-65 and X-Wing against the known
  answers in `crates/liblinkkeys/tests/data/pq_known_answers.json` (NIST
  ACVP and the X-Wing draft). It reseals the `callback_box.json` positive
  cases with the vector randomness and compares the bytes. It checks
  `channel_binding.json` and the Ed25519 sunset on both sides of
  `ClassicalSunset`.
- `channel_binding_test.go` runs a loopback server: a good proof lets
  requests through. A relayed exporter, a client-role proof, a key that is
  not in DNS, or a confirmed client domain gives a `*TLSError`, and the
  server sees no request. A TLS 1.2 server is refused.
- `identity_test.go` tests the bundle round trip and the re-key of a
  classical bundle. `browser_form_test.go` tests the form POST,
  `AutoSubmitHTML` escaping, and `EncryptedTokenFromRequest`.
- `revocations_conformance_test.go` consumes `revocations.json`: all nine
  sibling-signed revocation-certificate cases with exact counted-signer
  assertions (`CountRevocationSigners`), plus the application case proving
  that a valid certificate, once applied, flips a callback-payload envelope
  signed by the targeted key from verifying to failing (tested both by
  marking the key revoked, per the vector's semantics, and by removing it
  from the trusted set, this SDK's actual `FetchDomainKeys` apply behavior).
- `flow_test.go` runs `CompleteLocalLogin`'s full verification chain
  end-to-end against a real (but locally spun up) TLS+channel-binding+
  CSIL-RPC fake IDP, with fake `Transport`/`DnsResolver` implementations
  injected — a happy path (POST callback), a GET callback, plus one test
  per verification-chain failure (wrong audience, wrong issuer, nonce
  mismatch, expired callback, DNS pin mismatch, revoked signing key,
  tampered claim signature). Every fake server key is ML-DSA-65.
- `actas_test.go` reproduces the `local_rp_grantee` bytes of
  `sdks/regular-rp/conformance/act_as_grantee_signing.json` (grant request,
  `url_param`, refresh request, credential). ML-DSA-65 signing is hedged,
  so each run gives a different signature. The test verifies the SDK
  signature, puts the vector signature in its place, and then compares the
  bytes. It also tests `BeginActAs`
  discovery and fallback with a fake resolver, the callback nonce check,
  and `RefreshActAsGrant` against the fake IDP (including a grant for
  another grant id, grantee, or subject domain).

Run with `go test ./...` (or `go test ./... -race` — the fake-IDP tests are
race-clean). `go vet ./...` is also clean.

## `tools.sh` wiring

`./tools.sh test-local-rp-go` runs `go vet` and `go test` for this module
with the catalyst-tools Go on `PATH`.
