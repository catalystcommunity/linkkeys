# linkkeys application keys and act-as grants (Go)

This package gives a Go regular-RP application the ability to verify and
cache LinkKeys application keys. It also gives the grantee and audience
sides of act-as grants (see "Act-as grants" below). Read
`docs/application-keys.md` at the repo root first. That document explains
the protocol. This file explains how to use the Go package.

Application keys let an application, such as Tinku, sign its own messages.
The application keeps its own private keys. The application's home domain
only attests that a public key belongs to one account, one application, and
one application instance. The home domain never sees or signs with an
application private key.

Module path: `github.com/catalystcommunity/linkkeys/sdks/regular-rp/go`
(package name `regularrp`). The generated CSIL types and client live in the
`generated` subpackage (package name `api`).

## Algorithms

All new keys are post-quantum:

| Use | Algorithm | Public key | Signature or ciphertext |
| --- | --- | --- | --- |
| `sign` | ML-DSA-65 (FIPS 204, pure, empty context) | 1952 bytes | 3309 bytes |
| `agree` | X-Wing (ML-KEM-768 + X25519) | 1216 bytes | 1120 bytes |

Each private key is a 32-byte seed. The SDK derives the full key from the
seed. The SDK signs in hedged (randomized) mode. Thus two signatures of the
same message are different. Both verify.

Ed25519 and X25519 are the classical algorithms from before the
post-quantum migration. The SDK accepts an existing classical key only
before `ClassicalSunsetUnix` (2027-01-21T00:00:00Z). After that time, the
SDK refuses every Ed25519 signature. A new key is never classical. Move
your instance to post-quantum keys before the sunset (see "Move to
post-quantum keys" below).

## Layout

This package is a standalone Go module, with its own `go.mod`. It
reimplements the pure application-key logic from
`crates/liblinkkeys/src/application_keys.rs` directly in Go. It uses the
generated CBOR codec and typed `Rp` client from `generated/` for every CSIL
wire type. It hand-builds only the few structures that are not CSIL wire
types: the envelope signature input, the signed tuple payloads, and the
sealed-challenge tuple (see `cbor.go`).

Wire rules for these hand-built structures:

- A signed tuple payload (claim, domain-key revocation, application-key
  revocation) encodes each timestamp as a CBOR integer of whole Unix
  seconds. A signed timestamp with a fraction of a second fails
  verification. The SDK does not round it.
- The sealed challenge is a CBOR array of five items:
  `[suite, kem, kem_ciphertext, aead_nonce, ciphertext]`. `suite` is the
  `AeadSuite` number (`2` is `chacha20-poly1305`). `kem` is the
  `KeyAlgorithm` number of the KEM (`4` is `x_wing`). The box key
  derivation binds the suite text id and the KEM text id.
- The channel binding payload is the CBOR array
  `["linkkeys-tls-binding-v1alpha", domain, role, exporter]`.
- In the generated types, timestamps are `time.Time` and closed
  vocabularies (`KeyUsage`, `KeyAlgorithm`, `RpCacheStatus`, and others) are
  integer enums. Use the constants `KeyUsageSign`, `KeyUsageAgree`,
  `AlgorithmMlDsa65`, and `AlgorithmXWing`.

Do not hand-edit any file under `generated/`. That directory is `csilgen`
output. Regenerate it with:

```sh
./tools.sh generate-regular-rp-bindings
```

## Dependencies

- `github.com/cloudflare/circl`: ML-DSA-65. The Go standard library has no
  public ML-DSA package.
- `golang.org/x/crypto`: ChaCha20-Poly1305, the suite of the sealed
  challenge.
- `github.com/catalystcommunity/csilgen/transports/go`: the CSIL-RPC
  envelope and framing.

X-Wing comes from the standard library (`crypto/mlkem`, `crypto/ecdh`,
`crypto/sha3`). The TLS exporter comes from `crypto/tls`
(`ConnectionState.ExportKeyingMaterial`). `go.mod` gives the reason for
each dependency.

## Install

Requires the catalyst-tools Go (1.26.x) or a Go toolchain of the same
version or later:

```sh
source "${CATALYST_TOOLS:-$HOME/.local/catalyst-tools}/env.sh"
```

## Quickstart: verify and cache a peer's application keys

Build a `PinnedRpcTransport` for your own RP server, then wrap it in a
`CachedResolver`:

```go
transport, err := regularrp.NewPinnedRpcTransport(regularrp.PinnedRpcTransportOptions{
	TCPAddress:   "rp.example.internal:8443",
	Fingerprints: []string{"…the fp= fingerprints of the RP domain's DNS record…"},
	Domain:       "rp.example", // optional: the domain that the server must prove
	APIKey:       os.Getenv("LINKKEYS_RP_API_KEY"),
})
if err != nil {
	// handle err
}
resolver := regularrp.NewCachedResolver(transport, regularrp.CachedResolverOptions{})
```

The transport does not pin the TLS certificate. The certificate is a
throwaway. The transport authenticates the server with the channel
binding:

1. The transport does a TLS 1.3 handshake. It offers `X25519MLKEM768`
   first, then `X25519`. It accepts any certificate. `crypto/tls` still
   verifies the handshake signature.
2. The transport reads 32 bytes of TLS exporter output (label
   `EXPORTER-linkkeys-binding`, no context).
3. The first frame is `Handshake/bind`. The server answers with a proof:
   an ML-DSA-65 signature over the exporter value by one of its domain
   signing keys.
4. The transport verifies the proof. The role must be `server`. The
   fingerprint of the key must be in `Fingerprints`. The signature must
   verify. If you set `Domain`, the proof must name that domain.
5. Only then does the transport send the request. If a step fails, the
   transport closes the connection and sends nothing.

A man in the middle has two TLS sessions with two different exporter
values. Thus it cannot relay a proof. `APIKey` can be empty only for an
operation that takes no API key, for example `ApplicationKeys` on the home
domain.

Resolve a peer's keys before you verify a message from that peer:

```go
result, err := resolver.Resolve(ctx, regularrp.InstanceRef{
	SubjectUserID: peerUserID,
	SubjectDomain: peerDomain,
	ApplicationID: "tinku",
	InstanceID:    peerInstanceID,
}, nil)
if err != nil {
	// The RP is unreachable and this SDK has no prior verified material
	// for this instance. Do not proceed.
}
```

Check `result.Freshness` before you trust `result.Keys`. A stale result is
never an error, but it is also never a fresh answer:

```go
if result.Freshness == regularrp.FreshnessStale {
	log.Warn("using stale application keys for %s", peerUserID)
}
```

Look up the specific key that signed the message. `SigningKeyForUse` fails
closed on an unknown, expired, unattested, mismatched, or revoked key. Then
verify the signature with the algorithm of the key:

```go
attestation, err := result.Keys.SigningKeyForUse(signedByKeyID)
if err != nil {
	// refuse the message
}
err = regularrp.VerifySignature(attestation.Algorithm, attestation.PublicKey, message, signature)
if err != nil {
	// refuse the message
}
```

`KeyForUse(keyID, usage, algorithm)` does the same check for one exact
algorithm.

`InstanceRef` is the cache key. It is the full canonical tuple: subject
user id, subject domain, application id, and instance id. Never use a
handle as a cache key. A handle can move to a different account.

## Quickstart: the local signing keyring

An application generates its own key pairs and signs its own requests. No
function in this package sends a private key anywhere.

Generate an ML-DSA-65 signing key pair and an X-Wing key pair. Each
private key is a 32-byte seed:

```go
signPub, signSeed, signFp, err := regularrp.NewSigningKeyPair()
agreePub, agreeSeed, agreeFp, err := regularrp.NewAgreementKeyPair()
```

The algorithm of a new key must be `AlgorithmMlDsa65` (for `sign`) or
`AlgorithmXWing` (for `agree`). The home domain refuses a new classical
key.

Build and sign an addition request. Two distinct, currently valid signing
keys authorize the new key. The new key proves it holds its own private
key with a separate possession proof:

```go
addition := api.ApplicationKeyAddition{ /* fill in the fields the home domain asks for */ }
signed, err := regularrp.SignAddition(addition,
	[]regularrp.ApplicationSigner{signerA, signerB},
	&newKeySigner,
)
```

Submit `signed` to `ApplicationKeys/add-key` with the generated
`api.ApplicationKeysClient`. This op carries no API key. The signed request
is the authentication.

Build and sign a renewal. An ML-DSA-65 key renews itself. An X-Wing key
cannot sign, so a sibling signing key vouches for it:

```go
// ML-DSA-65 target: it signs for itself.
signed, err := regularrp.SignRenewal(renewal, nil, &targetSigner)

// X-Wing target: a sibling signs instead.
signed, err := regularrp.SignRenewal(renewal, []regularrp.ApplicationSigner{siblingA}, nil)
```

Build and sign a revocation. Two distinct sibling signing keys authorize
it. The target key never signs its own revocation:

```go
revocation, err := regularrp.SignRevocation(instance, targetKeyID, targetFingerprint, revokedAt,
	[]regularrp.ApplicationSigner{siblingA, siblingB},
)
```

Open a sealed X-Wing proof-of-possession challenge. The home domain sends
this when you add or renew an `agree` key. Return the opened bytes inside
the addition or renewal request:

```go
challenge, err := regularrp.OpenChallenge(sealedChallengeBytes, agreeSeed)
```

## Move to post-quantum keys

An instance that has Ed25519 or X25519 keys must move to post-quantum keys
before the classical sunset (2027-01-21T00:00:00Z). After the sunset, the
home domain refuses the classical signatures, and the instance needs a new
registration.

Call `MigrateToPostQuantum` at startup. It does nothing when the instance
has no classical key:

```go
client := api.NewApplicationKeysClient(homeDomainTransport) // a PinnedRpcTransport with no API key
result, err := regularrp.MigrateToPostQuantum(ctx, client, regularrp.PostQuantumMigration{
	Instance: instance,
	Keys:     heldKeys, // every key that you hold for the instance, with its seed
	Save:     saveKeys, // store the whole key set durably
})
```

The function does these steps:

1. It asks the home domain which keys are attested and which are revoked.
2. It makes one new key for each classical key that is not revoked. A
   `sign` key gets an ML-DSA-65 key. An `agree` key gets an X-Wing key. The
   new key id is the old key id with `-pq` (set `NewKeyID` to change this).
3. It calls `Save` with the old keys and the new keys. It does this before
   it sends a request that changes the keys.
4. It adds each new key. Two attested signing keys sign each addition.
   Before the sunset, these can be the old Ed25519 keys. A new signing key
   also signs its own possession proof. A new X-Wing key opens its sealed
   challenge.
5. It revokes each old key. Two new ML-DSA-65 keys sign each revocation.
6. It calls `Save` with only the remaining keys.

Do not delete an old key from storage before the second `Save` call. If a
step fails, the function returns an error. Call it again with the saved
keys. It continues from the step that failed. It does not make a second new
key for an old key.


## Act-as grants

An act-as grant lets application C (the grantee) act as a user at
application D (the audience). The user approves the grant. The user's home
domain signs it. C and D enforce the scope. Read
`docs/act-as-grants.md` and `docs/spec/reserved/act-as-grants.md` first.
This package ports `crates/liblinkkeys/src/act_as.rs` (`actas.go`) and adds
the RP calls (`actas_rp.go`).

Use `ActAsTime` for every timestamp that you put in a request. It gives the
time in UTC without a fraction of a second.

### Grantee flow (application C)

1. Get a signed scope set from D. Your protocol with D sets how. Do not
   change it. A change breaks D's signature.
2. Make a signer. An enrolled application instance uses
   `NewApplicationGranteeSigner(instanceID, signer)`. A local RP uses
   `NewLocalRpGranteeSigner(descriptor, fingerprint, seed)`.
3. Sign the grant request and send the user's browser to the home domain:

   ```go
   signed, err := regularrp.SignGrantRequest(api.ActAsGrantRequest{
   	Grantee:            grantee,
   	ScopeSet:           scopeSetFromD,
   	GranteeHandleClaim: handleClaim, // optional; nil when you have none
   	CallbackUrl:        "https://c.example/act-as/callback",
   	Nonce:              nonce, // single use; check it on the callback
   	RequestedAt:        regularrp.ActAsTime(now),
   	ExpiresAt:          regularrp.ActAsTime(now.Add(5 * time.Minute)),
   }, signer)
   form, err := regularrp.GrantRequestForm("https://home.example", signed)
   // Write form.HTML() to the response: the page posts the form.
   ```

   A signed request with ML-DSA-65 signatures is several kilobytes. Thus
   send it with a form POST. `GrantRequestURL` gives the same request as a
   GET URL, which can be too long.

   `GranteeHandleClaim` is optional. It is a signed `handle` claim from your
   home domain about the account that enrolled your application. The consent
   screen then shows the handle. A local RP has no account, so it cannot
   send a handle claim.

   This package has no discovery of the home domain's browser endpoint. You
   supply the browser base URL. The URL must use https. Only a loopback
   host can use http.
4. The callback gets `act_as_grant_id` and `nonce`. Make sure the nonce is
   yours. Then fetch the grant through your own RP:

   ```go
   refresh, err := regularrp.SignRefreshRequest(api.ActAsRefreshRequest{
   	GrantId:     grantID,
   	Grantee:     grantee,
   	RequestedAt: regularrp.ActAsTime(now),
   	ExpiresAt:   regularrp.ActAsTime(now.Add(5 * time.Minute)),
   	Nonce:       freshNonce,
   }, signer)
   got, err := regularrp.RefreshGrant(ctx, transport, userHomeDomain, refresh)
   ```

5. For each call to D, make a credential and send it with the call:

   ```go
   credential, err := regularrp.Present(got.Grant, audienceRef, requestDigest, now, callNonce, signer)
   ```

   Use a new nonce for each call. D defines `requestDigest`.
6. Call `RefreshGrant` again when less than half of the grant's life
   remains. `DecideRefresh` tells you what the home domain will do. A
   refresh that cannot renew yet returns the stored grant, with
   `Signed == false`. An expired grant cannot be renewed. Ask the user
   again.

### Audience scope sets (application D)

Sign each scope set with ALL current signing keys of your instance:

```go
scopeSet, err := regularrp.SignScopeSet(set, myInstanceID, []regularrp.ApplicationSigner{key1, key2})
```

A verifier needs one signature by a key that was valid at the set's
`IssuedAt`. Thus the set stays valid when one key expires or is revoked.
The list must not be empty, and a key id must not occur two times.

`set.AudienceHandleClaim` is optional. It is a signed `handle` claim from
your home domain about the account that enrolled your application. It must
be about `set.Audience.SubjectUserId`.

### Audience verification flow (application D)

1. Find the keys that the credential needs:
   - `CredentialSignerInstance` gives the grantee instance. Resolve its
     keys with `CachedResolver`, then use `UsableKeyRefs()`. A local-RP
     grantee needs no instance keys.
   - `CredentialScopeSetSigner` gives your own instance that signed the
     scope set. Resolve its keys with `CachedResolver`, then use
     `AttestedKeyRefs()`. Do NOT use `UsableKeyRefs()` here.
     `AttestedKeyRefs()` keeps the keys that expired or were revoked
     since, each with its `RevokedAt`. Without them, every grant whose
     scope set was signed before a key rotation fails.
   - Get the signing keys of the grant's home domain from your RP
     (`Rp/resolve-domain-keys`). Apply its revocations.
2. Get the revocations that you hold for the grant with
   `ResolveGrantRevocations`. It returns only revocations that verify
   against the home domain's keys.
3. Run the checklist:

   ```go
   verified, err := regularrp.VerifyCredential(credential, regularrp.AudienceContext{
   	OwnApplication:            myApplicationRef, // from configuration, never from the request
   	OwnScopeSetKeys:           myScopeSetKeys,
   	IssuerDomainKeys:          homeDomainKeys,
   	GranteeInstanceKeys:       granteeKeys,
   	ExpectedRequestDigest:     digestOfThisRequest,
   	RevokedGrantIDs:           revokedIDs,
   	MaxPresentationAgeSeconds: 300,
   	Now:                       time.Now(),
   	SkewSeconds:               60,
   	RevokedKeyPolicy:          regularrp.AcceptBeforeRevocation, // the default
   })
   ```

   `VerifyCredential` runs the seven checks of the specification in the
   same order as the Rust reference.

   `RevokedKeyPolicy` tells how to treat a scope-set signature by a key
   that was revoked after it signed. `AcceptBeforeRevocation` (the zero
   value) accepts it. `RefuseRevoked` refuses it. When no signature is
   acceptable, the error kind is `ErrActAsNoValidSignature`. Its detail
   names each key and why it was refused.
4. Use only `verified.ApprovedScope` in your policy. Never use the full
   scope set.

D owns replay protection. `VerifyCredential` does not remember nonces.
Record `verified.Nonce` until `MaxPresentationAgeSeconds` plus the skew
has passed, and refuse a nonce that you already hold.

### Handle claims

`VerifyHandleClaim(claim, party, domainKeys)` returns the handle when the
claim counts:

- Its type is `handle` and it is about `party.SubjectUserId`.
- A signature by `party.SubjectDomain` verifies against `domainKeys`, the
  signing keys of that domain. Signatures by other domains are ignored.
- It is not revoked and not expired.

A claim that does not count must not block consent. Do not show its handle.

### Revocation data

D also owns the freshness of its revocation data. It decides how often to
call `ResolveGrantRevocations`. A short grant lifetime decreases the risk
of old revocation data.

## Browser login steps

A signed request and a sealed token are several kilobytes. Thus they go in
form POST bodies, not in URL query strings.

Send the user to the IDP with a form POST. `signedRequest` is the value
that `Rp/sign-request` returns:

```go
form, err := regularrp.AuthorizeForm("https://idp.example", signedRequest, username)
w.Header().Set("Content-Type", "text/html; charset=utf-8")
io.WriteString(w, form.HTML())
```

The page submits the form at once. When JavaScript is off, the user clicks
the Continue button. `username` is optional.

The IDP sends the browser back with a POST to your callback URL, exactly as
signed. The form field `encrypted_token` has the token. Read it, then give
it to `Rp/decrypt-token`:

```go
token, err := regularrp.CallbackEncryptedToken(r)
decrypted, err := api.NewRpClient(transport).DecryptToken(ctx, api.RpDecryptRequest{EncryptedToken: token})
```

For one release, `CallbackEncryptedToken` also accepts a GET with
`?encrypted_token=`.

The callback POST comes from another site. The browser does not send a
`SameSite=Lax` or `SameSite=Strict` cookie with it. Keep the pending login
state in a cookie from `PendingLoginCookie` (`SameSite=None; Secure;
HttpOnly`), or keep state that does not need a cookie.

## Claims that the home domain verified

To require a claim that the user's home domain verified, set `VerifiedBy`
on the requested claim when you call `Rp/sign-request`:

```go
home := api.VerifyingPartyHomeDomain
claims := api.ClaimRequest{Required: []api.RequestedClaim{
	{ClaimType: "email", Datatype: api.ClaimValueTypeEmail, VerifiedBy: &home},
	{ClaimType: "email_verified", Datatype: api.ClaimValueTypeBool, VerifiedBy: &home},
}}
```

The RP server records the requirement and enforces it in
`Rp/userinfo-fetch`:

- It removes each claim of the type that the home domain did not verify.
- When no claim of a required type is left, it refuses the login with
  `api.RpErrorCodeRequiredClaimUnverified`.

The IDP shows the claim as missing until the user has a value that the home
domain signed. The LinkKeys reference server signs `email` and
`email_verified` only after the user opens the confirmation link that it
sent to the address. Check that the `email_verified` value is `true`.

### Verify claims at another time

`VerifyClaims(ctx, transport, subjectDomain, userID, claims)` calls
`Rp/verify-claims`. The RP server gets the keys of each signing domain and
runs the LinkKeys reference verifier. It returns one `api.ClaimCheck` for
each claim:

- `ClaimStatus` is about the claim itself: the subject, the signed times, one
  or more signatures, not revoked, and not expired.
- `SigningDomains` has the result of each signing domain.
- `Verified` is true only when the claim and every signing domain are valid.

`VerifiedBy(check, domain)` is true when the claim is valid and the
signatures of `domain` are valid. The signatures of other domains do not
change the result.

`RequireClaimsVerifiedBy(ctx, transport, domain, userID, claims, types...)`
returns, for each type, a claim that `domain` verified. It fails with a
`*ClaimCheckError` for the first type that has none. Take `domain` and
`userID` from the verified assertion, never from the claims.

## Application sessions

An application session lets one application instance (the caller) sign
calls to another application (the audience). The caller signs one session
open with an attested `sign` key. Then it signs each call with the same key,
with a counter and a digest of the request. The audience resolves the
caller's keys one time, at the open. The protocol is in
`crates/liblinkkeys/src/application_session.rs`.

A session proves the origin of a call. It gives no authority. The audience
decides with its own policy what the caller (`session.Caller()`,
`session.InstanceID()`) can do.

### Caller

```go
// 1. Get a challenge from the audience (your own transport).
challenge := askAudienceForChallenge()

// 2. Select the claims to give, and sign the open. `audience` comes from
//    your configuration. The SDK refuses a challenge for another audience.
var give []api.ApplicationClaim
if challenge.RequestedClaims != nil {
	give = regularrp.SelectClaimsForRequest(*challenge.RequestedClaims, held, allowedTypes).Claims
}
session, signed, err := regularrp.OpenCallerSession(challenge, audience, me, instanceID,
	signer, 30*time.Minute, give, time.Now())

// 3. Send `signed`, and apply the answer.
err = session.Accept(accepted)

// 4. Sign each CSIL-RPC call. Put the text in the envelope's `auth` field.
auth, err := session.AuthText("Billing", "charge", payload, time.Now())
```

`CallerSession` is safe for concurrent use. The counter starts at 1 and
each call gets a new value. Use one `CallerSession` for each session.

### Audience

```go
aud, err := regularrp.NewAudience(regularrp.AudienceOptions{
	OwnApplication: me,       // from your configuration
	Keys:           resolver, // a *CachedResolver over your RP
})

challenge, err := aud.Challenge(ctx, &api.ApplicationClaimRequest{Required: []string{"tier"}})
// ... send the challenge, receive `signed` ...
session, err := aud.OpenSession(ctx, signed)
// send session.Accepted() to the caller.

// Check the claims of the open through your RP, for the session's caller.
checks, err := regularrp.VerifyApplicationClaims(ctx, rpTransport, session.Caller(), signed.Claims)
tier, ok := regularrp.ApplicationClaimVerified(checks, signed.Claims, session.Caller(), "tier")

// For each call:
call, err := aud.VerifyCall(ctx, session, envelope.Auth, envelope.Service, envelope.Op, envelope.Payload)
```

`OpenSession` does the checks that need no keys first. Thus an open with a
bad audience, challenge, time, or session id causes no RP call.

Stale keys: when the RP cannot refresh the caller's keys, `CachedResolver`
gives the last verified keys with `FreshnessStale`. A key that the home
domain revoked since the last fetch can be in that result. Thus
`OpenSession` refuses a stale result (`ErrAppSessionStaleKeys`). Set
`AllowStaleKeys` only when you accept that risk.

What the audience must store:

- Each issued challenge, until it is used or expires (`ChallengeStore`).
  `OpenSession` takes the challenge from the store before it checks
  anything else, so each challenge is used one time.
- A replay window for each session (`ReplayStore`), keyed by
  `session.ReplayKey()`. The key includes the caller and the instance. A
  database store keeps the two values of `ReplayWindow.Parts()` and updates
  them in one transaction.
- The verified session, if you need it in more than one request:
  `session.ToAudienceStorage()` and `RestoreSessionFromAudienceStorage`.
  The bytes are the same as the Rust stored form.

Warning: `RestoreSessionFromAudienceStorage` does not verify a signature.
It trusts the stored bytes. Keep them only in storage that you control.
Never take them from a request.

The in-memory stores (`MemoryChallengeStore`, `MemoryReplayStore`) work for
one process. When more than one process serves the audience, use stores
that all processes share.

## What this package does not do

It never submits an addition, renewal, or revocation request over the
network. It only builds and signs the request. Submit the request with the
generated `api.ApplicationKeysClient`.

It never verifies an incoming addition, renewal, or revocation request as
a home domain would. `VerifyAddition` and `VerifyRenewal` exist for the
application's own sanity checks and for the conformance test. A home
domain runs its own admission checks server-side.

It never holds or sends a private key on the application's behalf beyond
the calling process. Every signing function takes key material in and
returns signed bytes out.

## Testing

```sh
go build ./...
go vet ./...
go test ./...
gofmt -l .
```

- `conformance_test.go` replays every application-key vector in
  `sdks/regular-rp/conformance/` against this package's `Verify*` and
  `OpenChallenge` functions: 4 attestation cases, 7 addition cases, 3
  renewal cases, 4 revocation cases, and 9 sealed-challenge cases — 27
  cases total, positive and negative. See that directory's `README.md` for
  what each case proves.
- `channelbinding_test.go` replays
  `sdks/local-rp/conformance/channel_binding.json`: the bind frame, both
  binding payloads, the server proof, and the negative cases (another
  exporter, the wrong role, a key that is not in the fingerprint set).
- `transport_test.go` runs the channel binding against a loopback TLS 1.3
  server with a throwaway certificate: a good proof, a relayed proof (wrong
  exporter), the wrong role, a fingerprint that is not in the DNS set, the
  wrong domain, and an unexpected client domain. For each refused proof, it
  checks that the transport sends no request. It also checks that a TLS 1.2
  server is refused.
- `pq_test.go` checks ML-DSA-65 and X-Wing against the known-answer vectors
  in `crates/liblinkkeys/tests/data/pq_known_answers.json`, hedged signing,
  the classical sunset, and that the sealing side gives exactly the bytes of
  the sealed-challenge vector.
- `pqmigration_test.go` moves an instance with three Ed25519 keys and one
  X25519 key to post-quantum keys against a fake home domain. The fake
  domain checks each request with `VerifyAddition` and `VerifyRevocation`.
  The test also stops the move in the middle and continues it, and checks
  the sunset refusal.
- `browserflow_test.go` tests the authorize form, the HTML page, the POST
  callback, the GET fallback, and the pending-login cookie.
- `keyring_test.go` builds and signs an addition, a renewal, and a
  revocation with this package's own `Sign*` functions, then verifies each
  with this package's own `Verify*` functions. The conformance suite proves
  this package agrees with the Rust reference. This test additionally
  proves the signing side and the verifying side agree with each other.
- `resolver_test.go` tests `CachedResolver` against a fake transport: the
  three freshness states (fresh, refreshed, stale) across TTL expiry and a
  simulated RP outage, bounded eviction under a low `MaxEntries`, cache
  isolation between instances that differ in only one identifier field, and
  singleflight coalescing of concurrent resolves for one instance.
- `actas_conformance_test.go` replays the four `act_as_*.json` files:
  every positive, negative, and policy case of scope sets (with per-case
  audience keys and revoked-key policy), handle claims, grant requests,
  refresh requests, grants, revocations, and credentials; the terms
  arithmetic; and the exact bytes that a grantee signs, for an application
  grantee and for a local-RP grantee. The SDK signs in hedged mode. Thus
  the test verifies each hedged signature, then puts the deterministic
  signature of the same key in its place and compares the bytes with the
  vector.
- `actas_test.go` signs and then verifies with this package only. It tests
  multi-signature scope sets, the refusal text, both revoked-key policies,
  `AttestedKeyRefs`, handle claims, and `RefreshGrant` and
  `ResolveGrantRevocations` against a fake transport.
- `appsession_conformance_test.go` replays every case of
  `application_session.json` and `application_claims.json`: the signed
  bytes, each positive and negative case, the request digest, the auth
  text, the replay window, application-claim verification and the
  claims request, the user-claim cross-check, and claim selection.
- `appsession_test.go` signs and verifies with this package only: each
  open and call refusal, the stored form, the replay window, the auth text,
  and the caller counter under concurrent use.
- `appsession_roundtrip_test.go` opens a session from a Go caller to a Go
  audience through a `CachedResolver` over a fake RP. It also tests the
  stale-key rule, the stores, and `VerifyApplicationClaims`.
  These tests open no network connection. Only `transport_test.go` opens
  loopback connections.

Run `go test ./... -race` for the concurrency-sensitive resolver and
session tests. It passes clean.

## `tools.sh` wiring

From the repository root:

```sh
./tools.sh test-regular-rp-go
```
