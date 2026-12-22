# Application sessions

An application session lets one application call a second application as
itself. No user is in the call. The application that calls is the caller. The
application that receives the call is the audience.

The caller proves its identity one time, when it opens the session. Then it
signs each request. The proof binds to the request, not to the connection.

This guide is for application developers. The wire types are in the CSIL
section "Application sessions". The protocol page is
[`spec/reserved/application-sessions.md`](spec/reserved/application-sessions.md).
The reference code is `crates/liblinkkeys/src/application_session.rs` (Rust)
and `sdks/regular-rp/go/appsession*.go` (Go).

Do not use an act-as presentation for this call. An act-as presentation needs
a grant from a user. See [Act-as grants](act-as-grants.md).

## Parts

| Part | What it does |
| --- | --- |
| The caller | An application instance with enrolled application keys (see [Application keys](application-keys.md)). It signs the session open and each call with one ML-DSA-65 `sign` key. |
| The home domain of the caller | It attests the keys of the caller. It signs the application claims of the caller (see [Application claims](application-claims.md)). It is not in the path of a call. |
| The audience | The application that receives the calls. It makes challenges, verifies the open, keeps the session, and verifies each call. |
| The RP server of the audience | It resolves the attested keys of the caller (`Rp/resolve-application-keys`). It verifies the claims of the caller (`Rp/verify-application-claims`). |

The LinkKeys server does not serve the session messages. The audience serves
them in its own protocol. The CSIL types are the same for each audience.

## The four steps

```
Caller                                  Audience                    RP server of the audience
  |  ask for a challenge  ------------------>|                                 |
  |<---- ApplicationSessionChallenge --------|                                 |
  |  SignedApplicationSessionOpen  --------->|                                 |
  |  (with application claims)               |  resolve caller keys ---------->|
  |                                          |  verify claims ---------------->|
  |<---- ApplicationSessionAccepted ---------|                                 |
  |  request + SignedApplicationCall  ------>|                                 |
  |  (one for each request)                  |                                 |
```

### 1. The audience makes a challenge

The audience makes an `ApplicationSessionChallenge`:

- `audience`: its own `ApplicationRef`, from its configuration.
- `challenge`: 32 random bytes.
- `expires_at`: a short time. The Go SDK uses 5 minutes.
- `requested_claims`: optional. The application claim types that the audience
  asks for, `required` and `optional`.

The audience stores the challenge until it is used or until it expires.

### 2. The caller signs a session open

The caller makes sure that the `audience` in the challenge is the application
that it wants to call. It takes that value from its own configuration. The Go
SDK refuses a challenge for a different audience.

The caller makes an `ApplicationSessionOpen`:

- `caller`: its own `ApplicationRef`.
- `instance_id`: the instance that signs.
- `audience`: the `ApplicationRef` of the audience.
- `challenge`: the challenge bytes.
- `session_id`: 16 to 32 random bytes that the caller makes.
- `opened_at`: the current time, in whole seconds.
- `expires_at`: the session expiry that the caller asks for. It must be after
  `opened_at`.

The caller signs `CBOR([tag, open_bytes])` with an ML-DSA-65 `sign` key of
its instance. The tag is `linkkeys-application-session-open-v1alpha`.

The caller selects the claims to give. It gives a claim when all of these
conditions are true:

- The audience asks for the type of the claim.
- The caller permits that type for this audience.
- The caller holds the claim.

The caller takes the types in request order, required types first. The
claims are not under the signature of the caller. Each claim has the
signatures of the home domain.

The caller sends the `SignedApplicationSessionOpen`: the open bytes, the
signature with its key ID, and the claims.

### 3. The audience verifies the open

1. Remove the challenge from the store before any other check. Remove it
   whatever the result. Thus each challenge is used one time.
2. Read the caller and the instance from the open without trust
   (`peek_session_open`). Use these values only to find the keys.
3. Do the checks that need no keys first. Thus a bad open causes no call to
   the RP server. The Go SDK does this.
4. Resolve the keys of the caller instance through your RP server
   (`Rp/resolve-application-keys`). Build the verified key set.
5. Verify the open (`verify_session_open`). See "Audience checks".
6. Check the claims with `Rp/verify-application-claims`. Use the caller of the
   verified session as the expected application. Never use the application
   that a claim names.
7. Store the session. Send `ApplicationSessionAccepted` with the session
   expiry.

The session expiry is the earlier of the `expires_at` of the caller and
`opened_at` plus the longest session that the audience accepts. The caller
refuses an answer with a later expiry than it asked for.

### 4. The caller signs each request

For each request, the caller makes an `ApplicationCall`:

- `session_id`: the session ID.
- `counter`: 1 for the first call. Each call uses a new value. The value only
  increases.
- `request_digest`: the digest of the request. See "The request digest".
- `called_at`: the current time, in whole seconds.

The caller signs `CBOR([tag, call_bytes])` with the key that signed the open.
The tag is `linkkeys-application-call-v1alpha`. Then it sends the
`SignedApplicationCall` with the request.

The audience verifies the call (`verify_call`). Then it gives the counter to
the replay window of the session. It refuses the call if the window refuses
the counter. Then it decides what the caller can do.

## Audience checks

### The session open

`verify_session_open` does these checks in this sequence. The first failure
refuses the open.

1. `audience` is the own application of the audience. All three fields must
   be equal.
2. `challenge` is the issued challenge (constant-time compare). The challenge
   has not expired.
3. `opened_at` is within the clock skew of the current time.
4. `expires_at` is after `opened_at`. The session expiry (see step 3 of "The
   four steps") is after the current time.
5. `session_id` is 16 to 32 bytes.
6. The signing key is in the verified key set of the caller instance. It is
   a `sign` key with ML-DSA-65, or Ed25519 before the classical sunset
   (2027-01-21). The session keeps the algorithm of the key, and each call
   verifies with it. Its attestation names the caller application and the
   instance. The key is not revoked. The key and its attestation are not
   expired.
7. The signature verifies under `linkkeys-application-session-open-v1alpha`.

### Each call

`verify_call` does these checks in this sequence:

1. The session has not expired.
2. The `session_id` of the call is the session ID (constant-time compare).
3. The key ID of the signature is the key ID that signed the open.
4. The signature verifies under `linkkeys-application-call-v1alpha` with the
   public key of the session.
5. `request_digest` is the digest that the audience calculates from the
   request it received (constant-time compare).
6. `called_at` is not more than the clock skew in the future. It is not older
   than the maximum call age plus the clock skew.
7. The counter is 1 or more.

`verify_call` does not check replay. The audience must give the counter to the
replay window after `verify_call` and before it acts on the call.

### The replay window

The replay window is 64 counters wide. It accepts a counter that is higher
than all counters it saw. It also accepts a lower counter that is inside the
window and that it did not see. HTTP requests can arrive out of sequence, so
this is necessary. It refuses a counter that it saw, a counter older than the
window, and 0.

## What the audience must store

| Item | Life | Rule |
| --- | --- | --- |
| Each issued challenge | Until used or expired | Use each challenge one time. Remove it when an open names it. |
| Each verified session | Until the session expiry | Keep it in storage that only the audience writes. |
| One replay window for each session | Until the session expiry | Two numbers: the highest counter and a 64-bit map. Read and update them in one transaction. |

The caller chooses the session ID. Thus two callers can use the same session
ID. Key each session and each replay window by the caller, the instance, and
the session ID together. The Go SDK does this (`session.ReplayKey()`).

When more than one process serves the audience, use storage that all
processes share. The in-memory stores of the Go SDK work for one process only.

### Warning: session storage

The stored form of a session (`to_audience_storage` in Rust,
`ToAudienceStorage` in Go) is not secret and not signed. A person who can
change these bytes can make a session for any caller.

- Keep the bytes only in storage that only the audience writes, for example
  its own database.
- Never take the bytes from a request.
- Do not give the bytes to a client in clear form, for example in a cookie.
  Before you give them to a client, encrypt and authenticate them with a key
  of the audience.

The restore function checks only the form of the bytes. It cannot find forged
bytes. A restored replay window has the same rule.

## The request digest

`request_digest` binds a signature to one request.

For a CSIL-RPC request, the digest is SHA-256 of the deterministic CBOR
encoding of `[service, op, payload]`. `service` and `op` are text strings.
`payload` is a byte string. Use `csil_rpc_request_digest` (Rust) or the
`AuthText` and `VerifyCall` functions (Go).

The digest covers the service, the operation, and the payload. It does not
cover other fields of the envelope.

For a request in a different protocol, the audience defines the digest. The
CSIL definition is SHA-256 of the request. All callers of that audience must
use the same definition.

## The `auth` text

In a CSIL-RPC envelope, the `auth` field carries the signed call as text:

```
lkapp1.<base64url of CBOR(SignedApplicationCall), no padding>
```

`encode_call_auth` and `decode_call_auth` (Rust) make and read this text. A
text that does not start with `lkapp1.` is not a signed call. Decoding does
not verify the call.

## Why the proof binds to the request

The proof is in the request, not in the TLS connection. Thus:

- It is the same on TCP and on HTTPS.
- It passes through a proxy that ends TLS.
- A different connection cannot use a signed call for a different request,
  because the digest and the counter are signed.

## Origin is not authority

A valid session proves that the caller instance sent the call. It does not
give the caller a permission. The audience decides what the caller can do,
with its own policy.

Identify the caller by the account UUID, the home domain, and the application
ID together. The application ID alone is not sufficient. Any account can
enroll an application with the same application ID.

## Stale key results

When the RP server cannot get new keys from the home domain of the caller, it
can send the last verified keys and mark them stale. A key that the home
domain revoked after the last fetch can be in a stale result.

The Go SDK refuses a stale result at the open (`ErrAppSessionStaleKeys`). Set
`AllowStaleKeys` only when you accept that risk. In Rust, the audience makes
this decision before it builds the key set.

The audience resolves the keys only at the open. The calls of a session use
the key from the open. A key revoked during a session works until the session
expires. Keep the longest session short. The Go SDK default is 3600 seconds.

## Negative cases to test

Test that the audience refuses each of these cases.

The open:

- A different audience.
- A different challenge, an expired challenge, and a challenge used a second
  time.
- `opened_at` too old, and `opened_at` in the future.
- `expires_at` not after `opened_at`.
- A session ID of 15 bytes, and of 33 bytes.
- An unknown key, an `agree` key, a revoked key, an expired key, and an
  expired attestation.
- A key of a different instance or a different application.
- A bad signature, and changed open bytes.
- A signature under a different tag (the act-as presentation tag, the call
  tag).
- A stale key result, when your policy refuses it.

The calls:

- An expired session.
- A different session ID.
- A different key of the same instance.
- A bad signature, and changed call bytes.
- A signature under the session-open tag.
- A different request digest.
- `called_at` too old, and `called_at` in the future.
- Counter 0, and a negative counter.
- A counter used a second time, and a counter older than the window.

The claims:

- A claim about a different application (`wrong_subject`).
- A claim that the home domain of the caller did not sign.
- An expired claim.

The conformance vectors `sdks/regular-rp/conformance/application_session.json`
and `application_claims.json` have these cases. See the
[conformance README](../sdks/regular-rp/conformance/README.md).

## An application that can use only HTTPS

Some applications cannot open a TCP connection to an RP server. Such an
application talks HTTPS to its own LinkKeys RP server on `POST /csil/v1/rpc`.
It uses an API key with the `api_access` relation.

- `Rp/resolve-application-keys` and `Rp/verify-application-claims` work on
  `/csil/v1/rpc`. The RP server makes the server-to-server calls to other
  domains over TCP.
- On a headless RP server, set `HEADLESS_APPLICATION_RPC=true` (Helm
  `server.headlessApplicationRpc`). See [Deploy a relying party](DEPLOYING-RP.md).
- A caller gets its claims on HTTPS with `Account/list-my-application-claims`
  (API key) or `ApplicationClaims/get-claims` (application key) at its home
  domain.
- The session messages and the calls go between the two applications, in the
  protocol of the audience. That protocol can be HTTPS.

The RP server itself must have outbound TCP to other domains.

## Library functions

| Step | Rust (`liblinkkeys::application_session`) | Go (`regularrp`) |
| --- | --- | --- |
| Make a challenge | Audience code | `Audience.Challenge` |
| Sign the open | `sign_session_open` | `OpenCallerSession` |
| Select the claims | `application_claims::select_claims_for_request` | `SelectClaimsForRequest` |
| Verify the open | `peek_session_open`, `verify_session_open` | `Audience.OpenSession` |
| Sign a call | `sign_call`, `csil_rpc_request_digest`, `encode_call_auth` | `CallerSession.AuthText` |
| Verify a call | `decode_call_auth`, `verify_call`, `ReplayWindow` | `Audience.VerifyCall` |
| Store a session | `to_audience_storage`, `restore_from_audience_storage` | `ToAudienceStorage`, `RestoreSessionFromAudienceStorage` |

The other SDKs do not have these functions yet.
