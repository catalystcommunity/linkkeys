# Application Sessions

> **Status: Reserved.** Implemented in the reference library and in the
> regular-RP Go SDK, with conformance vectors in
> `sdks/regular-rp/conformance/application_session.json`. The other SDKs do
> not implement it yet. It stays Reserved until more implementations consume
> the vectors and the design is reviewed in use. It MAY change. An
> implementation MUST NOT rely on anything here for interoperability, and no
> conformance level includes it.

## Problem

An application (the caller) must call a second application (the audience) as
itself. No user is in the call. An act-as grant
([`act-as-grants.md`](act-as-grants.md)) does not apply, because it needs a
user.

## Principle *(Rationale)*

- The caller proves its identity with its attested application keys
  ([`../application-keys.md`](../application-keys.md)). It proves one time,
  when it opens a session, and then signs each request.
- The proof binds to the request, not to the connection. It is the same on
  every transport, and it passes through a proxy that ends TLS.
- The home domain of the caller is not in the path of a call. The audience
  verifies with public, cacheable material only.
- A valid session proves the origin of a call. It gives no authority
  (invariant I-6). The audience decides what the caller can do.

The audience serves these messages in its own application protocol. This page
defines the types and the signatures, not the transport.

## Structures

```text
ApplicationSessionChallenge = {
    audience: ApplicationRef,
    challenge: bytes,                ;; 32 random bytes
    expires_at: timestamp,
    ? requested_claims: ApplicationClaimRequest
}

ApplicationSessionOpen = {
    caller: ApplicationRef,
    instance_id: text,
    audience: ApplicationRef,
    challenge: bytes,
    session_id: bytes,               ;; 16 to 32 random bytes, made by the caller
    opened_at: timestamp,
    expires_at: timestamp
}

SignedApplicationSessionOpen = {
    open: bytes,                     ;; CBOR(ApplicationSessionOpen)
    signature: ApplicationKeySignature,
    claims: [* ApplicationClaim]     ;; not under the caller signature
}

ApplicationSessionAccepted = {
    expires_at: timestamp            ;; not later than the caller asked for
}

ApplicationCall = {
    session_id: bytes,
    counter: int,                    ;; starts at 1; each value used one time
    request_digest: bytes,
    called_at: timestamp
}

SignedApplicationCall = {
    call: bytes,                     ;; CBOR(ApplicationCall)
    signature: ApplicationKeySignature
}
```

`ApplicationClaim` and `ApplicationClaimRequest` are defined in
[`application-claims.md`](application-claims.md).

## Domain separation

| Tag | Signed by | Covers |
| --- | --- | --- |
| `linkkeys-application-session-open-v1alpha` | Caller application key | `ApplicationSessionOpen` bytes |
| `linkkeys-application-call-v1alpha` | Caller application key | `ApplicationCall` bytes |

Each signature covers the deterministic CBOR encoding of the two-element array
`[tag, payload_bytes]`, the construction of
[`../application-keys.md`](../application-keys.md) §2. The `-v1alpha` suffix
is the protocol epoch (invariant I-8).

## Flow

1. The audience makes an `ApplicationSessionChallenge` with its own
   `ApplicationRef` and 32 random bytes. It stores the challenge.
2. The caller MUST check that the `audience` of the challenge is the
   application that it intends to call. It signs an `ApplicationSessionOpen`
   with a `sign` key of its instance (`ml_dsa_65`; `ed25519` only before the
   classical sunset, [`../keys.md`](../keys.md) §3.1). It attaches the application
   claims that it gives.
3. The audience reads `caller` and `instance_id` without trust, resolves the
   attested keys of that instance, and verifies the open (see "Verifying an
   open"). It verifies each claim with the caller of the verified session as
   the expected application. It answers with `ApplicationSessionAccepted`.
4. For each request, the caller signs an `ApplicationCall` with the key that
   signed the open. The audience verifies each call (see "Verifying a call").

## Verifying an open

The audience MUST remove the challenge from its store before it verifies the
open, whatever the result. Each challenge is used one time.

The audience MUST do these checks in this sequence. The first failure refuses
the open.

1. `audience` equals the own `ApplicationRef` of the audience, from its
   configuration, in all three fields.
2. `challenge` equals the issued challenge (constant-time compare), and the
   challenge has not expired.
3. `opened_at` is within the permitted clock skew of the current time.
4. `expires_at` is after `opened_at`. The session expiry is the earlier of
   `expires_at` and `opened_at` plus the longest session that the audience
   accepts, in whole seconds. The session expiry is after the current time.
5. `session_id` is 16 to 32 bytes.
6. The key named by `signed_by_key_id` is in the verified key set of the
   caller instance ([`../application-keys.md`](../application-keys.md) §3.1).
   It is a `sign` key with a signing algorithm (`ml_dsa_65`, or `ed25519`
   before the classical sunset). Its attestation names `caller` and
   `instance_id`. It is not revoked. The key and its attestation are not
   expired at the current time.
7. The signature verifies under the session-open tag.

The verified session holds the caller, the instance, the key ID, the
algorithm of the key, the public key, the session ID, and the session expiry.
Each call verifies with that algorithm.

The caller MUST refuse an `ApplicationSessionAccepted` whose `expires_at` is
later than it asked for.

## Verifying a call

The audience MUST do these checks in this sequence. The first failure refuses
the call.

1. The session has not expired.
2. `session_id` equals the session ID (constant-time compare).
3. `signed_by_key_id` equals the key ID of the session.
4. The signature verifies under the call tag with the public key of the
   session.
5. `request_digest` equals the digest that the audience calculates from the
   request that it received (constant-time compare).
6. `called_at` is not more than the clock skew in the future, and not older
   than the maximum call age of the audience plus the clock skew.
7. `counter` is 1 or more.

Then the audience MUST give the counter to the replay window of the session,
and refuse the call if the window refuses it.

### Replay window

The window is 64 counters wide. It accepts a counter higher than each counter
it saw. It accepts a lower counter inside the window that it did not see. It
refuses a counter that it saw, a counter older than the window, and 0.

Requests over HTTP can arrive out of sequence. A strict "higher than the last"
rule would refuse good calls.

The caller chooses `session_id`, so two callers can choose the same value. The
audience MUST key each session and each window by the caller, the instance,
and the session ID together.

## Request digest

For a CSIL-RPC request, `request_digest` is SHA-256 of the deterministic CBOR
encoding of `[service, op, payload]`, where `service` and `op` are text
strings and `payload` is a byte string. It does not cover other envelope
fields.

For a request in a different protocol, the audience defines the digest. All
callers of that audience MUST use the same definition.

## The `auth` text

In a CSIL-RPC envelope, the `auth` field carries a `SignedApplicationCall` as
the text `lkapp1.` followed by the base64url encoding, with no padding, of its
CBOR encoding.

## Revocation

The audience resolves the caller keys at the open only. A key revoked during a
session can sign calls until the session expires. The longest session that the
audience accepts bounds this time. A revocation is not retroactive
(invariant I-7): calls verified before it stay verified.

A verifier that receives a key set marked stale (the last verified records,
because the home domain did not answer) MUST decide whether to accept it. A key
revoked after that fetch can be in the set.

## Open questions

- Whether the audience needs a signed `ApplicationSessionChallenge`, so that a
  caller can show which audience asked.
- Whether the audience should resolve the caller keys again during a long
  session.
- Whether the request digest should cover more of the CSIL-RPC envelope.
- A transport binding for the challenge and the open, so that audiences do not
  each define one.
