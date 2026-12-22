# Application Claims

> **Status: Reserved.** Implemented in the reference server and in the
> regular-RP Go SDK, with conformance vectors in
> `sdks/regular-rp/conformance/application_claims.json`. The other SDKs do
> not implement it yet. It stays Reserved until more implementations consume
> the vectors and the design is reviewed in use. It MAY change. An
> implementation MUST NOT rely on anything here for interoperability, and no
> conformance level includes it.

## Problem

A claim (`../claims.md`) is about a user. An application also has facts that
other applications want to know: its display name, its homepage, its
publisher. A user claim cannot carry such a fact, because its subject is a
user.

## Principle *(Rationale)*

An application claim is a fact that the home domain of the application signs.
It is not a permission (invariant I-6). The audience decides what the fact
means.

The application holds its claims and gives them to an audience directly. The
home domain is not in that path. Thus the home domain cannot take a claim back
from an audience. A short, signed life is the only limit. Every application
claim MUST have an expiry.

## Subject

The subject is an `ApplicationRef`, the identity that an application-key
attestation binds ([`../application-keys.md`](../application-keys.md) §1):

```text
ApplicationRef = {
    subject_user_id: text,   ;; the account of the application
    subject_domain: text,    ;; the home domain of that account
    application_id: text
}
```

There is no instance in the subject. All instances of one application share
its claims.

## Structure

```text
ApplicationClaim = {
    claim_id: text,
    application: ApplicationRef,
    claim_type: text,
    claim_value: bytes,
    signatures: [* ClaimSignature],
    attested_at: timestamp,
    expires_at: timestamp
}
```

`attested_at` and `expires_at` are signed. Both MUST be whole seconds.
`expires_at` MUST be after `attested_at`.

Application claim types are a separate registry. A user claim type and an
application claim type with the same name are different things.

## Domain separation

| Tag | Signed by | Covers |
| --- | --- | --- |
| `linkkeys-application-claim-v1alpha` | A signing domain | The tuple below |
| `linkkeys-application-claims-request-v1alpha` | An application signing key | `ApplicationClaimsRequest` bytes |

The `-v1alpha` suffix is the protocol epoch (invariant I-8).

## What a signature covers

Each signature covers the deterministic CBOR encoding of this nine-element
array:

```text
["linkkeys-application-claim-v1alpha",
 claim_id,
 claim_type,
 claim_value,                    ; as a CBOR byte string
 "{subject_user_id}@{subject_domain}",
 application_id,
 signing_domain,                 ; the attestor for THIS signature
 expires_at,                     ; integer, Unix seconds
 attested_at]                    ; integer, Unix seconds
```

This is the construction of a user claim ([`../claims.md`](../claims.md) §2)
with two differences: the tag, and the `application_id` element after the
subject. Thus a signature over a user claim never verifies as an application
claim, and a signature over an application claim never verifies as a user
claim. The conformance vectors have a negative case in each direction.

As for a user claim, the payload names its own signing domain. A verifier MUST
make the payload one time for each distinct signing domain.

## Verification

A verifier MUST do these checks in this sequence. The first failure refuses
the claim.

1. The expected application comes from authoritative context: a verified
   application session ([`application-sessions.md`](application-sessions.md))
   or the configuration of the verifier. It MUST NOT come from the claim. The
   `application` of the claim MUST equal it in all three fields.
2. The signed times MUST be whole seconds. `expires_at` MUST be after
   `attested_at`, and by not more than 2592000 seconds (30 days). The verifier
   refuses a longer life, because the key rule looks at `attested_at` and a
   claim has no revocation check. `Rp/verify-application-claims` reports this
   refusal as `bad_timestamp`.
3. The claim MUST have one or more signatures.
4. Each distinct signing domain MUST have one signature by a key of that
   domain that was a valid signing key at `attested_at` (the quorum rule of
   [`../claims.md`](../claims.md) §3.1, with the time of
   [`../claims.md`](../claims.md) §5). A key that expired or was revoked after
   `attested_at` does not make the claim invalid (invariant I-7).
5. The home domain of the application (`application.subject_domain`) MUST be
   one of the signing domains. A claim that only other domains signed is not
   an application claim of that application.
6. The current time MUST NOT be after `expires_at`.

When the keys of a signing domain are not available, the verifier MUST report
that outcome separately from a failure ([`../claims.md`](../claims.md) §3.3).

### Per-domain result *(Rationale)*

The reference RP server returns one result for each claim, in the shape of its
user-claim check: a subject status (`wrong_subject` for a claim about a
different application), one entry for each signing domain, and `verified`.
`verified` is true only when all six checks pass. When the home domain did not
sign, there is no entry for it, and `verified` is false.

## Lifetime and renewal

The home domain MUST set `expires_at` on each copy. It SHOULD sign a new copy,
with the same `claim_id` and new times, when the application reads its claims
and less than half of the life of the stored copy remains. Thus a read never
returns an expired copy.

The reference server uses a default life of one day and permits at most 30
days.

## Request for own claims

An application instance can read its own claims with no other credential. It
sends a `SignedApplicationClaimsRequest` to its home domain:

```text
ApplicationClaimsRequest = {
    application: ApplicationRef,
    instance_id: text,
    requested_at: timestamp,
    nonce: bytes                 ;; 16 to 64 bytes
}

SignedApplicationClaimsRequest = {
    request: bytes,              ;; CBOR(ApplicationClaimsRequest)
    signature: ApplicationKeySignature
}
```

The signature covers `CBOR([tag, request_bytes])`, the construction of
[`../application-keys.md`](../application-keys.md) §2, with the request tag.

The home domain MUST refuse the request unless all of these are true:

- The application is of this domain.
- `application_id` and `instance_id` are valid identifiers, and the nonce is
  16 to 64 bytes.
- `requested_at` is within the permitted clock skew of the current time.
- The signing key is a `sign` key of that instance in the records of the
  home domain, with a signing algorithm (`ml_dsa_65`, or `ed25519` before the
  classical sunset, [`../keys.md`](../keys.md) §3.1). It is not revoked and not expired.
- The signature verifies.
- The nonce was not used before by that instance, within the time that
  `requested_at` stays acceptable.

The home domain SHOULD give one answer for each refusal, so that a caller
cannot find which applications and instances exist.

## Selection *(Rationale)*

An audience MAY ask for claim types with an `ApplicationClaimRequest`
(`required` and `optional` lists). The caller gives a claim when its type is
requested, the caller permits the type for that audience, and the caller holds
the claim. The caller decides what it gives. The audience decides what to do
when a required claim is absent.

## Open questions

- Whether the claim-type registry, or part of it, becomes a shared vocabulary
  across domains.
- Whether a second domain that co-signs an application claim needs its own
  rules, beyond the per-domain quorum.
- Whether a revocation of an application claim is necessary, or a short life
  is sufficient.
- Whether an audience can ask the home domain for the current claims of an
  application, without the application in the path.
