# Application keys — conformance vectors

This directory is the shared test suite for the application-key protocol
(`docs/spec/application-keys.md`) in every LinkKeys SDK, in every language. It is
generated once from the Rust `liblinkkeys` implementation
(`crates/liblinkkeys/src/application_keys.rs`) and checked into every SDK's
test run unchanged. If your SDK passes every case (positive AND negative) in
every file here, its wire constructions and verification rules are
conformant.

Application keys are a **regular-RP** concern: an application instance (e.g.
Tinku) enrolls, renews, and revokes its own signing/key-agreement keys through
its regular RP, and any RP (including a DNS-less one) reads and verifies
attestations anonymously. That is why these vectors live in a sibling
directory to `sdks/local-rp/conformance/` rather than inside it — the two
protocols are independent and this directory does not depend on that one.

**Authority**: `docs/spec/application-keys.md` is the normative
specification. This README describes the JSON schema of the vectors; the
design doc is the source of truth for *why* the rules are the way they are.
If the two ever disagree, the specification and `application_keys.rs` win and
this file (or the generator) has a bug.

**Consumer zero**: `crates/liblinkkeys/tests/application_key_conformance.rs`
reads these same files and verifies every case against the real Rust
implementation, as part of the normal `cargo test -p liblinkkeys` run. That
test is the best worked example of "how to consume these vectors" available,
independent of language.

## Conventions used throughout

- **Hex fields** (any key ending `_hex`) are lowercase hex, no `0x` prefix,
  no separators — decode with any standard hex decoder.
- Every case that is expected to fail carries `"expected_valid": false` and
  lives under `negative_cases[]` (never `cases[]`). Your SDK's assertion
  should simply be: attempt the operation, check whether it succeeded, and
  require that outcome to match `expected_valid`. Exact error *types* are
  intentionally not part of the contract — only pass/fail is portable.
- All key material in every file is **fixed, publicly-known, test-only**.
  The seeds are literally repeated-byte constants (e.g. 32 bytes of `0x01`).
  Never reuse any key from this directory for anything real.
- All timestamps are fixed RFC3339 constants baked into the generator, not
  wall-clock time — **except** domain signing key expiry, which the Rust
  implementation deliberately checks against wall-clock time
  (`crypto::signing_key_validity`, via `assertions::check_signing_key_valid`)
  rather than an injected `now`. Domain signing keys in these vectors
  therefore carry a far-future `expires_at` (year 2126) so the vectors do
  not go stale. Application key (`ApplicationKeyRef`) validity, by contrast,
  IS checked against an explicit injected `now` everywhere — that `now` and
  its `skew_seconds` are published alongside each case that needs them.
- Regenerating the vectors is deterministic (see "Regenerating" below) — the
  same run always produces byte-identical files.
- **Algorithms.** All signing keys are ML-DSA-65 (FIPS 204, pure mode, empty
  context string; `algorithm` = `ml_dsa_65`). All key-agreement (`agree`)
  keys are X-Wing (ML-KEM-768 + X25519, draft-connolly-cfrg-xwing-kem-06;
  `algorithm` = `x_wing`). Each private key is a 32-byte seed, so
  `private_key_hex` equals `seed_hex`. An ML-DSA-65 public key is 1952 bytes
  and a signature is 3309 bytes. An X-Wing public key is 1216 bytes and a
  ciphertext is 1120 bytes.
- **Signatures in these files are deterministic.** The generators sign with
  the FIPS 204 deterministic variant (`rnd` = 32 zero bytes), so that the
  files do not change. Production signers use the hedged variant (random
  `rnd`). A verifier accepts both. If your SDK signs in hedged mode, do not
  compare your signature bytes with `signature_hex`: compare the unsigned
  bytes, and verify both signatures.
- **No classical key is ever added.** A new application key or device key
  must be ML-DSA-65 (or X-Wing for an `agree` key). The files have negative
  cases for an Ed25519 new key, which is refused at any time.

## The five signature contexts

Every signed structure in this protocol is verified over
`CBOR([tag: tstr, payload: bstr])` — the same two-element CBOR array pattern
`local_rp::envelope_signature_input` uses (`application_keys.rs` reuses that
exact function), **except** `ApplicationKeyRevocation`, whose signed payload
is built from the revocation's own fields rather than from stored bytes (see
`application_key_revocation.json` below). A signature over one structure must
**never** verify as another — `application_key_attestation.json` includes a
"wrong domain-separation tag" negative case proving exactly this.

| Structure | Tag |
|---|---|
| Attestation | `linkkeys-application-key-attestation-v1alpha` |
| Addition (quorum) | `linkkeys-application-key-addition-v1alpha` |
| Possession proof (new/target key) | `linkkeys-application-key-possession-v1alpha` |
| Renewal (sibling quorum) | `linkkeys-application-key-renewal-v1alpha` |
| Revocation (sibling quorum) | `linkkeys-application-key-revocation-v1alpha` |

The possession tag is deliberately distinct from the addition and renewal
tags: the same payload bytes are signed by the new/target key (proving
possession) and by the authorizing quorum (proving authorization), and a
shared tag would let one signature be presented as the other. Two of this
directory's negative cases (`quorum_signature_as_possession_proof` in
`application_key_addition.json`) exist specifically to catch an SDK that
merges these two tags.

## File-by-file schema

### `application_key_attestation.json`

The home domain's short-lived, per-key attestation.

```
tag                        — ATTESTATION_TAG
attestation_lifetime_seconds — DEFAULT_ATTESTATION_LIFETIME_SECONDS (86400)
instance                   — {subject_user_id, subject_domain,
                               application_id, instance_id}
domain_signing_key         — ML-DSA-65, seed/private/public/fingerprint
application_key            — the ML-DSA-65 key being attested
attestation                — {attested_at, attestation_expires_at}
attestation_cbor_hex        — exact deterministic CBOR of ApplicationKeyAttestation
signature_input_cbor_hex    — CBOR([ATTESTATION_TAG, attestation_cbor_hex])
signed                     — {attestation_cbor_hex, signatures: [{domain,
                               signed_by_key_id, signature_hex}]}
domain_keys                 — the verifier's DomainPublicKey list
expected_domain             — the domain to verify against
```

`cases[]` (1): the domain-signed attestation verifies against `domain_keys`
with `expected_domain`.

`negative_cases[]` (3):

- `wrong_domain_separation_tag` — the exact same attestation bytes, but
  signed under `ADDITION_TAG` instead of `ATTESTATION_TAG`.
- `tampered_attestation_byte` — last byte of the attestation CBOR flipped,
  original signature reused. (This may also break CBOR/UTF-8 decoding itself,
  depending on which byte is hit — either outcome is an acceptable "not
  valid" result; your SDK only needs to fail, not fail a specific way.)
- `attestation_for_different_subject_domain` — a genuinely-signed attestation
  whose `subject_domain` field is `evil.example`, verified with
  `expected_domain` set to the real domain. The signature itself verifies
  fine; the identity binding must still refuse it.

To validate a case: decode `signed.attestation_cbor_hex`, recompute
`CBOR([ATTESTATION_TAG, attestation_cbor_hex])` and confirm it matches what
you would produce, then ML-DSA-65-verify each signature against `domain_keys`
entries whose `key_usage` is `sign` and whose validity window (checked
against **wall-clock time**, per the note above) covers now. Also confirm the
decoded attestation's `subject_domain` equals `expected_domain`.

### `application_key_addition.json`

A two-signing-key quorum authorizes adding a new application key, which
separately proves possession of its own private key.

```
quorum_tag / possession_tag / quorum_size — ADDITION_TAG / POSSESSION_TAG / 2
instance
existing_keys                — the quorum-eligible ApplicationKeyRef list
new_key                       — the key being added (ML-DSA-65, in this file)
impostor_key                  — a real, unrelated ML-DSA-65 key used only by
                                the possession_proof_wrong_key negative case
addition_cbor_hex             — exact deterministic CBOR of ApplicationKeyAddition
addition_signature_input_cbor_hex    — CBOR([ADDITION_TAG, addition_cbor_hex])
possession_signature_input_cbor_hex  — CBOR([POSSESSION_TAG, addition_cbor_hex])
now / skew_seconds            — shared by every case and negative case below
```

Each case/negative case carries its own `existing_keys` (usually the shared
list, but the `new_key_signs_own_authorization` case substitutes a variant)
and a `signed` object: `{addition_cbor_hex, signatures: [{signed_by_key_id,
signature_hex}], possession_proof_hex}`.

`cases[]` (1): `existing_keys` = [app-key-a, app-key-b] authorize app-key-new,
which separately proves possession.

`negative_cases[]` (6):

- `one_signature_insufficient` — only app-key-a signed: 1 < quorum of 2.
- `duplicate_signer` — app-key-a signed twice (two signature entries, same
  `signed_by_key_id`); a key never counts twice, so still 1.
- `new_key_signs_own_authorization` — app-key-new is listed among
  `existing_keys` too (as a compromised/confused server might present it)
  AND signs the quorum message for its own addition. It must never count
  toward its own authorization, so only app-key-a counts: 1.
- `possession_proof_wrong_key` — a valid two-signature quorum, but the
  possession proof was signed by `impostor_key` instead of the new key. This
  is the exact attack the possession proof exists to stop: enrolling a
  public key you do not hold.
- `quorum_signature_as_possession_proof` — the new key's own quorum-tagged
  signature (over `addition_signature_input_cbor_hex`, as if it were an
  authorizing signer) is offered as the possession proof, which must instead
  cover `possession_signature_input_cbor_hex`. Same payload bytes, different
  tag; must not verify.
- `classical_new_key_refused` — a valid two-signature quorum adds an Ed25519
  key, with an Ed25519 possession proof. A new key must always be ML-DSA-65,
  so the addition is refused, before and after the classical sunset.

### `application_key_renewal.json`

Renews the attestation of an **existing** key without creating a new one. An
ML-DSA-65 target proves current possession by signing for itself directly; an
X-Wing (key-agreement) target cannot sign, so a sibling signing key vouches
for it instead (`RENEWAL_QUORUM = 1`).

```
renewal_tag / possession_tag / renewal_quorum — RENEWAL_TAG / POSSESSION_TAG / 1
instance
keys.app_key_a       — ML-DSA-65, used as both a self-renewing target and,
                        elsewhere, a vouching sibling
keys.app_key_agree   — X-Wing, the sibling-renewed target
```

Each case/negative case is self-contained:

```
target                              — the ApplicationKeyRef being renewed
sibling_keys                        — vouching-eligible keys (empty for the
                                       ML-DSA-65 self-renewal case)
renewal_cbor_hex                     — exact deterministic CBOR of ApplicationKeyRenewal
renewal_signature_input_cbor_hex     — CBOR([RENEWAL_TAG, renewal_cbor_hex])
possession_signature_input_cbor_hex  — CBOR([POSSESSION_TAG, renewal_cbor_hex])
signed                               — {renewal_cbor_hex, signatures: [...],
                                        possession_proof_hex}
now / skew_seconds
```

`cases[]` (2):

- `ml_dsa_65_self_renewal` — app-key-a signs `possession_signature_input`
  directly for itself. No sibling signatures used.
- `x_wing_sibling_renewal` — app-key-agree (cannot sign) is renewed on a
  single sibling signature from app-key-a, meeting `RENEWAL_QUORUM = 1`. No
  `possession_proof` is present (the field is `null`).

`negative_cases[]` (1):

- `no_possession_proof` — app-key-a's renewal carries neither a
  `possession_proof` nor any sibling signature. An ML-DSA-65 target's
  renewal MUST carry current proof of possession.

### `application_key_revocation.json`

Two DISTINCT, currently-valid sibling signing keys revoke a target key, which
never signs or counts toward its own revocation.

Unlike the other three files, the signed payload here is built from the
revocation's **fields**, not from stored raw bytes — the same
tuple-with-the-tag-first pattern as `revocation::revocation_payload`:

```
CBOR([REVOCATION_TAG, subject_user_id, subject_domain, application_id,
      instance_id, target_key_id, target_fingerprint, revoked_at])
```

an eight-element CBOR array (tag plus seven fields).

```
tag / quorum          — REVOCATION_TAG / 2
instance
keys                   — [app-key-a, app-key-b, app-key-c] — app-key-c is
                          the revocation target throughout this file
target_key_id / target_fingerprint / revoked_at
revocation_payload_cbor_hex — CBOR([REVOCATION_TAG, ...]) for the fields above
signer_keys             — ML-DSA-65 seed/private/public/fingerprint for a, b,
                          and the target (c)
```

Each case/negative case carries a `revocation` object: the full
`ApplicationKeyRevocation` fields plus `revocation_cbor_hex` (its CSIL wire
encoding — note this is a SEPARATE encoding from `revocation_payload_cbor_hex`,
which is only the signed-over tuple, not the wire struct).

`cases[]` (1): `two_sibling_revocation` — app-key-a and app-key-b revoke
app-key-c. Meets `REVOCATION_QUORUM = 2`.

`negative_cases[]` (3):

- `one_signature_insufficient` — only app-key-a signed: 1 < 2.
- `target_signs_own_revocation` — app-key-a plus the TARGET key (app-key-c)
  itself. The target's signature is cryptographically valid but must be
  ignored: 1.
- `tampered_revoked_at` — a valid two-signer revocation whose `revoked_at`
  was changed after signing. The recomputed payload no longer matches either
  signature.

### `application_key_sealed_challenge.json`

The X-Wing proof-of-possession exchange (`seal_challenge` / `open_challenge`
in `application_keys.rs`): the home domain seals a random challenge nonce to
the claimed X-Wing public key; only the real private-key holder can recover
and return it.

`sealed_cbor_hex` is `CBOR([suite: uint, kem: uint, kem_ciphertext: bstr,
aead_nonce: bstr, ciphertext: bstr])` — a **five**-element array, not a bare
concatenation. `suite` is the `AeadSuite` number and `kem` is the
`KeyAlgorithm` number of the KEM (`x_wing`). The AEAD key is
HKDF-SHA256(salt = none, ikm = X-Wing shared secret) over the info
`"linkkeys-sealed-box-v1alpha" || suite_id_utf8 || kem_id_utf8 ||
kem_ciphertext || recipient_public`; the same bytes are the AEAD AAD.

Production `seal_challenge` draws its 64 bytes of KEM randomness and its AEAD
nonce from the OS RNG, which conformance vectors cannot use directly. This
file was produced with `seal_challenge_with_randomness` — the same
explicit-randomness seam `local_rp::seal_local_rp_callback_with_randomness`
already established for the local-RP callback box — so the sealed bytes are
byte-stable across regeneration. **Do not use this seam, or the KEM
randomness it published, in production code.**

```
suite / suite_number         — CHALLENGE_SEAL_SUITE (chacha20-poly1305)
kem / kem_number             — "x_wing" and its KeyAlgorithm number
nonce_hex                    — the challenge plaintext (32 bytes)
kem_randomness_hex / aead_nonce_hex — the seam's explicit randomness
                               (64 and 12 bytes)
kem_ciphertext_hex           — the 1120-byte KEM ciphertext
ciphertext_hex               — the AEAD ciphertext
recipient / wrong_recipient  — two real, unrelated X-Wing keypairs (each
                               with its algorithm)
sealed_cbor_hex              — the sealed challenge bytes
```

`cases[]` (1): `opens_with_correct_key` — opening `sealed_cbor_hex` with
`recipient`'s private key recovers `nonce_hex` exactly
(`expected_plaintext_hex`).

`negative_cases[]` (8). Each carries its own `sealed_cbor_hex` where it
changes the bytes:

- `refused_by_wrong_key` — the same sealed bytes opened with
  `wrong_recipient`'s private key (a real, different X-Wing key).
- `refused_when_corrupted` — the sealed bytes with the last byte flipped
  (part of the AEAD ciphertext/tag), opened with the CORRECT key.
- `refused_when_kem_ciphertext_flipped` — one bit of the KEM ciphertext
  flipped.
- `refused_when_kem_ciphertext_short` — a KEM ciphertext of 1119 bytes.
- `refused_when_kem_ciphertext_is_classical_length` — a KEM ciphertext of 32
  bytes (the length of the old X25519 ephemeral key).
- `refused_when_kem_is_a_signing_algorithm` — `kem` is the `ml_dsa_65`
  number.
- `refused_when_kem_is_classical` — `kem` is the `x25519` number.
- `refused_when_kem_is_unknown` — `kem` is 99.

## Regenerating

```sh
cargo run -p liblinkkeys --features deterministic-signatures \
    --example generate_application_key_vectors
```

Every generator in this directory needs the `deterministic-signatures`
feature. Without it ML-DSA-65 signs in hedged mode and every run gives
different signatures, so the generators stop with an error. The server and
the SDKs never enable this feature.

Optionally pass an output directory as the first argument (default is this
directory, resolved relative to the crate — not the current working
directory). The generator is deterministic: every seed, KEM randomness value,
nonce, and timestamp is a fixed constant (see the constants at the top of
`crates/liblinkkeys/examples/generate_application_key_vectors.rs`), so
re-running it produces byte-identical files. If a re-run produces a diff,
either the generator changed on purpose (commit the new vectors) or something
in `liblinkkeys` is non-deterministic where it should not be (investigate
before committing).

`tools.sh` has no subcommand for this (or for the sibling
`generate_conformance_vectors` example) — run the `cargo run` command above
directly.

After regenerating, run the consumer-zero test:

```sh
cargo test -p liblinkkeys --test application_key_conformance
```

## Act-as grants

Three more files cover act-as grants
([`docs/spec/reserved/act-as-grants.md`](../../../docs/spec/reserved/act-as-grants.md)).
They are generated by a separate example and checked by a separate
consumer-zero test:

```sh
cargo run -p liblinkkeys --features deterministic-signatures --example generate_act_as_vectors
cargo test -p liblinkkeys --test act_as_conformance
```

Every act-as signature covers `CBOR([tag, payload_bytes])`, like the
application-key structures above. Complex inputs are given as CBOR hex, so an
SDK decodes them with its own generated codec.

### `act_as_signatures.json`

One section per signed structure: `scope_set`, `grant_request`,
`refresh_request`, `grant`, and `revocation`. Each section has `cases[]` and
`negative_cases[]` with a `signed_cbor_hex` and `expected_valid`. A case may
override `now` or `expected_audience`. The shared keys and the tag table are
at the top level.

- A scope set carries one signature per audience signing key. It verifies
  against `audience_keys`, for `audience`, when one signature is by a key that
  was valid at the set's `issued_at` and that the case's `revoked_key_policy`
  accepts (`accept_before_revocation` when absent, or `refuse_revoked`). A case
  may override `audience_keys` with keys that expired or were revoked.
  `policy_cases` are positive cases for those key states.
- `handle_claims`: verify each claim (CBOR of `Claim`) as a handle for
  `party`, counting only signatures by the party's own domain, against
  `party_domain_keys`. A valid case gives `expected_handle`.
- A grant request and a refresh request verify against
  `grantee_instance_keys`, and the refresh request against
  `refresh_request.grant_grantee`.
- The grant section gives the signature input and `grant_hash_hex` (SHA-256 of
  the grant bytes) for an SDK to recompute.
- A revocation verifies against `home_domain_keys` for `home_domain`.

### `act_as_credential.json`

The audience's verification checklist. `context` holds the default inputs,
including `revoked_key_policy`.
Each case gives `credential_cbor_hex` (CBOR of `ActAsCredential`) and only the
context fields it overrides. A valid case also gives the `expected` result.
Negative cases cover another audience, a forged grant signature, a thief's
presentation key, another request digest, a swapped grant, a stale
presentation, an expired grant, a revoked grant, an approved scope outside the
scope set, a scope set issued to another grantee, a scope set not signed by the
audience, and an impostor local-RP descriptor.

### `act_as_terms.json`

Pure arithmetic: the terms a consent page offers for a request, whether a
user's choice is inside the offer, and what a refresh does at a given time
(`stored`, `renew` with the new times, or `expired`).

### `act_as_grantee_signing.json`

Exact bytes a grantee SDK must produce. The vectors are signed with the
ML-DSA-65 deterministic variant (`rnd` = 32 zero bytes, empty context), so
with the published seeds every signed structure is byte-identical. An SDK
that signs in hedged mode compares the unsigned bytes and verifies both
signatures instead. There is
one case for an application grantee and one for a local-RP grantee. Each case
gives the inputs and the expected CBOR for a signed grant request (and its
base64url `url_param`), a signed refresh request, and a credential. Build each
request from the inputs with your CSIL codec, sign `CBOR([tag, request_bytes])`,
and compare the bytes.

## Application claims and application sessions

Two files cover application claims
([`docs/spec/reserved/application-claims.md`](../../../docs/spec/reserved/application-claims.md))
and application sessions
([`docs/spec/reserved/application-sessions.md`](../../../docs/spec/reserved/application-sessions.md)).
One example generates both. The Rust consumer-zero test and the Go SDK test
replay both:

```sh
cargo run -p liblinkkeys --features deterministic-signatures --example generate_application_session_vectors
cargo test -p liblinkkeys --test application_session_conformance
(cd sdks/regular-rp/go && go test -run Conformance ./...)
```

The Go test is `sdks/regular-rp/go/appsession_conformance_test.go`. No other
SDK replays these files yet.

| Structure | Tag |
|---|---|
| Application claim (home-domain signature) | `linkkeys-application-claim-v1alpha` |
| Request for own claims (instance signature) | `linkkeys-application-claims-request-v1alpha` |
| Session open (caller signature) | `linkkeys-application-session-open-v1alpha` |
| Call (caller signature) | `linkkeys-application-call-v1alpha` |

Each time is a fixed constant. Each case that needs a time gives `now`.

### `application_claims.json`

- `signing`: the inputs, the signed payload CBOR (a nine-element array:
  tag, `claim_id`, `claim_type`, value bytes,
  `"subject_user_id@subject_domain"`, `application_id`, signing domain,
  `expires_at`, `attested_at`, both times as Unix seconds), the signature,
  and the claim CBOR. `user_claim_payload_cbor_hex` is the user-claim payload
  of the same values, to show that the two are different.
- `verify`: decode `claim_cbor_hex` and verify it for `expected_application`
  at `now`, with the case's `domain_keys` or the top-level set.
  `expected_check` is the `ClaimCheck` result of `Rp/verify-application-claims`.
  Negative cases include a different subject (each field), an application ID
  moved after signing, a user-claim signature, a claim that the home domain did
  not sign, an expired claim, a fractional time, a life of more than 30 days
  (`life_too_long`, reported as `bad_timestamp`), no signatures, a signer key
  revoked or expired before `attested_at`, a changed value, and a second
  domain whose keys are not available.
- `claims_request`: verify `signed_cbor_hex` with `instance_keys` at `now`
  and `skew_seconds`. Negative cases include an old or future
  `requested_at`, changed bytes, the act-as grant-request tag, an unknown key,
  an `agree` key, a revoked key, and a short nonce.
- `selection`: pure selection of the claims to give. Compare the given types
  and `expected_missing_required`.
- `user_claim_cross_check`: user-claim verification. The negative case
  carries the signatures of the application claim and must fail.

### `application_session.json`

The top level gives the caller, the audience, the caller signer, `now`,
`skew_seconds`, `issued_challenge_hex`, `challenge_expires_at`,
`max_lifetime_seconds`, and `max_call_age_seconds`. Build the caller key set
from `caller_key_set` (attestations, revocations, and home-domain keys) with
the key-set verification of `docs/spec/application-keys.md` §9 at the case's
`now`.

- `session_open`: verify `signed_cbor_hex`. A valid case gives
  `expected_session`. Negative cases cover each check of the open: audience,
  challenge, challenge expiry, `opened_at` window, lifetime, session ID length
  (15 and 33 bytes), unknown, `agree`, revoked, and expired keys, an expired
  attestation, a bad signature, changed bytes, and two other tags.
- `call`: verify each case against the session of the `valid` open, with
  `expected_request_digest_hex`. Negative cases cover each check of a call,
  and counters 0 and -1.
- `replay_window`: run the steps of each case in order on a new 64-wide
  window. Each step gives `expected_accepted`.
- `request_digest`: SHA-256 of `CBOR([service, op, payload])`. Recompute
  `digest_input_cbor_hex` and `digest_hex`.
- `auth_text`: `text` is `lkapp1.` plus the base64url (no padding) of
  `signed_call_cbor_hex`. Each entry of `invalid_texts` must not decode.

## Device enrollment

Five files cover the first part of device enrollment
([`docs/device-enrollment-and-attestation.md`](../../../docs/device-enrollment-and-attestation.md)).
One example generates them. The Rust consumer-zero test replays them. No SDK
replays them yet:

```sh
cargo run -p liblinkkeys --features deterministic-signatures --example generate_device_vectors
cargo test -p liblinkkeys --test device_conformance
```

| Structure | Signed by | Tag |
|---|---|---|
| `DeviceEnrollmentRequest` | The new device key | `linkkeys-device-enrollment-request-v1alpha` |
| `DeviceEnrollment` | The home domain | `linkkeys-device-enrollment-v1alpha` |
| `DeviceProof` | The enrolled device key | `linkkeys-device-proof-v1alpha` |
| `DeviceEnrollmentStatus` | The home domain | `linkkeys-device-enrollment-status-v1alpha` |

Each signature covers `CBOR([tag, payload_bytes])`. Only `ml_dsa_65` device
keys are accepted for a new enrollment. `device_enrollment_request.json` has
a negative case (`classical_ed25519_device_key`) for an Ed25519 request,
which is refused at any time, and malformed-key cases of 1951, 1953 and 32
bytes.

**Domain keys and time.** These vectors judge a domain key at the signed time
of the record (`enrolled_at` of an enrollment, `checked_at` of a status), not
by the wall clock. A domain key counts when it is a `sign` key that was not
revoked and not expired at that time. Thus the files do not go stale, and a
case can have a domain key that was revoked after `enrolled_at`. This is
different from the application-key files above, which check domain key expiry
against the wall clock.

- `device_derivations.json`: pure functions. `device_key_ids` (the lowercase
  hex SHA-256 fingerprint of the public key), `token_digests` (SHA-256 of the
  token text), and `challenges` (SHA-256 of `CBOR(["Device", op, body])`).
- `device_enrollment_request.json`: verify the possession signature, the
  domain, the token digest, and `requested_at` within the skew. Negative cases
  include a different domain, a different token, an old or future time, an
  unsupported algorithm, a malformed or small-order key, a signature by a
  different key, the proof tag, and changed bytes.
- `device_enrollment.json`: verify the record against `home_domain_keys`.
  Negative cases include a signature by a key that is not a domain key, a
  domain key revoked at `enrolled_at` or expired before it, a wrong
  `device_key_id`, the status tag, changed bytes, and a different home domain.
- `device_proof.json`: verify the proof for `expected_audience` and
  `expected_challenge_hex`, with `skew_seconds` and `max_lifetime_seconds`.
  Negative cases cover each check of the proof.
- `device_enrollment_status.json`: verify the status for the expected
  subject and device. Negative cases include a different device or subject, a
  state that does not agree with `revoked_at`, the enrollment tag, changed
  bytes, and a domain key expired at `checked_at`.
