# Post-quantum migration plan

Status: decided, 2026-12-21. Ready to implement as one PR and one release.

This plan moves every asymmetric key and signature in LinkKeys to a
post-quantum (PQ) set. The server does the migration automatically at `serve`
startup, the same way it does other upgrades. The operator does only one DNS
edit for each domain. The server writes that DNS record to the log, and a CLI
command prints it.

## 1. Target algorithms

One suite for all domains (NIST category 3):

| Purpose | Today | Target | Public key | Signature or ciphertext |
| --- | --- | --- | --- | --- |
| Signing (domain, user, application, device, local RP, session) | Ed25519 | ML-DSA-65 (FIPS 204) | 1952 B | 3309 B |
| Encryption (sealed box, callback box, sealed challenge) | X25519 + HKDF + AEAD | X-Wing hybrid KEM (ML-KEM-768 + X25519) + HKDF + AEAD | 1216 B | 1120 B |
| TCP channel authentication | TLS certificate = domain signing key, SPKI pinned to DNS | ML-DSA-65 signature over the TLS 1.3 exporter; throwaway certificate | — | 3309 B for each connection |
| TLS key exchange (TCP) | X25519 (rustls `ring`) | X25519MLKEM768 (rustls `aws-lc-rs`) | — | — |
| AEAD | AES-256-GCM, ChaCha20-Poly1305 | no change | — | — |
| Hashes, fingerprints, HKDF | SHA-256 | no change | — | — |
| Keys at rest, backups, passwords | Argon2id + AES-256-GCM | no change | — | — |

Symmetric primitives with 256-bit keys stay. A quantum attacker reduces them to
128-bit strength, which is sufficient.

The private key of each new key is its 32-byte seed. ML-DSA and X-Wing both
derive the full key from the seed. Thus the at-rest format (`LK2`) and the
`private_key_encrypted` columns do not change.

## 2. Decisions

| # | Topic | Decision |
| --- | --- | --- |
| D1 | Signature scheme | Pure ML-DSA-65. No composite with Ed25519. |
| D2 | Security level | Category 3 for all domains: ML-DSA-65 + X-Wing. There is no category 5 hybrid KEM with a specification and a Rust implementation, and we do not write our own combiner. |
| D3 | Suite negotiation | One suite for all domains now. No domain chooses a level. Algorithm IDs stay explicit on the wire (`KeyAlgorithm`), so a later negotiation is an addition, not a format change. |
| D4 | TCP channel authentication | ML-DSA over the TLS 1.3 exporter (§2.1). The TLS certificate is throwaway and self-signed, and no party pins it. |
| D5 | Pin continuity | Signed key succession (§2.2). Each step needs 2 of 3 signatures, the same as the revocation quorum. Two DNS edits: a transition record with the old and new keys, then the new keys only (§8). |
| D6 | Claim signatures | Every active domain key signs each claim (3 signatures, about 10 KB). No change to claim semantics. |
| D7 | User keys | Re-key as 3 keys for each user in the domain suite (ML-DSA-65). |
| D8 | URL-carried blobs | Move signed requests and sealed tokens from URL query strings to POST bodies (§4.3 item 8). |
| D9 | Old encryption key | No grace period. Revoke the X25519 key at cutover. A login in flight at that moment fails, and the user tries again. |
| D10 | Rust crates | RustCrypto `ml-dsa`, `ml-kem`, `x-wing`, with the mitigations in §2.3. Amend the AGENTS.md audit rule to state this exception. |
| D11 | SDK dependencies | An SDK may take a dependency for PQ crypto or for the TLS exporter. The package manifest declares it. |
| D12 | Rollout | One PR, one release, no phases. All servers are ours. |
| D13 | Classical sunset | Classical migration paths (§2.4) stop 30 days after the release. |
| D14 | Client-held keys | Devices and local RPs re-key automatically on upgrade. No user action. |

### 2.1 TCP channel authentication (D4)

The browser HTTPS endpoint uses the ingress CA certificate. This plan does not
change it.

The TLS library makes the handshake signature with the certificate key, so the
certificate algorithm is limited to what each TLS library supports. Results on
2026-12-21 with the catalyst-tools toolchain:

| Stack | ML-DSA certificate in the handshake | TLS 1.3 exporter API |
| --- | --- | --- |
| OpenSSL 3.5+ / 4.x (C) | yes | yes |
| Node 26 (OpenSSL 3.5.9) | yes (tested, X25519MLKEM768 too) | yes |
| Python stdlib `ssl` (OpenSSL 3.5) | yes (tested) | no |
| Ruby `openssl` (OpenSSL 4.1) | yes | yes |
| Go 1.26 `crypto/tls` | **no** | yes |
| Java 17, Kotlin | no | no |
| .NET 8, Dart, Zig 0.14, PHP streams | not tested | no |

Go is the main application SDK, and it has no ML-DSA in `crypto/tls`. Thus the
trust does not depend on the certificate:

- The server makes a self-signed certificate at startup: ML-DSA-65 when the
  client offers ML-DSA, Ed25519 otherwise. It is not stored and not pinned.
- Key exchange is X25519MLKEM768 where the client supports it.
- After the handshake, the server sends the first frame: an ML-DSA signature by
  one of its active domain signing keys over
  `("linkkeys-tls-binding-v1alpha", domain, "server", exporter)`. `exporter` is
  32 bytes of TLS exporter output with the label `EXPORTER-linkkeys-binding`
  (RFC 8446 §7.5; the `tls-exporter` binding of RFC 9266).
- The client verifies the signature against the pinned keys of the domain
  before it sends a request. If it has no pinned keys yet, it may send only
  `GetDomainKeys` first. The key set is self-authenticating, because DNS pins
  the signing keys.
- For mutual authentication, the client domain sends the same frame with
  `"client"`. This replaces the inbound mTLS certificate check.
- A man in the middle has two TLS sessions with two different exporter values.
  It cannot make an ML-DSA signature over the exporter of the client session.
  Thus authentication is PQ also when the certificate is Ed25519.

SDKs whose TLS stack has no exporter API take a dependency that has one: Python
`pyOpenSSL`, Java and Kotlin BouncyCastle JSSE, and an OpenSSL binding for
.NET, Dart, Zig and PHP.

### 2.2 Signed key succession (D5)

Peers refuse a domain when more than one pinned fingerprint goes out of DNS in
one step (`services/pins.rs:116`). The spec rotates by DNS, one key for each
recheck. It has no signed handover. This plan adds one:

- **Succession record.** Each new key gets a record signed by the set of keys
  that is current at that step:
  - new key 1: signed by old keys A, B, C;
  - new key 2: signed by B, C and new key 1;
  - new key 3: signed by C and new keys 1 and 2.

  Each step retires one old key and adds one new key. The payload is
  `("linkkeys-key-succession-v1alpha", domain, new key fingerprint, retired
  key fingerprint, at)` as deterministic CBOR. The server signs each step with
  all three current keys.
- **Pin rule (amend `trust-and-anchors.md` §4.2).** If more than one pinned
  fingerprint is removed, the verifier gets the succession chain of the domain
  before it declares a Mismatch. It walks the chain from its pinned set. A step
  is valid only if at least two distinct keys of the current set at that step
  signed it, and none of them is the key that the step retires. If the chain
  ends at the fresh DNS set, the outcome is `Rotated`. If not, the outcome is
  `Mismatch`, as today.
- **Quantum limit.** The first steps are signed with Ed25519, and a quantum
  attacker could forge them later. Verifiers accept a classical step only until
  the sunset (D13). After that, a peer that still has only a classical pin goes
  to human review.

### 2.3 Rust crates and mitigations (D10)

Research on 2026-12-21: no pure-Rust ML-DSA, ML-KEM or X-Wing crate has a
published independent audit. libcrux has partial formal proofs, but it is below
0.1, it pins its internal crates exactly, and it has had platform-specific
correctness defects. `pqcrypto-*` is unmaintained. Thus:

- `liblinkkeys` uses RustCrypto `ml-dsa` (0.1.3+, after RUSTSEC-2025-0144 and
  CVE-2026-24850), `ml-kem` and `x-wing`. They are `no_std`, build for
  `wasm32-unknown-unknown`, and use the RustCrypto traits that the crate
  already uses with `x25519-dalek` 3.
- Pin exact versions.
- Run the NIST ACVP vectors for ML-DSA-65 and ML-KEM-768, and the X-Wing draft
  vectors, in CI.
- Cross-check signatures, verification and KEM output against a second
  implementation (`libcrux` or `fips204`) as a dev-dependency. Most past
  advisories were verifiers that accepted bad input.
- Sign in hedged mode in production. RustCrypto `Signer` on `SigningKey` is
  deterministic, so call the randomized signer explicitly. Use the
  deterministic mode only in the vector generators.
- X-Wing is still an Internet-Draft (rev 11, 2026-09). The crate implements
  rev 06. Confirm that the rev 06 → rev 11 changes ("bits, not bytes, from
  SHAKE-256") do not change output bytes. If they do, record the revision in
  the spec and the vectors.
- The server TLS provider changes from `ring` to `aws-lc-rs` (1.20+,
  `aws-lc-sys` 0.39+). That adds a C build dependency to the server image and
  CI. It does not touch `liblinkkeys`.

### 2.4 Classical migration paths (D12, D13)

All current verifiers accept only ML-DSA-65 and X-Wing. Ed25519 stays only in
these paths, behind `legacy-formats`, until 30 days after the release:

- the classical steps of a succession chain (§2.2);
- the provenance check before a re-sign (§4.3 item 3);
- an application key addition that the old Ed25519 sibling keys sign, so that
  an application moves to PQ keys with its current quorum;
- a device re-enrollment that the old Ed25519 device key signs (D14);
- signatures from a peer domain whose pinned set is still all Ed25519, that is,
  a domain that is deployed but whose DNS is not edited yet. When the pin of
  that domain changes to PQ keys, its Ed25519 signatures stop verifying.

After the sunset, a cleanup PR removes the dead code. It changes no behaviour.

## 3. Inventory

### 3.1 Keys the server holds (it migrates them)

| Key | Count | Storage | Migration |
| --- | --- | --- | --- |
| Domain signing key | 3 | `domain_keys` (usage `sign`) | Make 3 ML-DSA-65 keys, expiry staggered at 2, 3 and 4 years, each with a succession record (§2.2). At cutover, revoke the Ed25519 keys with certificates signed by the new keys. |
| Domain encryption key | 1 | `domain_keys` (usage `encrypt`), vouch in `key_signature` | Make 1 X-Wing key, vouched by an ML-DSA key. Revoke the X25519 key at cutover (D9). |
| TCP TLS certificate key | 0 (uses signing key 1) | not stored | Throwaway, made at startup (§2.1). |
| User keys | 3 for each user | `user_keys` | Make 3 ML-DSA-65 keys for each active user. Revoke the old keys. |

### 3.2 Stored signatures (the server re-signs them)

| Record | Column | In `signature_upgrade` today |
| --- | --- | --- |
| Claim signatures | `claim_signatures.signature` | yes |
| Consent grants | `consent_grants.signed_grant` | yes |
| Issued revocations | `issued_revocations.cert` | yes |
| Application key attestations | `application_key_attestations.signed_attestation` | yes |
| Act-as grants and revocations | `act_as_grants.signed_grant`, `signed_revocation` | yes |
| Encryption key vouch | `domain_keys.key_signature` | separate pass (`revouch_on_startup`) |
| Device enrollments | `device_enrollments.signed_enrollment` | **no**, add it |
| Application claims (1-day life) | `application_claims.signed_claim` | **no**, add it (the old verifier rejects them after cutover) |

Run-once signatures (assertions, signing requests, login proofs, sealed
tokens) are not stored, so they need no re-sign.

### 3.3 Keys that others hold (they re-key)

| Key | Holder | How it migrates |
| --- | --- | --- |
| Application keys (`sign`, `agree`) | Applications on the regular RP SDKs (Go, TypeScript) | The SDK makes PQ keys and adds them with the current quorum of two Ed25519 sibling keys, then revokes the old keys. This must happen within 30 days (D13). After that, the application needs a new registration. |
| Application session keys | Applications | Use the algorithm of the application key. Today they are fixed to Ed25519. |
| Local RP identity and encryption keys | Local RP instances (13 SDKs) | On first start after the upgrade, the SDK makes new keys and registers again (D14). The old descriptor format stops working. |
| Device keys | `linkkeys-device` clients | On first start after the upgrade, the client makes an ML-DSA key and re-enrolls. The old key signs the request as proof (D14). Hardware keys (TPM, Secure Enclave) are not built yet; when they are, they will be P-256 and need their own design. |
| Peer domain keys | Other deployments | Each deployment migrates itself. |

### 3.4 Not affected

Argon2id password hashes, the legacy bcrypt rehash, SHA-256 token and nonce
digests, API key digests, the backup key and `LKB1` bundles, the outbox key,
the per-process Rocket secret, and the Rocket HTTPS throwaway certificate (it
is behind the ingress). The browser UI does no crypto.

## 4. Code changes

### 4.1 `liblinkkeys` (trust-critical)

1. Add `ml_dsa_65` and `x_wing` to `KeyAlgorithm`. Add a variant to
   `SigningAlgorithm`. Add the labels to `legacy_signatures.rs` and to
   `conversions::stored_key_algorithm`. That function maps unknown labels to
   x25519 today: make it fail instead.
2. `sign_with_algorithm`, `verify_with_algorithm` and `generate_keypair`: add
   ML-DSA-65 (§2.3 for the signing mode).
3. Sealed box: change it to a KEM interface. Change the `[u8; 32]` parameters
   to slices that the algorithm checks. Bind the KEM ID, the KEM ciphertext and
   the recipient public key into the HKDF info and the AAD. Keep the
   `_with_randomness` test hooks. Apply the same change to the local RP
   callback box and the application key sealed challenge.
4. Remove the Ed25519 hardcoding:
   - `local_rp.rs` (descriptor, login request, ticket redemption)
   - `application_session.rs` (open, call, stored session length check)
   - `act_as.rs` local RP grantee branch
   - `application_claims.rs:679`
   - `application_keys.rs:436` and `expected_algorithm`
   - `device.rs` (`device_signing_algorithm`, `check_device_public_key`)
5. Vouch payload: add the algorithm and the key usage of the encryption key.
   Keep the `-v1alpha` tag. Add the old builder to `legacy_signatures.rs`, as
   the format-change rule requires.
6. Add tags to `SignedAuthRequest` and `SignedUserInfoRequest`. Today they sign
   raw CBOR with no domain separation.
7. Succession: a builder and a verifier for succession records, and the chain
   walk of §2.2 as a pure function (pinned set, fresh set, records) → outcome.
8. TLS binding: the payload builder and verifier for §2.1. The exporter value
   comes from the caller, so the crate stays free of I/O.
9. Classical paths of §2.4 behind `legacy-formats`, each checked against one
   sunset constant.
10. Regenerate both sets of conformance vectors with deterministic ML-DSA and
    fixed KEM randomness. Add the ACVP and X-Wing vectors and the cross-check
    tests of §2.3.

### 4.2 CSIL

- New `KeyAlgorithm` values.
- Add `kem` (a `KeyAlgorithm`) to `EncryptedToken` and `LocalRpCallbackHeader`.
  Rename `ephemeral_public_key` to `kem_ciphertext`.
- `LocalRpDescriptor` and `AdminLocalRp`: remove `.size 32`, and add the
  algorithm fields.
- New types: the succession record, the TLS binding frame, and a
  `DomainKeys` operation that serves the succession chain.
- Run `./tools.sh csil-check`, then `generate-core`, `generate-local-rp-sdks`
  and `generate-regular-rp-bindings`.

### 4.3 Server (`crates/linkkeys`)

1. **Migration state machine.** Keep the state in a new table
   `crypto_migration` (single row; Postgres and SQLite migrations). Run it as a
   startup transform before `revouch_on_startup`, inside a Postgres advisory
   lock (the transforms run outside the migration lock today). Then run it on
   a timer, every 5 minutes, until the state is `pq_active`.

   | State | Entry condition | Server action | Log (`warn!`) |
   | --- | --- | --- | --- |
   | `classical` | before the first start of this release | — | — |
   | `pq_pending` | startup with `DOMAIN_KEY_PASSPHRASE` | Make the 3 PQ signing keys, their succession records and the X-Wing key. Serve the succession records. Continue to sign with Ed25519. | `PQ MIGRATION: publish _linkkeys.<d> TXT "v=lk1 fp=<new1> fp=<new2> fp=<new3>"` (again every hour while pending) |
   | `pq_active` | the server resolves its own `_linkkeys` record and finds the 3 new `fp=` values | Sign with ML-DSA only. Revoke the Ed25519 signing keys, the X25519 key and the user keys. Make the PQ user keys. Re-sign the stored records (§3.2). | `PQ MIGRATION: DNS for <d> confirmed, now signing with ML-DSA-65` |

   The DNS edit is the operator signal. The server does not sign with the PQ
   keys until DNS has them, so peers can always pin the keys that signed what
   they receive.

2. **CLI.** Add `linkkeys domain pq-status`. It prints the state, the
   fingerprints, the record to publish, and what the server sees in DNS. Add
   `--advance` for a host that cannot resolve its own DNS. Show the same data
   in `domain dns-check`.
3. **`signature_upgrade`.** Add a rule: a record that does not have a
   signature from an active PQ key is stale, if every local signature verifies
   with a key of this domain. The provenance check does not change. Add
   `device_enrollments` and `application_claims`. Do the re-sign in batches
   after the listeners start, because the liveness probe allows about 120 s.
4. **TLS.** `tcp/mod.rs:309`, `web/rp.rs:700` and `cli/tcp_client.rs:62` make
   the certificate from the first active key, with no usage filter and with a
   32-byte check. Change them to the throwaway certificates of §2.1, selected
   by the client `signature_algorithms`. Change the providers
   (`tcp/tls.rs:82, 439`, rpc-client `tls.rs:64`) to `aws-lc-rs`, and prefer
   X25519MLKEM768. Remove the SPKI pinning (`FingerprintClientCertVerifier`,
   rpc-client `tls.rs:70`) and `MTLS_DNS_PIN_CACHE`. Add the binding frames to
   the TCP connection start on the server and in `linkkeys-rpc-client`. A
   connection that has not verified the peer binding refuses every request
   except `GetDomainKeys`.
5. **Encryption key selection.** `web/mod.rs:2091` takes the first `encrypt`
   key and requires 32 bytes. Change it to select the vouched X-Wing key.
6. **`domain init`.** It refuses to add keys when signing keys exist
   (`main.rs:505`). New domains get PQ keys. The state machine adds PQ keys to
   existing domains.
7. **Pins.** Implement the chain walk of §2.2 in `check_and_update_pin`. Serve
   the succession chain in the `DomainKeys` service. Add a CLI command and an
   admin RPC that resolve a `key_mismatch` review item. None exists today.
8. **Sizes and POST flows.** Fingerprints do not change size: SHA-256 is
   always 64 hex characters, so the `_linkkeys` record stays at about 209
   bytes. Keys and signatures do change size.
   - Rocket takes `Vec<u8>` bodies with the default 8 KiB `bytes` limit (the
     config in `web/mod.rs:3113` sets no `limits`). This applies to
     `/csil/v1/rpc`, `/rp/authorize/validate`, `/rp/authorize/finalize` and
     `/hello`. The code then checks `MAX_FRAME_SIZE` (1 MiB), but Rocket
     rejects the body first. Set the `bytes` limit to `MAX_FRAME_SIZE`. Set a
     `form` limit that holds the largest POST flow below.
   - Move these flows from URL query strings to auto-submitted form POSTs (D8):
     `/auth/authorize`, `/auth/act-as`, `/auth/local-rp`, and the
     `encrypted_token=` redirects to the RP callback. With PQ they are 5–13 KB.
     POST also keeps signed requests and tokens out of URLs, proxy logs and
     browser history. Keep the same-origin and CSRF rules for the new POST
     targets.
   - Each claim carries 3 signatures, about 10 KB (D6). Responses have no
     Rocket limit. The TCP frame limit (1 MiB) is sufficient.

### 4.4 SDKs

- **Local RP SDKs (13, hand-written):** keys, signing, verification, callback
  box, fingerprint, the TLS binding in place of the SPKI pin, the succession
  chain walk, the POST callback, and automatic re-key and re-registration on
  first start (D14). Change `sdks/local-rp/conformance/README.md`, which says
  "Ed25519 only, forever".
- **Regular RP SDKs (Go, TypeScript):** application keys and their automatic
  PQ addition with the Ed25519 sibling quorum, sealed challenge, claim and
  attestation verification, revocation, act-as, DNS, the TLS binding in place
  of the TLS pin, and the POST login flows. The other 13 regular RP bindings
  only need regeneration.
- **`linkkeys-device`:** make an ML-DSA key and re-enroll on first start,
  signed by the old key (D14).
- **Libraries:**
  - Go: `crypto/mlkem`, `circl` (ML-DSA, X-Wing), `ConnectionState.ExportKeyingMaterial`.
  - TypeScript: Node `crypto` (ML-DSA works in Node 26) or `@noble/post-quantum`, `exportKeyingMaterial`.
  - Java and Kotlin: JDK 24+ JCA or BouncyCastle; BouncyCastle JSSE for the exporter.
  - C: OpenSSL 3.5+.
  - C#: .NET 10 (target framework change from net8) or BouncyCastle; an OpenSSL binding for the exporter.
  - Zig: std has ML-KEM in 0.14.1; ML-DSA needs a newer Zig or a dependency.
  - Python: `cryptography` with OpenSSL 3.5+, `pyOpenSSL` for the exporter.
  - Elixir and Ruby: OpenSSL 3.5+.
  - PHP, OCaml, Dart: an OpenSSL 3.5+ binding or liboqs, declared in the package manifest (D11).
- Run `./tools.sh test-local-rp-all` and the regular RP suites against the new
  vectors.

### 4.5 Spec, docs and repo rules

- `spec/keys.md` §3.1: the algorithm set.
- `spec/README.md` non-goals: the line about legacy algorithms.
- `spec/trust-and-anchors.md` §4.2: signed key succession.
- A new spec section on TCP channel authentication by the TLS binding.
- `spec/application-keys.md` and the local RP docs.
- `UPGRADING.md`: the deploy order and the DNS step.
- `AGENTS.md`: state the exception to the audited-crate rule and the
  mitigations of §2.3 (D10).

## 5. Rollout

One PR, one release. All deployments run the new release before any domain
changes DNS: a peer that is not upgraded cannot decode a message with a new
`KeyAlgorithm` value. No domain signs with PQ keys until its operator edits
DNS. Until then it signs with Ed25519, and peers accept it by §2.4. Do the DNS
edits soon after the deploy, to keep this window short.

1. Take a database backup of each deployment. `linkkeys backup` supports only
   SQLite, so use `pg_dump` for the Postgres deployments (todandlorna,
   catalystsquad). A restore is the only rollback after the old keys are
   revoked.
2. Deploy the release to todandlorna.com, catalystsquad.com, squizzlezig.com,
   linkidspec.com, and the separately owned deployment. Each server goes to
   `pq_pending` and logs the record to publish. `linkkeys domain pq-status`
   shows the same record.
3. Deploy the RP applications with the new regular RP SDKs (for example
   reactorcide, ichoi, longhouse, catalystcal, miticase, magi, firepit) and
   the local RP integrations. They re-key on first start.
4. For each domain, publish the logged record. It replaces all three `fp=`
   values. The server sees it and goes to `pq_active`. Peers that pinned the
   old keys walk the succession chain and accept the new set.

Do squizzlezig.com first (the test IDP). Do a cross-domain login against an RP
on a different domain, and run `linkkeys pins recheck` on a peer that pinned
the old keys. Then do the other domains. Finish all domains and applications
within the 30-day sunset.

## 6. Work order inside the PR

The PR touches trust-critical files, so it needs a maintainer accept on
`linkkeys-trust-anchors` (`docs/trust-change-control.md`). Keep this order,
because each part depends on the parts before it:

1. Spec, docs and AGENTS.md (§4.5).
2. `liblinkkeys` (§4.1).
3. CSIL changes and regeneration (§4.2).
4. Server: hardcoding, sizes and POST flows, TLS provider and binding,
   encryption key selection (§4.3 items 4, 5, 8).
5. Server: succession in the pin check, mismatch-resolve command (§4.3 item 7).
6. Server: state machine, CLI, signature upgrade (§4.3 items 1–3, 6).
7. Regular RP SDKs (Go, TypeScript) and `linkkeys-device`.
8. Local RP SDKs, by language.

## 7. Tests

- An upgrade test for each state transition, on Postgres and SQLite, that
  uses the DataUtils pattern and a fake DNS resolver (the `Net` seam).
- A record signed with Ed25519 before the migration verifies after the
  re-sign. A tampered record stays unverifiable.
- Two server instances on Postgres start at the same time: they make only one
  set of keys.
- A cross-domain login e2e test where the IDP is `pq_active` and the RP is
  `pq_pending`, and the reverse.
- Pin tests: a full replacement with a valid succession chain is `Rotated`. A
  chain with a step signed by only one key, a step signed by the key it
  retires, a broken link, or no chain is `Mismatch`. A classical step after the
  sunset is refused.
- TLS binding tests: a binding signature over a different exporter value (a
  relayed session) is refused, outbound and inbound. A connection with no
  verified binding gets only `GetDomainKeys`. A Go client gets the Ed25519
  certificate and still authenticates.
- POST flow tests: a 13 KB local RP login request and an X-Wing sealed token
  pass the new POST targets. A cross-origin POST is refused.
- Crypto tests: ACVP and X-Wing vectors, and the cross-check against the second
  implementation (§2.3).
- Client re-key tests: a device and a local RP with Ed25519 keys re-key on
  first start. An application adds PQ keys with its Ed25519 sibling quorum.

## 8. Changes from this plan in the implementation

- The TLS certificate is always a throwaway ECDSA P-256 certificate. The
  server does not make an ML-DSA or Ed25519 certificate. Authentication is the
  binding signature only.
- The client sends the first frame (`Handshake/bind`), not the server. The
  server answers with its proof and the verified client domain. The client
  sends no other request before it verifies the server proof. See
  `spec/trust-and-anchors.md` §5. Inbound mTLS is removed: a client domain
  proves itself with a client proof in the same frame.
- The encryption-key vouch format and the auth-request tags do not change.
  They keep their tags. Only the algorithm of their keys changes.
- X25519 sealing is removed. The server seals and opens only with X-Wing. A
  sealed token, callback box or sealed challenge from before the release does
  not open after it (D9).
- The server does not re-sign device enrollments. A device re-keys with its
  old key (D14): the old key makes a one-time enrollment token, the new
  ML-DSA key enrolls with the token, and the old enrollment ends.
- The pin check reports a followed succession chain as `PinOutcome::Succeeded`.
  The admin recheck shows it as `Rotated`.
- A domain with fewer than 3 classical signing keys cannot make a chain with
  a quorum of 2 at each step. The server logs this. Peers that pinned that
  domain must re-pin by hand (`linkkeys pins recheck`).
- The operator does two DNS edits, not one. Edit 1 publishes the
  transition record (the classical and the pending fingerprints). The server
  proves its identity with a classical key until the switch, so a peer with
  an older DNS view (only the classical keys) still accepts it, and a peer
  with the transition record accepts either set. The watcher switches
  `ACTIVATION_DELAY` (60 minutes) after it first sees the transition record,
  or at once when the record lists only the pending keys. `--advance` switches
  at once. Edit 2, after the switch, removes the classical fingerprints.
- A peer that pinned the transition record holds the new keys before the
  chain adds them. The pin check walks the chain a second time from the
  pinned keys without the keys that the chain adds (the set before the
  migration). A smaller start set can only trust less.
