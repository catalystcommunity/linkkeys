# Claim signing, policy management, and privacy consent

This describes how LinkKeys decides **what claims exist**, **how they get signed**,
**who may set them**, and **what gets released to which sites** — and the web
surfaces a person (technical or not) uses to control all of it.

The design separates three layers, each owned by a different party and each a
strict bound on the next:

| Layer | Owner | Question it answers | Where |
|---|---|---|---|
| Claim‑type registry | Domain admin | What may exist, who may set it, how it's signed | `/app/admin/policy` |
| Claims + signing prefs | The user | My values, and which I keep signed | `/app/account` |
| Release / consent | The user (within admin bounds) | Who actually receives each claim | consent screen + `/app/account` |

A non‑technical user never sees the word "sign." They fill in values, and the
account page's **Confirmed** column shows "By <domain>" when the domain signed
them.

---

## 1. Signing lanes

Every claim type has a `signing_rule` that puts it in one of four lanes. This is
the spine of the system (`liblinkkeys::claim_policy`).

| Lane | `signing_rule` | Meaning | IDP signs? |
|---|---|---|---|
| A | `self_signed` | A CSIL primitive the IDP validates and signs **on set** | Yes, immediately |
| B | `verified` | The IDP signs only **after a built‑in verification flow** | Yes, after the flow |
| C | `attested` | The IDP doesn't vouch for the value; it admits an **external trusted‑issuer** signature | No (custodies an external sig) |
| D | `unsigned` | Never carries a domain signature | No |

A claim type also carries:

- `value_type` — the CSIL primitive the IDP can validate (`text`, `url`, `email`,
  `bool`, `int`, `float`, `decimal`, `date`, `timestamp`) or `opaque` (not
  validatable). The IDP only ever self‑signs a value it can validate.
- `set_rule` — who may set it: `user_self`, `idp_on_request`,
  `trusted_issuer_only`, `admin_only`, `deny`.
- `max_bytes` — size bound (default 33792 ≈ 33 KiB).
- `requires_approval` — a user set is queued for an admin instead of signed now.
- `user_settable` — whether a user may set it at all (enforced server‑side, not
  just hidden in the UI).
- `default_auto_sign` — the default of the user's per‑type auto‑sign toggle.

### Seeded starter registry

Shipped on first boot (idempotent insert‑if‑absent, so admin edits are never
overwritten):

- **Lane A, auto‑sign on:** `display_name`, `handle`, `website` (url),
  `avatar_url` (url).
- **Lane B:** `email` (verified via an email round‑trip) and `email_verified`
  (a bool the IDP sets as a side effect — not user‑settable).
- **Lane C (suggested):** `legal_name`, `date_of_birth`, `age_over_21` — set as
  `trusted_issuer_only` / `attested`. No issuers are trusted by default; an admin
  adds the domains they recognize (e.g. a government entity for `age_over_21`).
  **See the limitation in §6 — external‑signature storage is not wired yet.**

### The set decision (pure)

`liblinkkeys::claim_policy::evaluate_set(policy, setter, value)` returns a
`SetAction` (`SelfSign`, `Verify`, `AcceptAttested`, `Queue`, `StoreUnsigned`) or
a machine‑readable `RejectionReason` (`UnknownClaimType`, `ValueTypeMismatch`,
`ValueTooLarge{limit}`, `SetterNotAuthorized`). It is pure and unit‑tested, so the
same decision is reproducible from web, a future CLI, or a native agent.

---

## 2. The profile details on the account page (`/app/account`)

What the user sees:

- **Profile details** lists the values the account holds and sets a value for
  each claim type the admin marked `user_settable`.
- **How each detail is handled** has, for each such type, a **Share with every
  application without asking me** checkbox and, for a `self_signed` type, a
  **Have <domain> confirm it when I change it** checkbox (auto‑sign).
  (`Account/get-my-claim-settings`, `set-my-claim-sharing`,
  `set-my-claim-keep-verified`.)
- Saving a lane‑A value validates and (if auto‑sign is on) signs it immediately.
  Turning auto‑sign off stores the value **unsigned** on the next save.
- Saving `email` starts the verification flow (an email with a confirmation
  link; the stub logs the link — see §6). Confirming signs `email` +
  `email_verified`.
- **Profiles:** when the operator raises `MAX_PROFILES_PER_ACCOUNT` above 1, a
  section appears to create additional profiles. Users never delete
  a profile — that's an admin action.

One active claim is kept per (subject, type): a new value revokes the prior one.

---

## 3. The admin policy page (`/app/admin/policy`)

The browser app shows it to `admin` accounts. Each operation checks its own
relation on the server. The sections use guided forms (dropdowns, not a policy
language). The approval queue is on `/app/admin/approvals`:

1. **Claim types** — view/add/edit/delete registry entries (value type, set rule,
   signing lane, flags).
2. **Trusted issuers** — domains whose signature is accepted as attestation for a
   claim type (lane C).
3. **Release defaults** — per‑audience `forced_allow` / `forced_deny`. Audience
   `*` is the global default; `forced_deny` wins over `forced_allow`.
4. **Pending approvals** — queue of user‑set claims awaiting approval; **Approve**
   signs with the domain keys and stores, **Reject** discards.

Which applications an account can sign in to is set on `/app/admin/access`.
See [app-access-policies.md](app-access-policies.md).

---

## 4. Privacy consent — "even my mom"

Two paths let a person control what sites receive, without understanding crypto:

- **Per‑login consent screen** (existing): the RP asks for claims; the user
  checks what to share. Rows the user has standing‑allowed arrive **pre‑checked**.
- **Standing release preferences** (new): from the identity editor, the user can
  **Share <claim> with any domain automatically**. This records a preference for
  audience `*` (any domain). At consent time those rows are pre‑checked, so the
  user confirms with one click — affirmative consent is preserved, friction is
  gone.

Standing preferences are user‑owned and can never override an admin `forced_deny`
(deny always wins), and they only set the consent **default** — they do not
auto‑release without the user submitting the consent form. (Auto‑skip of the
prompt still keys off real prior consent grants, not standing prefs.)

Release policy is loaded **per audience** from the `release_policies` table
(`domain_policy_for`). It fails **closed**: if the policy can't be loaded, the
login/consent aborts rather than releasing claims an admin denied.

### Saved approvals

A saved approval is a consent grant (table `consent_grants`). It records the
"yes" of an account for one audience (relying party), and for one
application of that audience when the request names one. A browser sign-in
with no consent page and each device sign-in (`Device/authorize`) need one.
A local application request that admin policy alone covers does not need
one (see the rules for local applications below).

Who can do what:

| Operation | Caller | Permission |
| --- | --- | --- |
| `Account/list-saved-approvals` | the account owner | none |
| `Account/revoke-saved-approval` | the account owner | none |
| `Admin/list-user-saved-approvals` | an administrator | `manage_users` |
| `Admin/revoke-user-saved-approval` | an administrator | `admin` |

Each operation works on the TCP carrier with an API key and on the browser
carrier (same-origin `POST /csil/v1/rpc` with a browser session).

Rules:

- A list shows only approvals that are not revoked and not expired, newest
  first. Each entry has `approval_id`, `audience`, `application` (if any),
  `claim_types` (can be empty), `issued_at`, and `expires_at`.
- A revoke sets the revocation time of the approval. The next sign-in to
  that application asks the person again, in the browser and from a device
  (`consent_required`). A revoke does not end the sessions that the
  application has. It does not revoke devices.
- A revoke is idempotent. A second revoke of the same approval returns the
  first `revoked_at`. A revoke of an expired approval sets a revocation time.
- An `approval_id` of a different account gets the same "not found" answer
  as an id that does not exist.
- A decision of the person on the consent page replaces the approval with a
  new one. The new approval has a new `approval_id`. The next consent after
  a revoke also makes a new approval.
- A sign-in that uses the saved approval (a device sign-in, or a browser
  sign-in with no consent page) renews the approval in place. The approval
  gets a new expiry and a new signature. The renewal does not change the
  `approval_id`. You can use an `approval_id` from an older list to revoke
  the approval.
- A sign-in that uses the saved approval releases only the claims that its
  request asks for.
- A device sign-in never changes the approved claims, the requested claims,
  or the recorded offered terms. A browser sign-in that asks for no claims
  also keeps them.
- A browser sign-in that asks for claims records the claims of its request
  and the offered terms of its request. If the application asks for fewer
  claims, the approval keeps only those claims. When the application asks
  for a dropped claim again, the consent page shows again.
- When `DEVICE_APPROVAL_RENEWAL_SECONDS` is `0`, a device sign-in uses the
  saved approval and does not change its expiry. See
  [device-enrollment.md](device-enrollment.md).
- Two sign-ins can renew the same approval at the same time. Each renewal
  writes only when the stored signature is the signature that the sign-in
  read. When the stored signature changed, the renewal reads the approval
  again. It does the steps below after each changed signature. A renewal
  tries the write at most 4 times. After the fourth miss, a renewal that
  keeps the stored claims reads the approval again. The sign-in succeeds
  only if another renewal extended the approval. A renewal that writes the
  claims of its request fails after the fourth miss.
- A renewal that keeps the stored claims writes only the signature and the
  times. After a changed signature, the approval must still list every
  claim that the sign-in releases. If it does not, the sign-in fails. If
  the stored expiry is already the new expiry (60 seconds of difference are
  permitted), another renewal extended the approval. The sign-in succeeds
  and writes nothing. If the stored expiry is earlier, the renewal writes
  again over the signature that it read last. The startup re-sign of old
  signatures keeps the expiry, so this write extends it.
- A browser sign-in that asks for claims writes the claims of its request.
  After a changed signature, the renewal compares the approval with the
  approval that the sign-in read. Each claim that was in a list that the
  sign-in read, and that the request writes to that list again, must still
  be in that list. If this is true, the renewal writes again over the
  signature that it read last. If it is not true, another sign-in
  removed a claim. The sign-in fails and the approval stays as it is. Thus a
  sign-in never writes back a claim that a later sign-in removed from the
  approval. A claim that admin policy added (it was not in the approval that
  the sign-in read) does not have to be in the approval.
- The same comparison occurs before the sign-in uses its login request. If
  it fails there, the sign-in does not use the login request. The person
  can use it again.
- When the renewal step ends, the approval lists every claim that the
  sign-in releases.
- A sign-in that uses the saved approval checks the approval again when it
  ends. If the approval was revoked or expired during the sign-in, the
  sign-in fails and the revocation stays. A device gets `consent_required`.
- A decision of the person on the consent page during a sign-in that uses
  the saved approval ends that sign-in. The new decision stays as the person
  made it. The person starts the sign-in again.
- A device sign-in checks the device again after it gets the keys of the
  relying party. A device that was revoked during the sign-in gets no
  assertion.
- Each revoke that changes an approval writes one audit record with the
  event `saved_approval.revoked`. This applies to the account, an
  administrator, and the local command. The actor is the id of the calling
  account, or `local-cli`. The subject is the account of the approval. The
  detail is
  `approval_id=<id> audience=<relying party> application_id=<id or ->`.
  A refused revoke writes no record. A repeat revoke of an approval that is
  already revoked writes no record.
- A purge deletes all approvals of the account.

Rules for local applications (DNS-less local relying parties):

- The audience of the approval is the fingerprint of the local application.
  The approval has no application.
- A consent-page decision with claims stores a new approval with a new id.
- A silent completion uses the same id and renewal rules as a browser
  sign-in. A request with no claims keeps the stored claims and renews the
  expiry. A request with claims records the claims of the request. A local
  application records no offered terms.
- A request that admin policy alone covers (`forced_allow` for every
  required claim) completes with no consent page. It stores an approval for
  the forced claims. This also occurs when the person never decided, or
  revoked the approval earlier.

CLI (TCP commands read the API key from `LINKKEYS_API_KEY`):

```sh
linkkeys account list-approvals
linkkeys account revoke-approval <approval_id>
linkkeys user list-approvals <user uuid>
linkkeys user list-approvals <username or uuid> --local
linkkeys user revoke-approval <user uuid> <approval_id>
linkkeys user revoke-approval-local <username or uuid> <approval_id>
```

The `--local` and `-local` forms use the local database and do not need an
API key. `revoke-approval-local` writes the same audit record as the other
revoke paths, with the actor `local-cli`.

---

## 5. Data model & env

New tables (Postgres + SQLite, single‑file idempotent migrations):

- `claim_type_policies` — the registry.
- `trusted_issuers` — `(claim_type, issuer_domain)`.
- `profile_claim_prefs` — per‑profile auto‑sign toggle.
- `release_policies` — `(audience, claim_type, disposition)`; `*` = global.
- `claim_approval_queue` — pending approvals.
- `account_challenges` — digests for single-use account actions.
- `verified_contact_methods` — private verified account destinations.
- `notification_outbox` — encrypted pending notification data.
- `browser_sessions` — digests and state for opaque browser sessions.
- `user_release_prefs` — `(user_id, audience, claim_type)`; `*` = any domain.

Env:

- `CONSENT_FORCED_ALLOW` / `CONSENT_FORCED_DENY` — **deprecated**. Seeded once into
  `release_policies` (audience `*`) on first boot if the table is empty; the DB is
  now the source of truth. A `TODO` marks removal in a later session.
- `PUBLIC_ORIGIN` — required HTTPS origin for verification and recovery links
  when SMTP is enabled.
- `MAX_PROFILES_PER_ACCOUNT` — default 1 (hides multi‑profile UI).

---

## 6. Known limitations / follow‑ups

1. **Lane‑C external‑signature storage — DONE (foundation).** `claim_signatures`
   no longer FKs `signed_by_key_id` to `domain_keys` and the column is widened to
   text, so an issuer's signature stores verbatim. An append‑only `peer_keys`
   cache (with the issuer's `expires_at`/`revoked_at`) lets stored signatures be
   re‑verified later. `services::attestation` provides `verify_deposit_request`
   (checks the signing request of the subject), `verify_and_store_attested`
   (trusted‑issuer gate → signature verify → store with the used‑id record)
   and `verify_stored_claim` (the one‑click verify). The issuer's signature is **kept and exposed** per
   `docs/claim-trust-verification.md`. Deposit is a **CBOR-RPC op**
   (`Attestation/deposit-claim`, server-to-server, dispatched like the other
   protocol services — not a REST route). The operation is anonymous, so a
   deposit must carry the signing request of the subject. The subject domain
   checks the request with its own keys before it reads account data: a live
   request for this subject and claim type, from an issuer that signed the
   claim and is trusted for the claim type. One request gives at most one
   stored claim of each claim type (table `used_signing_requests`). Each
   failure of the request, and an account that does not exist, gets the same
   refusal, so a deposit does not show whether an account exists. The
   operation also has limits: at most 8 signing domains and 32 signatures in
   one claim, a per-peer rate limit, and a per-account limit on stored
   claims. See [`UPGRADING.md`](UPGRADING.md). The user-initiated **signing request**
   is `liblinkkeys::signing_request` + the CSIL `SigningRequest` envelope;
   `attestation::mint_signing_request` produces it (TTL `SIGNING_REQUEST_TTL_SECONDS`,
   default 2 days for non-portable-device logistics). The full loop has UIs:
   **Request** (the account page's "Ask a site to confirm something about you"
   section → a code to copy), **Issue/receive** (`/app/admin/issue`,
   `BrowserIssuer/*` — admin pastes a request, it's
   verified against the subject's keys, the admin signs the attested claim). The
   issuer then **deposits it server-to-server** to the subject's home domain over
   the generic CBOR-RPC carrier (`POST /csil/v1/rpc` → `Attestation/deposit-claim`,
   resolved via DNS / the request's `callback`) — no user round-trip; if the
   domain is unreachable it falls back to handing the user the claim. Trusting an
   issuer caches its keys (so the sync deposit op verifies). The carrier speaks
   the **canonical CSIL-RPC v1 transport** (`csilgen-transport` — tag-24 payloads,
   `id`/`variant`, the status registry; vendored under `crates/csilgen-transport`
   for now, to swap for the git/published crate later), and `/csil/v1/rpc` is the
   single CBOR-RPC carrier over the web (shares `dispatch()` with TCP), so the web
   carries the whole RPC surface without per-op routes. Nothing left on the
   attestation track.
2. **SMTP delivery is optional.** The server reports email as an available
   channel only when the SMTP worker is ready. The SMTP and worker design is in
   [`developing/outbound-communications-and-account-recovery.md`](developing/outbound-communications-and-account-recovery.md).
3. **Verification request rate limiting is process-local.** Requests are
   throttled per subject. Configure applicable limits on the SMTP relay too.
4. **Per‑profile claim keying is pending.** Claims are still keyed by account id,
   so the identity editor operates on the default profile. Raising
   `MAX_PROFILES_PER_ACCOUNT` and using extra personas needs per‑profile claim
   keying first (it currently fails closed — no leak).
5. **All claim policy is on CSIL.** The claim-type registry and its
   translations, trusted issuers, release defaults, the approval queue, and the
   two read-only previews (`preview-release-policy`, `preview-issuer-policy`)
   are `Admin` operations. The browser app uses them, and so can the CLI
   (`linkkeys policy ...`) or any API client. Pure logic lives in
   `liblinkkeys::claim_policy` and `liblinkkeys::consent`.

---

## 7. Suggested test flow (trust IDP → apps; users choose per‑domain / any‑domain)

1. As admin, open `/app/admin/policy`. Confirm the seeded claim types; add any you
   want (e.g. `pronouns`, lane A). Optionally add a `forced_deny` rule for a
   sensitive type, or a `forced_allow` for a specific app audience.
2. As a user, open `/app/account`. Fill in `display_name`, `handle`, and
   `website`. Verify `email`. Get the link from the configured SMTP test inbox.
   LinkKeys does not write action links to its log. Under **How each detail is
   handled**, select **Share with every application without asking me** for
   `handle`.
3. From a relying‑party app, start a login that requests `handle`, `display_name`,
   `email`. On the consent screen, `handle` is pre‑checked (standing "any domain"
   pref); the user confirms.
4. Confirm the RP receives exactly the consented claims (scoped by
   `compute_authorized_claims`), and that an admin `forced_deny` on a type
   suppresses it even if the user checked it.
