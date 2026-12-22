# Application claims

An application claim is a signed statement about an application. It is not a
statement about a person. The home domain of the application signs it. The
application holds its claims and gives them to other applications.

Examples: the display name of the application, its homepage, its support
contact, and its publisher.

This guide is for operators and for application developers. The wire types are
in the CSIL section "Application claims". The protocol page is
[`spec/reserved/application-claims.md`](spec/reserved/application-claims.md).

## What an application claim is and is not

An application claim:

- Is about one application. The subject is an `ApplicationRef`: the account
  UUID, the home domain of the account, and the application ID.
- Is signed by the home domain under the tag
  `linkkeys-application-claim-v1alpha`. The application ID is in the signed
  bytes.
- Always has `expires_at`. The life is short. The home domain signs a new copy
  when the application reads its claims and less than half of the life
  remains.
- Uses its own claim-type registry. The user claim types do not apply.

An application claim is not:

- A user claim. A user claim cannot verify as an application claim. An
  application claim cannot verify as a user claim. The tags and the signed
  bytes are different.
- A permission. A valid claim tells an audience a fact that the home domain
  signed. The audience decides what the fact means.
- About an application instance. All instances of one application share the
  claims of that application.

## Subjects

Two kinds of account can be the subject of application claims:

| Account | Application IDs that can have claims |
| --- | --- |
| An application account | Only the `application_id` of the account. |
| A human account | Each application ID for which the account enrolled one or more application instances (`Account/enroll-application-instance`). |

The server refuses these subjects:

- An administrator account.
- An inactive account.
- A purged account.
- An application ID that the account does not have. The answer is "no such
  application for this account", with the wire status `MalformedEnvelope`
  (1). The answer is the same for an unknown account.

These are CSIL-RPC operations. A client sees the wire status of the reply,
not an HTTP status. The server maps each refusal to a wire status:

| Refusal | Wire status |
| --- | --- |
| Not permitted (401 or 403 in the server) | `Forbidden` (4) |
| Rate limited (429 in the server) | `Unavailable` (7) |
| A server error (500 or more in the server) | `Internal` (6) |
| Each other refusal (400, 404, and the other 4xx codes in the server) | `MalformedEnvelope` (1) |

The web UI finds the "no such application" case by the message text `no
such application for this account`. The wire has no separate code for this
case. Do not change that text.

## Who sets a claim

Each claim type has a `set_by` value:

| `set_by` | Who can set and remove a claim of this type |
| --- | --- |
| `administrator` | An administrator with the `manage_claims` relation. |
| `account_owner` | An administrator with the `manage_claims` relation, or the human account that enrolled the application. |

More rules:

- An application account cannot change its own application claims. The server
  refuses the change with the wire status `Forbidden` (4).
- Only a human account uses the self-service operations
  (`Account/set-my-application-claim` and `Account/remove-my-application-claim`).
- An administrator can set a claim of any type for any valid subject.
- An application has one claim of each type. A second set replaces the value.
  The `claim_id` stays the same.
- The server records the account that set the value (`set_by_user_id`).
- An administrator change writes an audit record:
  `application_claim.set` or `application_claim.removed`. The actor is the
  administrator. The detail is `<application id>/<claim type>`. A change by
  the account owner writes no audit record.

## The registry

The application claim types are in their own registry. Each entry has these
fields:

| Field | Rule |
| --- | --- |
| `claim_type` | 1 to 128 characters. Letters, digits, `-`, `_`, and `.`. |
| `label` | 1 to 128 characters. |
| `description` | Optional. At most 1024 characters. |
| `value_type` | A `ClaimValueType`. The value rules are the same as for user claim types. |
| `max_bytes` | 1 to 33792. |
| `set_by` | `administrator` or `account_owner`. |

`Admin/set-application-claim-type` makes a type or changes a type.
`Admin/remove-application-claim-type` removes a type. It also deletes each
stored claim of that type.

### The default types

At the first server start on a database, the server adds these types to an
empty registry:

| `claim_type` | Label | `value_type` | `max_bytes` | `set_by` |
| --- | --- | --- | --- | --- |
| `display_name` | Display name | `text` | 256 | `account_owner` |
| `homepage_url` | Homepage | `url` | 2048 | `account_owner` |
| `support_contact` | Support contact | `text` | 512 | `account_owner` |
| `publisher` | Publisher | `text` | 256 | `administrator` |

The server adds the default types one time only. It records this in the
`completed_seeds` table, and a backup keeps that record. Your changes and
removals stay. If you remove every type, the registry stays empty: a server
start does not add the default types again. A registry that had one or more
entries before this record existed counts as seeded, and the server does not
add types to it.

## Lifetime and renewal

The home domain signs each copy of a claim with `attested_at` and
`expires_at`. Both are whole seconds. The life of one copy is
`APPLICATION_CLAIM_LIFETIME_SECONDS`. The default is one day.

A verifier refuses a claim whose `expires_at` is more than 30 days after its
`attested_at`. A verifier accepts a signature when the key was valid at
`attested_at`. Thus the limit stops a person with a stolen domain key from
making claims that stay valid for years after the key is revoked.

The application gives its claims to an audience directly. The home domain is
not in that path. Thus the home domain cannot take a claim back from an
audience. The short life is the only limit on a copy that the home domain no
longer agrees with.

When the application reads its claims, the server examines each stored copy:

- If more than half of the life remains, the server sends the stored copy.
- If not, the server signs a new copy with the same `claim_id`, a new
  `attested_at`, and a new `expires_at`. It stores the new copy and sends it.

Thus a read never sends an expired copy. Renewal occurs on these reads:
`ApplicationClaims/get-claims`, `Account/list-my-application-claims`, and
`Admin/list-application-claims`.

An application must read its claims again before the copies that it holds
expire. Read them again when less than half of the life remains.

## What the server sends

A read sends a claim only when all of these conditions are true:

- The account can be a subject now (see "Subjects").
- The application ID is still one of the applications of the account.
- The claim type is in the registry, and the server knows its stored rule.
- The stored value passes the current rule of its type.

### When a rule changes

An administrator can change a type so that a stored value is not valid. An
example is a smaller `max_bytes`. The server then keeps the value but does not
send it and does not sign it again. The claim comes back when somebody sets a
valid value, or when the rule permits the value again.

A copy that the application already holds stays valid until its `expires_at`.

### When the application ID changes

`Admin/set-application-id` changes the application ID of an application
account. The claims of the old application ID stay in storage, but the server
does not serve them and does not let anyone set them. A read does not delete
them. When an administrator changes the application ID back, the server
serves the claims again.

`Admin/list-application-claims` does not show the claims of an old
application ID. To delete them, you must know the old application ID and
the claim type. The audit log has them: `user.application_id_set` records
each new application ID, and `application_claim.set` records
`application_id/claim_type` for each claim that an administrator set. Then
use `Admin/remove-application-claim` with the old application ID.

A copy that the application already holds stays valid until its `expires_at`.

### When a claim or the account is removed

- `Admin/remove-application-claim` and `Account/remove-my-application-claim`
  delete the stored claim. A copy that the application already holds stays
  valid until its `expires_at`.
- A deactivated account gets no claims. `ApplicationClaims/get-claims` refuses
  the request.
- A purge deletes all application claims of the account in the purge
  transaction.

## How an application gets its claims

There are two paths.

### With an API key

An application account with an API key calls
`Account/list-my-application-claims`. The answer has the claims of the
application ID of the account. Give `application_id` to read only one
application. Use this path when the application has an API key at its home
domain.

### With an application key

An application instance with enrolled application keys (see
[Application keys](application-keys.md)) calls `ApplicationClaims/get-claims`.
The request needs no API key. The signature is the authentication.

1. Make an `ApplicationClaimsRequest`:
   - `application`: the `ApplicationRef` of the application.
   - `instance_id`: the instance that signs.
   - `requested_at`: the current time.
   - `nonce`: 16 to 64 random bytes.
2. Encode it as deterministic CBOR.
3. Sign `CBOR([tag, request_bytes])` with an ML-DSA-65 `sign` key of the
   instance. The tag is `linkkeys-application-claims-request-v1alpha`.
4. Send the `SignedApplicationClaimsRequest` to the home domain of the
   application.

The home domain accepts the request only when all of these conditions are
true:

- The application is of this domain, and the identifiers are well formed.
- The instance exists.
- `requested_at` is within `APPLICATION_KEY_CLOCK_SKEW_SECONDS` of the server
  clock.
- The key is a `sign` key of the instance. Its algorithm is ML-DSA-65, or
  Ed25519 before the classical sunset (2027-01-21). It is not revoked and not
  expired.
- The signature verifies.
- The account can be a subject. For an application account, the application ID
  in the request is the application ID of the account.
- The nonce was not used before by this instance. The server keeps each nonce
  for two times the clock skew plus 60 seconds.

Each refusal gets the same answer: "the application claims request was
refused", with the wire status `Forbidden` (4). Thus a caller cannot find
which applications and instances exist. The public-read rate limit applies.

The Go SDK has `SignApplicationClaimsRequest`. Send the request with the
generated `ApplicationClaimsClient`.

## How an audience verifies claims

The audience is the application that receives the claims. Usually the claims
arrive in an application session open (see
[Application sessions](application-sessions.md)).

Call `Rp/verify-application-claims` on your own RP server:

- `application` is the application that the claims must be about. Take it from
  a verified application session (the caller of the session) or from your
  configuration. Never take it from the claims.
- `claims` holds 1 to 64 claims. The claims can have at most 16 signing domains
  together.

The RP server gets the keys of each signing domain from its cache, or from the
domain over TCP. It applies the revocations. Then it checks each claim. The
answer has the shape of `Rp/verify-claims`: one `ClaimCheck` for each claim.

| Field | Meaning |
| --- | --- |
| `claim_status` | `wrong_subject` when the claim is about a different application. For a claim about the correct application: `bad_timestamp`, `unsigned`, `expired`, or `valid`. |
| `signing_domains` | One entry for each signing domain, in ascending order, with the result of its own signatures. A domain whose keys the RP cannot get is `keys_unavailable`. |
| `verified` | True only when `claim_status` is `valid`, each entry is `valid`, and the home domain of the application is a signing domain. |

The home domain must sign. A claim that only a different domain signed has
`verified: false`. The answer has no entry for the home domain in that case,
although `claim_status` and each entry can be `valid`. Always use `verified`.

A signature counts when its key was valid at `attested_at`. A domain key that
expired or was revoked after `attested_at` does not make the claim invalid.
`expires_at` limits the claim.

The Go SDK has `VerifyApplicationClaims` and `ApplicationClaimVerified`. See
[the Go SDK guide](../sdks/regular-rp/go/README.md).

## Operations

All operations are available on the TCP carrier and on `POST /csil/v1/rpc`.
On a headless server, `/csil/v1/rpc` is off. To turn it on, set
`HEADLESS_APPLICATION_RPC=true`. Then it serves only the `ApplicationClaims`
and `Rp` operations of this table.

| Operation | Authentication |
| --- | --- |
| `Admin/list-application-claim-types` | Browser session or API key, with the `admin` relation |
| `Admin/set-application-claim-type` | Browser session or API key, with the `admin` relation |
| `Admin/remove-application-claim-type` | Browser session or API key, with the `admin` relation |
| `Admin/list-application-claims` | Browser session or API key, with the `manage_claims` relation |
| `Admin/set-application-claim` | Browser session or API key, with the `manage_claims` relation |
| `Admin/remove-application-claim` | Browser session or API key, with the `manage_claims` relation |
| `Account/list-application-claim-types` | Browser session or API key of the account |
| `Account/list-my-application-claims` | Browser session or API key of the account |
| `Account/set-my-application-claim` | Browser session or API key of a human account. Only for a type with `set_by: account_owner`. |
| `Account/remove-my-application-claim` | Browser session or API key of a human account. Only for a type with `set_by: account_owner`. |
| `ApplicationClaims/get-claims` | The signature of an application signing key of the instance. No API key. Rate limited. |
| `Rp/verify-application-claims` | API key with the `api_access` relation. The account request rate applies. |

`Admin/remove-application-claim` works when the subject is no longer a valid
subject. Use it to remove what is left.

## Configuration

| Variable | Default | What it does |
| --- | --- | --- |
| `APPLICATION_CLAIM_LIFETIME_SECONDS` | `86400` | The life of one signed copy of a claim. |

The server refuses to start when the value is less than 60 or less than ten
times `APPLICATION_KEY_CLOCK_SKEW_SECONDS`. It also refuses a value more than
`2592000` (30 days). With the default skew of 300 seconds, the minimum is 3000.

A lower value makes a removed or changed claim stop sooner. It also makes the
home domain sign more often.

`APPLICATION_KEY_CLOCK_SKEW_SECONDS` also sets the permitted clock difference
for `ApplicationClaims/get-claims`.

## Storage and backup

The tables `application_claim_types` and `application_claims` hold the
registry and the values. The automatic migrations make them. The portable
backup includes both tables.

## Interfaces

The web UI calls application claims "application details".

| Page | What you can do |
| --- | --- |
| Account page (`/app/account`), "Details about your applications" | A human account reads, sets, and removes the details of the applications that it enrolled. It can set only types with `set_by: account_owner`. |
| Administrator account page (`/app/admin/users/<id>`), "Application details" | Read, set, and remove the claims of the account. |
| Administrator policy page (`/app/admin/policy`), "Application detail types" | Read, make, change, and remove registry types. |

The `linkkeys` command sends each request over TCP with the API key in
`LINKKEYS_API_KEY`. The account of the key needs the relation of the
operation (see "Operations"):

```sh
# The registry
linkkeys policy list-application-claim-types
linkkeys policy set-application-claim-type tier --label "Tier" \
  --value-type text --max-bytes 64 --set-by administrator
linkkeys policy remove-application-claim-type tier

# The values
linkkeys claim list-application-claims <account-uuid> [--application-id <id>]
linkkeys claim set-application-claim <account-uuid> <application-id> tier gold
linkkeys claim remove-application-claim <account-uuid> <application-id> tier
```

`set-application-claim-type` uses `--max-bytes 33792` when you do not give
it. Each command takes `--server host:port`.

An account manages the claims of its own applications with the `account`
commands. The account of the API key is the subject, so the commands take no
account UUID. They use the self-service `Account` operations, and the server
applies the same rules as on the account page:

```sh
# The types, and which types an account can set (set_by=account_owner)
linkkeys account list-application-claim-types

# The values of your applications
linkkeys account list-application-claims [--application-id <id>]
linkkeys account set-application-claim <application-id> <claim-type> <value>
linkkeys account remove-application-claim <application-id> <claim-type>
```

Example: give the application `notes` of your account the display name
"My Notes":

```sh
LINKKEYS_API_KEY=... linkkeys account set-application-claim notes display_name "My Notes"
```

These rules apply to a set or a remove:

- Only a human account can set or remove a value.
- The application ID must be an application that the account enrolled.
- The type must have `set_by: account_owner`.

An application account can only list its claims. The commands send the value
as UTF-8 text, as the account page does.
