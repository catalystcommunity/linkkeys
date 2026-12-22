# Device enrollment and sign-in without a browser

A device can sign in to LinkKeys with no browser. The device makes a key pair
and enrolls the public key for one account at the home domain of the account.
After enrollment, the device signs short device proofs. The home domain
accepts a device proof as a sign-in.

Use this for a command-line tool, a server, or another device that has no
browser.

This guide is for people who use devices, for operators, and for application
developers. The design is in
[Device enrollment and attestation](device-enrollment-and-attestation.md).
This guide describes the first part of that design that is built. See
"Limits of this version".

## Words

| Word | Meaning |
| --- | --- |
| Device | A program on a computer that holds one device key for one account. |
| Device key | An ML-DSA-65 key pair. The private key (a 32-byte seed) stays on the device. |
| `device_key_id` | The fingerprint of the public key. The home domain assigns no other ID. |
| Enrollment token | A one-time secret text. An authenticated party makes it. The new device uses it to enroll. |
| Enrollment record | A `DeviceEnrollment` that the home domain signs one time. It has no expiry. |
| Device proof | A `DeviceProof` that the device key signs. It binds one request and has a short life. |
| Human account | An account of the kind `human`, with no `application_id`, that is not an administrator account. |
| Live device | A device whose enrollment is not revoked. |

## Who can use devices

Only a human account can enroll and use a device. The account must be active
and not purged. An administrator account and an application account cannot
use devices.

An account can have at most `DEVICE_MAX_PER_ACCOUNT` live devices (default
50). At the limit, the home domain refuses a new enrollment token and refuses
an enrollment. The wire status is `Forbidden` (4). The message tells the
limit. A refused enrollment does not use the token. Revoke a device to free a
place. A revoked device does not count. The home domain checks the limit in
the same transaction as the write, so two enrollments at the same time cannot
go past it.

## Enroll the first device

1. Get an enrollment token. Use one of these:
   - The account page in the web UI.
   - `Account/create-device-enrollment-token` with an API key of the account,
     for example `linkkeys account create-device-token`.
2. Give the token to the new device. Use a safe path. See "Security notes".
3. On the device, enroll with the token. See "The device command".

The token is shown one time. It expires after
`DEVICE_ENROLLMENT_TOKEN_TTL_SECONDS` (default 10 minutes). It works one time.
You can give a label when you make the token, for example "build server". The
label is at most 64 characters. Only the account sees it. The home domain
copies it to the enrollment.

An account can have at most 5 tokens that are not used and not expired. A
sixth request gets the wire status `Unavailable` (7). Use a token, or wait
until one expires.

### What enrollment does

The device:

1. Makes a new ML-DSA-65 key pair for this account.
2. Makes a `DeviceEnrollmentRequest`: the home domain name, the algorithm, the
   public key, the key protection, the SHA-256 of the token text, and the
   current time.
3. Signs `CBOR([tag, request_bytes])` with the new key. The tag is
   `linkkeys-device-enrollment-request-v1alpha`. The signature proves that
   the device holds the private key.
4. Sends the signed request and the token to `Device/enroll`.

The home domain:

1. Finds the token by its SHA-256. The token must be unused and not expired.
2. Checks that the account can use devices.
3. Checks the request. All of these must be true:
   - The algorithm is `ml_dsa_65`. The home domain refuses `ed25519` for a
     new enrollment.
   - The public key is well formed.
   - The signature verifies.
   - The domain is this domain.
   - The token digest matches.
   - The request time is within `DEVICE_CLOCK_SKEW_SECONDS`.
4. Signs the enrollment record with its signing keys under
   `linkkeys-device-enrollment-v1alpha`.
5. In one transaction, marks the token used and stores the enrollment. When
   an enrolled device made the token, the transaction also checks that this
   device is not revoked. The enrollment records which device made the token.
6. Sends the signed record to the device. The device keeps it.

A wrong token, an expired token, and a used token get the same answer: wire
status `Forbidden` (4). A token whose maker device is revoked gets the same
answer. A valid token for an account that cannot use devices now (for
example, a disabled account) also gets `Forbidden`. Its message tells that
the account cannot use devices. Only a holder of a valid token sees this
message, and the account gave the token to that holder. The token stays
unused. An account at the device limit also gets `Forbidden`, and the token
stays unused.

A device key that is already enrolled gets the wire status
`MalformedEnvelope` (1), and the token stays unused. Make a new key to enroll
again. `linkkeys device enroll` makes a new key each time, so it does not get
this answer. Another client can see only the status and the message text. No
special status tells this case.

## Enroll another device from an enrolled device

An enrolled device can make an enrollment token for a new device of the same
account. It calls `Device/create-enrollment-token` with a device proof. The
same token rules apply. The token records which device made it.

A device of a human account can make a token only in the renewal period
(see "Renewal period"). Outside the period, the home domain refuses with
wire status `Forbidden` (4). The message tells the user to sign in to the
home domain in a browser. Thus a copied device key cannot enroll new devices
without end.

When `DEVICE_APPROVAL_RENEWAL_SECONDS` is `0`, this check is off. A device
can then make tokens at all times. Thus a copied device key can enroll new
devices with no limit until a person revokes it.

The device list shows `enrolled_by_device_key_id` for each device that an
enrolled device enrolled. The field is not present when the account made the
token in a browser session or with an API key.

## Sign in at an application from a command-line tool

An application can let its command-line tool sign in with an enrolled device.
The application needs a backend that uses a LinkKeys RP server, as for a
browser sign-in. See [Deploy a relying party](DEPLOYING-RP.md).

1. The command-line tool asks the application backend to start a sign-in.
2. The backend calls `Rp/sign-request` on its RP server, as for a browser
   sign-in. It sends the `signed_request` text to the tool.
3. The tool makes a device proof for the `authorize` operation. The challenge
   body is the UTF-8 bytes of `signed_request`.
4. The tool calls `Device/authorize` at the home domain of the user, with
   `signed_request` and the proof.
5. The home domain sends `redirect_url`. This is the callback URL of the
   application with the `encrypted_token` query parameter. A browser sign-in
   sends the same token to the same callback URL in a form `POST` body. This
   value goes over TCP and not through a browser, so it can be long.
6. The tool sends `redirect_url` to the backend.
7. The backend handles the URL exactly as a browser callback:
   `Rp/decrypt-token`, `Rp/verify-assertion`, and `Rp/userinfo-fetch` when it
   needs claims.

The tool does not open the URL. It gives the URL to the backend.

A device signs each signed request that it gets. Thus a client must show the
user what the request asks for, and get a yes, before the device signs. If it
does not, an attacker can start a sign-in at an application, give the signed
request to the owner of a device, and get back a sign-in to that application
as the owner. `linkkeys device authorize` asks for a yes (see "Example: sign
in at an application"). A library client uses `describe_sign_in_request` of
the `linkkeys-device` crate. It gives the relying party domain, the name, id,
and domain of the application, the callback host, and the claim types.
Each text is safe to show. The function cleans each text with
`liblinkkeys::display_text::strip_unsafe`, then it shortens the text to 128
characters. The cleaning removes these characters:

- control characters, and line and paragraph separators;
- format characters (general category Cf), for example the bidirectional
  controls, U+200B, and the tag characters;
- the Hangul fillers;
- the variation selectors;
- the combining grapheme joiner;
- the Mongolian free variation selectors;
- the Khmer inherent vowels;
- the object replacement character;
- each combining mark after the first 4 combining marks on one base
  character. The marks of the main combining blocks and the main marks of
  the Cyrillic, Hebrew, Arabic, Thai, and Devanagari scripts and the kana
  voicing marks count together.

Each space character that is not U+0020, the tab, and the braille pattern
blank become U+0020. Each run of spaces becomes one space. Each claim list
has at most 32 entries.

The callback host has different rules. It is the host that a browser uses:
the function removes tabs and line breaks, and the spaces and C0 control
characters (U+0000 to U+001F) at the start and end. It skips the run of `/`
and `\` directly after the scheme, and ignores the user information
(`name@`). ASCII letters are in lower case. Each character of the host that
is not printable ASCII shows as `\u{XXXX}`. This includes the space. A host
that is longer than 253 characters as shown (each `\u{...}` counts as its
length, 8 to 10 characters) keeps its right end, after `…`. The port shows
such characters in the same way. A port that is longer than 8 characters as
shown keeps its left end, before `…`. An empty port and the port 443 do not
show. The function sets `callback_host_is_unusual` when the URL is
not a plain `https://host[:port]/...` with a plain host name. "Example: sign
in at an application" below gives the full list of cases. When
`callback_host_is_unusual` is true, show a warning.

The device does not verify the values. The home domain verifies the
signature of the application.

### What `Device/authorize` checks

The home domain does these steps in this sequence:

1. It checks the device proof (see "Device proofs"). This is local work. Thus
   a caller without an enrolled device cannot make the home domain fetch the
   keys of an application.
2. It checks the signed request of the application, as for a browser sign-in.
   This can fetch the keys of the domain of the application.
3. It reads the device and the account again. They must still be valid.
4. It applies the app access policies of the domain.
5. It checks the authentication requirement. A device sign-in is one factor
   (`device`).
6. It applies the renewal period rule (see "Renewal period"). For a human
   account outside the period, it refuses with `sign_in_required`.
7. It finds the saved approval of the account for the application and
   decides which claims to release. There is no consent page.
8. It makes the assertion and encrypts it for the application.
9. It records the sign-in as an authentication of the account with the
   method `device` and sets `last_used_at` of the enrollment.

A device that is revoked or not enrolled stops at step 1 or step 3. It gets a
plain refusal, never a typed refusal code. Step 6 occurs before step 7, so a
device that gets `sign_in_required` learns nothing about the saved approvals
of the account.

### No consent page

`Device/authorize` never shows a consent page. It signs in only when a saved
approval of the account already covers the request. This is also true for a
request that asks for no claims: the first sign-in to an application is
always a browser sign-in, where the user says yes. The rules are the rules of
a browser sign-in with no consent step:

- The account approved this application before, in a browser.
- The request asks for no claim type that the account did not see for this
  application.
- The saved approval covers each required claim, and each required claim has a
  value.
- The domain release policy forces no new claim.
- The request is not a claims update.

When these rules fail, the home domain answers with a
`DeviceAuthorizeRefusal` that has the code `consent_required`. The user must
sign in to the application one time in a browser, then try the device again.

This path never stores a claim value and never adds a claim to an approval.

### Typed refusals

`Device/authorize` has two output arms. `DeviceAuthorizeResponse` is a
sign-in. `DeviceAuthorizeRefusal` is a refusal that the user can correct in a
browser. It has a `code` and a `message`:

| Code | Number | Meaning | What the user does |
| --- | --- | --- | --- |
| `consent_required` | 1 | No saved approval covers the request. | Sign in to the application in a browser. |
| `more_factors_required` | 2 | The application asks for more than one sign-in factor. | Sign in to the application in a browser. |
| `sign_in_required` | 3 | No person signed in to the home domain for this account in the renewal period. Not used for an application account. | Sign in to the home domain in a browser. |

A client must read the code. It must not read the message text, because the
text can change. A client must refuse a code that it does not know. All other
failures are transport errors. `linkkeys device authorize` exits with code 3
for each code.

### Renewal period

The renewal period starts at the last interactive authentication of the
account. An interactive authentication is a sign-in that a person did at the
home domain. Its method is not `device`. An example is a browser sign-in
with a password. A device sign-in does not start a renewal period and does
not change this time. The default renewal period is 30 days
(`DEVICE_APPROVAL_RENEWAL_SECONDS`).

The rule applies to each account that is not an application account (see
below). Only a human account can use a device today, so the rule applies to
each account that has a device:

- Inside the renewal period, the device sign-in works and gives the saved
  approval a new expiry. The approval keeps its id and its approved claims.
- Outside the renewal period, the home domain refuses the device sign-in with
  `sign_in_required` and issues nothing. The saved approval keeps its expiry.
  After the person signs in to the home domain in a browser, the device works
  again.
- An account with no interactive authentication on record is outside the
  renewal period.
- The end of the period is in the period: a device sign-in exactly
  `DEVICE_APPROVAL_RENEWAL_SECONDS` after the last interactive authentication
  works.

Thus a device key alone cannot keep access without end. This is the same idea
as the renewable ticket of Kerberos: a person must authenticate again before
the renewal limit.

The rule does not apply to an application account (an account of the kind
`application` with an `application_id`), because no person signs in for it.
It never gets `sign_in_required`. A device sign-in gives its saved approval a
new expiry only inside a renewal period, the same as for a human account.
Outside the period, the approval keeps its expiry. The device works until the
approval expires or an administrator revokes the device. This version does
not let an application account enroll or use a device (see "Who can use
devices"). Thus this exception has no effect yet.

When `DEVICE_APPROVAL_RENEWAL_SECONDS` is `0`, the renewal period check is
off: no device sign-in gets `sign_in_required`, and no device sign-in gives a
saved approval a new expiry. A device then works until the saved approval
expires (default one year after the last browser sign-in to the application).
Also, each device can make enrollment tokens at all times. Thus a copied
device key can enroll new devices with no limit until a person revokes it.

A browser sign-in to the application always gives the saved approval a new
expiry. When an approval expires, the device gets `consent_required`.

To list or revoke the saved approval that a device sign-in needs, see
[Saved approvals](claim-policy-and-consent.md#saved-approvals)
(`linkkeys account list-approvals` / `revoke-approval`,
`linkkeys user list-approvals` / `revoke-approval`). If a saved approval is
revoked while a device sign-in runs, the sign-in fails and the revocation
stays.

### One factor only

A device sign-in is one factor. When the application asks for two or more
factors (`authentication_requirements`), the home domain answers with a
`DeviceAuthorizeRefusal` that has the code `more_factors_required`. The user
must sign in to the application in a browser.

## Device proofs

A device proof is a `DeviceProof` that the device key signs under
`linkkeys-device-proof-v1alpha`:

| Field | Value |
| --- | --- |
| `subject_user_id`, `subject_domain` | The account of the enrollment. |
| `device_key_id` | The device key. |
| `audience` | The domain that verifies the proof. For the `Device` operations, the home domain name. |
| `challenge` | SHA-256 of the deterministic CBOR array `["Device", op, body]`. `body` is a byte string. |
| `issued_at`, `expires_at` | A short window. The default life is 120 seconds. |

The proof carries the signed enrollment record.

| Operation | `op` | `body` |
| --- | --- | --- |
| `Device/create-enrollment-token` | `create-enrollment-token` | The UTF-8 bytes of the label, or empty. |
| `Device/authorize` | `authorize` | The UTF-8 bytes of `signed_request`. |
| `Device/unenroll` | `unenroll` | Empty. |

The home domain accepts a proof only when all of these are true:

- The enrollment record verifies against the signing keys of the home domain.
  A key counts when it was valid at `enrolled_at`. Thus a domain key rotation
  does not stop an enrolled device.
- The subject and `device_key_id` of the proof are the ones of the record.
- The device key signed the proof.
- The audience is this domain, and the challenge is the challenge of this
  operation and body.
- `issued_at` is not later than now plus `DEVICE_CLOCK_SKEW_SECONDS`.
- `expires_at` is after `issued_at`, and the life is not more than
  `DEVICE_PROOF_MAX_LIFETIME_SECONDS`.
- The proof has not expired.
- The enrollment is in the enrollment table now, for the same account and the
  same public key, and it is not revoked.
- The account can use devices.
- The proof was not used before. The home domain records each proof until it
  expires.

Make a new proof for each request.

## Revocation

A revoked enrollment never becomes valid again. To use the device again, make
a new key and enroll it as a new device.

| Who | How |
| --- | --- |
| The account | The account page, or `Account/revoke-device`. |
| An administrator | `Admin/revoke-user-device`. It needs the `admin` relation. |
| The device | `Device/unenroll`, with a device proof. A thief with the device can only remove trust, so this is safe. There is no cascade. |
| A purge | A purge revokes each enrollment of the account, deletes its tokens, and removes the device labels. |

Revocation is permanent. A second revocation returns the first `revoked_at`.
After revocation, the home domain refuses each proof of the device.

Revocation also deletes each unused enrollment token of the account whose
maker device is revoked. Thus a person who copied the device key cannot make
tokens before the revocation and enroll a new device after it. A token that the account made in
a browser or with an API key stays usable. Enrollment also refuses a token of
a revoked device, and a revoked device cannot store a new token. These
checks occur in the same transaction as the write.

### Revoke a stolen device

A person with a copy of the device key can make tokens and enroll more
devices. To remove these devices too, give a "compromised since" time with
the revoke (`compromised_since` in `Account/revoke-device` and
`Admin/revoke-user-device`). Use the earliest time when another person
possibly had the key.

With a "compromised since" time, the home domain revokes these devices in one
transaction:

1. The device of the request.
2. Each device that this device enrolled at or after the time. A device
   enrolled exactly at the time is included. The home domain stores
   `enrolled_at` in whole seconds. Thus it rounds the time down to whole
   seconds first. A device enrolled in the same second as the time is
   included. The audit record has the rounded time.
3. Each device that a device of step 2 or step 3 enrolled, at any time. These
   devices come from the compromised device.

The cascade stays in the account of the device. It goes through devices that
are already revoked. It deletes the unused tokens of each revoked device.

Without a time, the home domain revokes only the device of the request. Use
this for a healthy device that you retire. Its devices stay.

The response has `also_revoked`: the `device_key_id` of each other device
that the request revoked. A device that was revoked before is not in it.

The home domain refuses a time that is more than 5 minutes after now. The
wire status is `MalformedEnvelope` (1). The 5 minutes permit a clock
difference.

Each revoke that changes a device writes one audit record. A revoke changes
a device when it revokes the device of the request or, with a time, one or
more other devices. The record has IDs and times only:

- Event: `device.revoked` for `Account/revoke-device`,
  `Admin/revoke-user-device`, and `user revoke-device-local`.
  `device.unenrolled` for `Device/unenroll`.
- Actor: the ID of the calling account. For the local command, `local-cli`.
  For `Device/unenroll`, `device`.
- Subject: the account that owns the device.
- Detail: `device_key_id=<id>`. When the request gave a time, the detail also
  has ` compromised_since=<time> also_revoked=[<id>,...]`.

A refused request writes no record. A repeat revoke that changes no device
writes no record.

Devices enrolled before the migration `2026-12-19-000001_device_enrolled_by`
have no record of the device that enrolled them. A revoke with a time does
not find them. After you revoke a stolen device, examine the device list.
Revoke each device that you do not know, one at a time.

You can revoke a device that is already revoked again, with a time. The
cascade then runs. The first `revoked_at` does not change. Thus, if you
revoked a device and learn of the theft later, you can still remove the
devices that the thief enrolled.

To see the devices of an account, use the account page or
`Account/list-devices`. An administrator with the `manage_users` relation
uses `Admin/list-user-devices`. The list shows the label, the algorithm, the
stated protection, `evidence_verified`, `enrolled_at`, `last_used_at`,
`revoked_at`, and `enrolled_by_device_key_id`.

## Status lookup

`Device/get-enrollment-status` tells whether the home domain still enrolls a
device. It is anonymous and rate limited. The caller must know the account
UUID and the `device_key_id`. It is a lookup, not a search.

The answer is a `SignedDeviceEnrollmentStatus`, signed under
`linkkeys-device-enrollment-status-v1alpha`:

| `state` | Meaning |
| --- | --- |
| `enrolled` | The device is enrolled for the account, and the account can use devices. |
| `revoked` | The enrollment was revoked, and the account can use devices. `revoked_at` is present. |
| `unknown` | Any other case: an unknown device, a device of a different account, an account that does not exist, an account that is purged, or an account that cannot use devices now (for example, an account that is not active). `revoked_at` is not present. |

The answer for an account that is purged or cannot use devices is the same
as the answer for an unknown device, also when the device was revoked. A
purge revokes each device of the account. Thus a `revoked` answer can tell
an anonymous caller that the account is gone.

`checked_at` is the time of the answer. The caller decides how old an answer
it accepts.

## Key storage and the passphrase

The `linkkeys-device` crate keeps the enrollments of one OS user in one
directory, the store. The store is in `$LINKKEYS_DEVICE_DIR`. When that
variable is not set, the store is in the configuration directory of the OS
user:

| OS | Default store |
| --- | --- |
| Linux and other Unix | `$XDG_CONFIG_HOME/linkkeys/devices`. If `XDG_CONFIG_HOME` is not set: `~/.config/linkkeys/devices`. |
| macOS | `~/Library/Application Support/linkkeys/devices` |
| Windows | `%APPDATA%\linkkeys\devices` |

Each enrollment is one subdirectory, `<domain>_<account id>`:

| File | Contents |
| --- | --- |
| `enrollment.cbor` | The signed enrollment record, as the home domain sent it. |
| `device.key` | The private key. |
| `device.txt` | The public data as text, for people. The store does not read it. |
| `label.txt` | Optional. A private label. It never goes to the home domain. |

On Unix, directories have mode 0700 and files have mode 0600 from the time
that they are made. The store refuses a directory or a file that other users
can read or change. On other platforms, the store does not check permissions.

The store writes a new enrollment to a staging directory, then renames it.
Thus an enrollment is on disk completely or not at all.

The key file is one of these:

- Encrypted with a passphrase. The key comes from the passphrase with
  Argon2id. The file is encrypted with AES-256-GCM. The domain keys use the
  same function. This is the default.
- Not encrypted. Use this only for a machine with no person at it, for
  example CI. Anyone who can read the file as the OS user can sign in as the
  account.

The key protection of each enrollment is `software`. The device states it;
the home domain does not check it.

## Re-key after the post-quantum upgrade

Before the post-quantum release, device keys were Ed25519. A device with an
Ed25519 key replaces it automatically. No user action is necessary.

The re-key occurs at the first `linkkeys device token` or `linkkeys device
authorize` after the upgrade. The command writes a message to stderr. Then it
does these steps:

1. The old key makes a one-time enrollment token for its own account.
2. The command makes a new ML-DSA-65 key and enrolls it with that token.
3. The store replaces the files of the old enrollment with the files of the
   new enrollment. The new key file has the same protection as the old key
   file. When the old file is encrypted, the command uses the same
   passphrase for the new file.
4. The command ends the old enrollment at the home domain (unenroll).
5. The command writes the new `device_key_id` to stderr, and then does the
   requested operation with the new key.

If step 4 fails, the new enrollment stays. The old enrollment stays live at
the home domain until you revoke it (`linkkeys account revoke-device`), or until
the classical sunset (2027-01-21). After the sunset, no verifier accepts an
Ed25519 signature.

Do the re-key before the classical sunset. After the sunset, the old key
cannot sign the enrollment token, and you must enroll the device again with
a token from another source (see "Enroll the first device").

## Security notes

- **The token is a secret.** A person who has the token can enroll a device
  for the account until the token expires or is used. Move it from the
  authenticated party to the new device. Never move it in the other
  direction. Do not put it in logs, chat, or a shell history. The home domain
  stores only its SHA-256.
- **Why a token and not a user code.** The token goes from a party that
  already signed in to the new device. A remote attacker cannot start this
  flow. A user code flow starts on the new device, so an attacker can start it
  and send the code to a victim.
- **A copied software key looks like the same device.** The key is in a file.
  A person who copies the file and the passphrase can sign as the device. The
  home domain cannot see the difference. Revoke the device if the file can be
  copied.
- **The protection value is a statement by the device.** This version checks
  no evidence. `evidence_verified` is always false.
- **A proof shows origin. It is not a permission.** A device proof shows that
  the request came from the device. The authority for a sign-in is the
  assertion of the home domain, and the application decides what the user can
  do.

## Limits of this version

Built:

- ML-DSA-65 software device keys.
- Automatic re-key of an Ed25519 device key from before the post-quantum
  release. See "Re-key after the post-quantum upgrade".
- Enrollment with a one-time token.
- Device proofs, `Device/authorize`, the status lookup, unenroll, list, and
  revoke.
- Purge handling.

Not built:

- P-256 keys and hardware key stores. The server accepts only `ml_dsa_65`
  for a new device key.
- Evidence checks (TPM). `evidence_verified` is always false.
- The device agent process.
- The device ID in identity assertions. An application cannot see that a
  device made the sign-in.
- A check of a device proof by a relying party.
- Request signing for high-value actions.
- Application-key coupling, and the revocation of application keys with
  their device.
- Act-as device binding.
- WebAuthn.

## Operations

`Device` operations are available on the TCP carrier and on
`POST /csil/v1/rpc` of a server that is not headless. No `Device` operation
takes an API key. Each `Device` operation passes the public-read rate limit.

| Operation | Authentication |
| --- | --- |
| `Account/create-device-enrollment-token` | Browser session or API key of the account |
| `Account/list-devices` | Browser session or API key of the account |
| `Account/revoke-device` | Browser session or API key of the account |
| `Admin/list-user-devices` | Browser session or API key, with the `manage_users` relation |
| `Admin/revoke-user-device` | Browser session or API key, with the `admin` relation |
| `Device/enroll` | The enrollment token and the signature of the new key |
| `Device/create-enrollment-token` | A device proof |
| `Device/authorize` | A device proof |
| `Device/unenroll` | A device proof |
| `Device/get-enrollment-status` | None. Rate limited. |

### Wire status of an error

These operations use CSIL-RPC. An error has a wire status and a message. The
message is for people and can change. Use the status in code.

| Wire status | Number | When |
| --- | --- | --- |
| `Forbidden` | 4 | Authentication or permission is refused. Examples: a token that is not valid, a device proof that decodes but is refused (bad signature, wrong audience or challenge, expired, or used before), a device that is not enrolled, an account that cannot use devices, an account at the device limit, a token request outside the renewal period, a caller without the relation. |
| `Unavailable` | 7 | Wait and try again. Examples: the public-read rate limit, an account with 5 unused tokens. |
| `Internal` | 6 | A server error. |
| `MalformedEnvelope` | 1 | Each other request error. Examples: a payload that does not decode, a device proof that does not decode, an enrollment request that is not valid (for example a bad signature, another domain, another token, or a request time outside the clock difference), a label that is too long, a `compromised_since` time more than 5 minutes after now, a device or account that does not exist, a device key that is already enrolled. |

`MalformedEnvelope` is the same status for a bad request and for "not
found". The status does not tell these cases apart. Only the message tells
them apart.

## Configuration

| Variable | Default | What it does |
| --- | --- | --- |
| `DEVICE_ENROLLMENT_TOKEN_TTL_SECONDS` | `600` | How long an enrollment token stays usable. |
| `DEVICE_CLOCK_SKEW_SECONDS` | `300` | The permitted clock difference for the enrollment request time and the proof issue time. |
| `DEVICE_PROOF_MAX_LIFETIME_SECONDS` | `120` | The longest device proof life that the home domain accepts. |
| `DEVICE_APPROVAL_RENEWAL_SECONDS` | `2592000` | The renewal period. It starts at a browser sign-in to the home domain. In the period, a device of a human account can sign in, make enrollment tokens, and give a saved approval a new expiry. Outside it, the device gets `sign_in_required`, and the home domain refuses a token request from the device. `0`: the check is off. There is no refusal and no renewal. With `0`, a copied device key can enroll new devices with no limit. The largest value is `31622400`. See "Renewal period". |
| `DEVICE_MAX_PER_ACCOUNT` | `50` | The most live devices of one account. At the limit, the home domain refuses a new token and a new enrollment. A revoked device does not count. The smallest value is `1`. The largest value is `1000`. |

The server refuses to start when a value is not a whole number, when a value
is less than 0, or when the token life, the proof life, or the device limit
is less than 1. The largest token life is `86400`. The largest proof life and
the largest clock difference are `3600`.

The tables `device_enrollment_tokens` and `device_enrollments` hold the data.
The automatic migrations make them. A used token and an expired token cannot
enroll a device. The server deletes them at each start and each time that an
account makes a token. The portable backup includes the
enrollments. It does not include the tokens, because a restore must not bring
back a one-time secret.

## The device command

The `linkkeys` binary has a `device` command. It uses the
`linkkeys-device` crate.

### Connection

The command talks to the home domain over TCP CSIL-RPC:

- The server address is `--server host:port`. Without it, the command uses
  the `tcp=` endpoint of the `_linkkeys_apis` DNS record of the domain. Without
  that record, it uses `<domain>:` and the default TCP port.
- The command does not trust the TLS certificate. After the TLS handshake,
  the server signs the TLS exporter value with a domain signing key
  (`Handshake/bind`). The command accepts the server only when the
  fingerprint of that key is in the `_linkkeys` DNS record of the domain.
  `LINKKEYS_FINGERPRINTS` (a comma-separated list) replaces the DNS lookup.
- The command gets the domain keys with `DomainKeys/get-domain-keys` on the
  same connection. It keeps only the keys that match the pinned fingerprints.
  It refuses a server that answers for a different domain. `enroll` and
  `status` use these keys to verify the domain signature.

### Subcommands

| Command | What it does |
| --- | --- |
| `linkkeys device enroll --domain <domain> [--label <text>] [--no-passphrase]` | Makes a new device key and enrolls it with a token. |
| `linkkeys device list` | Lists the enrollments in the store. It does not use the network. |
| `linkkeys device token --domain <domain> [--label <text>]` | Makes an enrollment token for a new device of the same account. |
| `linkkeys device authorize --domain <domain> [--signed-request-file <path>] [--yes]` | Signs in at an application. It asks for a yes first. See below. |
| `linkkeys device status --domain <domain>` | Shows the state that the home domain reports. |
| `linkkeys device unenroll --domain <domain>` | Ends the enrollment at the home domain, then deletes the local files. |
| `linkkeys device remove --domain <domain>` | Deletes the local files only. The enrollment stays valid at the home domain. |

Each command except `list` and `remove` takes `--server`. Each command that
uses one enrollment takes `--account <account id>`. You must give it only when
the store has more than one enrollment for the domain. Without it, the command
lists the account IDs and stops with exit code 2.

### Secrets

The command does not take a token or a passphrase as an argument, because
other users can see arguments in process lists and in shell history.

- `enroll` reads the token from `LINKKEYS_DEVICE_TOKEN`. If that variable is
  not set and stdin is not a terminal, `enroll` reads the token from stdin. If
  stdin is a terminal, `enroll` asks for the token.
- The passphrase comes from `LINKKEYS_DEVICE_PASSPHRASE`. If that variable is
  not set, the command asks for the passphrase. It does not show the text
  that you type. `enroll` asks two times.
- `token`, `authorize`, and `unenroll` need the passphrase when the key is
  encrypted. `list`, `status`, and `remove` do not.
- `enroll --no-passphrase` writes a key file that is not encrypted. The
  command shows a warning.

`token` writes only the token to stdout and the expiry to stderr. Thus you can
send the token through a pipe.

### Example: enroll a device

On a computer where you are signed in, make a token with the account page,
or with the account API key:

```sh
LINKKEYS_API_KEY=... linkkeys account create-device-token --label "build server" \
  --server idp.example.com:4987 > token.txt
```

Move the token to the device on a safe path. On the device:

```sh
linkkeys device enroll --domain example.com < token.txt
rm token.txt
```

The command writes `Enrolled: domain=... account=... device_key_id=...`.

### Example: sign in at an application

Get `signed_request` from the application, then:

```sh
printf '%s' "$SIGNED_REQUEST" | linkkeys device authorize --domain example.com
```

Before the device signs, the command writes to stderr what the request asks
for:

```text
This request signs you in to an application:
  Relying party:   app.example
  Application:     Notes (id notes, at app.example)
  Callback host:   app.example
  Required claims: email
  Optional claims: (none)
Your home domain checks the signature of the application. Sign in only to an application that you started a sign-in at.
```

Then the command asks `Sign in to this application? [y/N]`. It reads the
answer from the terminal (`/dev/tty`), because stdin carries the request.
Examine the facts. Answer `y` or `yes` only for an application where you
started a sign-in. A person who gives you a signed request can get a sign-in
to that application as your account.

- Answer `y` or `yes`, in upper or lower case: the device signs. The command
  ignores spaces before and after the answer. The command writes
  `redirect_url` to stdout. Give it to the application.
- An empty line or any other answer does not sign in. The command writes
  `Not signed in. Nothing was sent to the home domain.` and stops with exit
  code 1. It sends nothing.
- No terminal and no `--yes`: the command stops with exit code 4. It sends
  nothing.

The command cleans each text from the request before it shows the text. It
removes these characters:

- control characters, and line and paragraph separators;
- format characters (general category Cf), for example the bidirectional
  controls, U+200B, and the tag characters;
- the Hangul fillers;
- the variation selectors;
- the combining grapheme joiner;
- the Mongolian free variation selectors;
- the Khmer inherent vowels;
- the object replacement character;
- each combining mark after the first 4 combining marks on one base
  character. The marks of the main combining blocks and the main marks of
  the Cyrillic, Hebrew, Arabic, Thai, and Devanagari scripts and the kana
  voicing marks count together.

Each space character that is not U+0020, the tab, and the braille pattern
blank become U+0020. Each run of spaces becomes one space. Then the command
shortens the text. The device does not verify these values. The home
domain verifies the signature of the application.

The callback host is the host that a browser uses. The command removes tabs
and line breaks, and the spaces and C0 control characters (U+0000 to U+001F)
at the start and end of the URL. It skips the run of `/` and `\` directly
after `https:`, and ignores the user
information (`name@`). Thus `https:///evil.example/` shows as
`evil.example`. ASCII letters are in lower case. Each character of the host
that is not printable ASCII shows as `\u{XXXX}`. This includes the space.
For example, `\u{0430}pp.example` is a host with a Cyrillic `а`. A host that
is longer than 253 characters as shown (each `\u{...}` counts as its
length, 8 to 10 characters) keeps its right end, after `…`. The port shows
such characters in the same way. A port that is longer than 8 characters as
shown keeps its left end, before `…`. An empty port and the port 443 do not
show, because the home domain writes no port for them.

When the callback URL is not a plain `https://host[:port]/...` with a plain
host name, the command writes this line after the claim lines:

```text
  WARNING: The callback URL is not a plain https URL with a plain host name. The host can look like a different name. The command removes tabs, line breaks, and the spaces and control characters at the start and end of the URL. In the host and the port, the command shows each remaining space as \u{code point}. It shows each other character that is not printable ASCII in the same form.
```

The command writes the line for these hosts and URLs:

- A character in the host that is not printable ASCII, or a percent sign.
  The home domain uses a different form of such a name.
- Tabs or line breaks in the URL, or spaces and C0 control characters
  (U+0000 to U+001F) at its start and end. A browser removes them.
- No scheme, or a scheme that is not exactly `https`, for example `http` or
  `HTTPS`. The home domain accepts only a URL that starts with `https://`.
- Separators other than `//` after the scheme.
- An empty host, or a host that the command shortens.
- An IPv4 address that is not in dotted decimal form, for example `0x7f.1`
  or `2130706433`. A browser reads both as `127.0.0.1`.
- A host that starts with `[` and has no closing `]`, or that is not a
  valid IPv6 address in brackets.
- An IPv6 address that is not in the canonical form that the home domain
  writes, for example `[0:0:0:0:0:0:0:1]` instead of `[::1]`, or
  `[::ffff:1.2.3.4]` instead of `[::ffff:102:304]`.
- A port that is not a number from 0 to 65535, or a port with a leading
  zero, for example `0443`. An empty port and the port 443 do not show, and
  the command does not write the line for them.
- A port that the command shortens.

Sign in only if you know that the application uses this name.

For unattended use, give `--yes`. The command then shows the facts and signs
with no question. Use `--yes` only when your own program got the signed
request from its own backend:

```sh
printf '%s' "$SIGNED_REQUEST" | linkkeys device authorize --domain example.com --yes
```

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | The command succeeded. |
| 1 | An error. The message is on stderr. For `authorize`, also an answer that is not `y` or `yes`. |
| 2 | A usage error (for example an unknown flag or a bad value), or the store has more than one enrollment for the domain. For more than one enrollment, give `--account`. |
| 3 | `authorize` only: the home domain sent a `DeviceAuthorizeRefusal`. A browser sign-in is necessary. The `reason:` on stderr tells where to sign in. For `consent_required` and `more_factors_required`, sign in to this application. For `sign_in_required`, sign in to your home domain. Then try again. See "Typed refusals". |
| 4 | `authorize` only: there is no terminal to ask on, and no `--yes`. The command sends nothing. |

For exit code 3, the command writes the message of the server to stderr, then
one line with the instruction and `(reason: <code>)`. The command uses only
the code to find exit code 3 and the instruction. It does not read the
message text. A refusal code that the command does not know is an error
(exit code 1).

### Account commands

An account with an API key can also manage its devices over TCP, with
`LINKKEYS_API_KEY`:

```sh
linkkeys account create-device-token [--label <text>]
linkkeys account list-devices
linkkeys account revoke-device <device key id> [--compromised-since <time> | --compromised-for <duration>]
```

`--compromised-since` takes an RFC 3339 time, for example
`2026-12-12T09:00:00Z`. `--compromised-for` takes a time before now: a number
and a unit, `m` (minutes), `h` (hours), `d` (days), or `w` (weeks). For
example, `7d` is 7 days before now. The largest value is 3660 days. Do not
give the two flags together. Each
`revoke-device` command takes these flags. See "Revoke a stolen device". The
command writes the other devices that it revoked.

`list-devices` writes `enrolled_by=<device key id>` below each device that an
enrolled device enrolled.

### Administrator commands

An administrator can list and revoke the devices of each account. Over TCP,
with `LINKKEYS_API_KEY`:

```sh
linkkeys user list-devices <account uuid>
linkkeys user revoke-device <account uuid> <device key id> [--compromised-since <time> | --compromised-for <duration>]
```

`list-devices` uses `Admin/list-user-devices` and needs the `manage_users`
relation. `revoke-device` uses `Admin/revoke-user-device` and needs the
`admin` relation. Each command takes `--server host:port`.

On the server, with the database (no API key and no running server):

```sh
linkkeys user list-devices <username or uuid> --local
linkkeys user revoke-device-local <username or uuid> <device key id> [--compromised-since <time> | --compromised-for <duration>]
```

The local commands use the same rules as the `Admin` operations.
`revoke-device-local` writes the same audit record as the `Admin`
operation. The actor is `local-cli`.

Example: revoke a lost laptop of the account `alice` on a server with no
browser:

```sh
linkkeys user list-devices alice --local
linkkeys user revoke-device-local alice 7f3a...e1
```

Example: the laptop was possibly stolen one week ago. Revoke it and each
device that it enrolled in that week:

```sh
linkkeys user revoke-device-local alice 7f3a...e1 --compromised-for 7d
```

### Enroll the same account two times

The store keeps one enrollment for each domain and account. When you enroll
again for an account that the store has, the home domain enrolls the new key
first. The command then sees that the store has the account. It ends the new
enrollment at the home domain and stops with an error. To enroll again, use
`unenroll` or `remove` first.

## Web UI

| Page | What you can do |
| --- | --- |
| Account page (`/app/account`), "Devices" | List your devices, make an enrollment token, and revoke a device. The page shows the token one time. "Report as compromised" revokes a device with a "compromised since" time (see "Revoke a stolen device"). |
| Administrator account page (`/app/admin/users/<id>`), "Devices" | List the devices of a human account and revoke one. The page also shows the devices of a human account that is disabled. "Report as compromised" works as on the account page. |

There is no rename. Revocation is permanent.
