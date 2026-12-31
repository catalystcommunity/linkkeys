# Registration and human endorsements

## Configure a domain

Back up the database before the upgrade. Use the same release on both domains.
Each domain needs HTTPS, the LinkKeys TCP service, and the LinkKeys DNS records.
Set `PUBLIC_ORIGIN` to the external HTTPS origin if it differs from the API host.

These switches are off by default. Set a switch to `true` to enable it.

| Server variable | Helm value | Function |
| --- | --- | --- |
| `ENABLE_SIGNUP` | `server.signup` | Show public registration. Password authentication must be on. |
| `ENABLE_HUMAN_ENDORSEMENTS` | `server.humanEndorsements` | Accept invitations and signatures. Calculate the human claim. |
| `ENABLE_TRUST_ADMIN` | `server.trustAdmin` | Let domain administrators inspect and change the graph. Requires human endorsements. |

For Forge, enable all three switches. Set `DOMAIN_NAME` to `forgeutah.tech`.
Set `PUBLIC_ORIGIN` to `https://linkkeys.forgeutah.tech`. Restart the server.
Check the email policy before you open registration.

## Set claim uniqueness

In the claim type editor, select **Require a unique value** to reserve each active
value for one account on this domain. The rule applies to all writers.
The comparison ignores case: `Alice@Example.com` and `alice@example.com` are one value.
Text values compare after NFKC normalization and Unicode case folding (`liblinkkeys::fold`).
Values that are not UTF-8 text compare byte for byte.
The claim keeps the value as the user typed it. The signature covers that value.
Registration and email verification remove outer spaces and fold the complete email address.
Revoke the active claim or wait for its expiry to release a value.

The initial policies enable this rule for email and handle. You can change either rule.
The upgrade keeps existing duplicates and leaves the rule off for that type.
Resolve duplicates before you enable the rule. A duplicate registration email can produce a specific error.

## Register and recover an account

Select **Create an account**. Give a username, display name, email address and password.
Sign in after registration. Registration does not confirm the address.
The address can receive a password reset link even before verification.
Anyone with access to that mailbox can reset the password.
Use the username for recovery if two accounts share an address.
Removal of the registration email cancels its unverified recovery address.

Email delivery is off until you configure SMTP. Set `SMTP_HOST`, `SMTP_FROM`,
`PUBLIC_ORIGIN` and `OUTBOX_ENCRYPTION_KEY`. Use 32 random bytes for the key.
Encode them as hex or unpadded base64url. Supply `SMTP_USERNAME` and
`SMTP_PASSWORD` together if the relay requires authentication. The default
security mode is STARTTLS. Use **Verified contacts** to confirm an address.
A reset does not make the address a verified claim.

Select **Is Admin** when you create a separate administrator account.
The header shows admin mode. Use a personal account to sign in to an application
or to vouch for someone. An authorized administrator can still sign for the domain.

## Ask for an endorsement

1. Open **Vouch**. Enter the other person's username and domain, such as
   `tod@todandlorna.com`. Select **Create request**. Case is not important:
   a request to `Tod@TodAndLorna.com` is for the account `tod`.
2. Copy the private link. Send it to that person. The request expires after 48 hours.
   You can withdraw a pending request. The server does not send an invitation email.
3. The signer opens the link on their own domain and signs in.
   Check the name, account ID and domain. Select **Vouch for this person**
   only if you know that a person controls the account. **Decline** closes the view.
4. The subject domain checks the personal signature and the domain signature.
   It accepts one answer for the request. A signature can remain valid for up to one year.

A signature covers the statement `is_human = true` and identifies both accounts.
It does not prove a legal identity or the age of the person.
Use an institutional claim such as `age_over_21` for an age check.
The signer domain confirms the key and the human status at signing time.
A later change on a remote domain does not cancel the stored signature.
Use a local exclusion to stop trust immediately on this domain.

## Configure trust

Open **Human trust** in admin mode. Give a reason for each change.
Enter one permanent account ID per line in the form `UUID@domain`.
Use this field for individual seeds from `catalystlinkkeys.com`.
Enter `todandlorna.com` in the domain field to accept signers whose domain
confirmed their human status. A domain entry alone gives no account trust.
Review the preview and confirm the change.

The default needs one path from a seed. Each trusted person can vouch for others.
A cycle without a path from a seed gives no trust.

For a custom policy, use positive integers. X must be greater than N.
Either condition gives trust.

* N distinct seeds sign directly.
* X distinct trusted people downstream of seeds sign directly.
  Their paths must include at least M distinct seed origins. Path length has no limit.

For example, set N to 3, M to 2 and X to 5. Three direct seeds suffice.
Five downstream signers with two seed origins also suffice. Repeated signatures
from one account count once.

The subject domain issues a signed Boolean claim for up to five minutes.
The existing claim format encodes the value as the UTF-8 bytes of `true`.
Without trust, the claim is absent. An application receives the domain decision.
It does not receive the private graph. A previously issued claim can remain
valid until expiry.

## Inspect and change the graph

Find an account by name, UUID or domain. Select a neighbor to follow a path.
Select **Verify signatures** to check the stored answer against the personal key
and an active domain key. Check the signer, subject and key identifiers.

* **Preview removal** blocks one account. Other accounts keep independent paths.
* **Preview branch exclusion** blocks the account and all reachable descendants
  in the preview. This includes cycles and accounts with independent paths.

Check the affected accounts and the changes in trust. Select **Confirm change**.
If the graph changes first, refresh and repeat the preview.
Use **Preview reinstatement** in the history to reverse one decision.
Other exclusions stay in effect. The server keeps the decision history.

## Follow a path across domains

Use a compatible release on each domain. Enable human endorsements on each server.

1. On Forge, add Tod's permanent account ID at `todandlorna.com` as a seed.
   Leave both domain names out of the trusted domain list if only Tod is a seed.
   Use the default policy for one path.
2. On `catalystlinkkeys.com`, Foo requests a signature from Tod.
   Tod selects **Let other sites see** before signing.
3. On `forgeutah.tech`, Bar requests a signature from Foo.
   Foo selects **Let other sites see**. This sends the signed path to Forge.
4. On Forge, inspect the path from Tod through Foo to Bar.
   Forge uses its own seeds, exclusions and quorum. Other accounts on
   `catalystlinkkeys.com` need their own path.

The default signature stays on the subject domain. To share an old signature,
make a new request and sign again. A transfer can include up to 48 upstream
signatures from up to 16 signer domains. A domain that receives the path can
keep names, permanent IDs and signatures. A local exclusion changes local
trust. It cannot recall copies on other domains.

For an external account, the home domain can send the path during sign-in.
See [RP claim checks](DEPLOYING-RP.md#human-trust-on-the-rp-domain).
