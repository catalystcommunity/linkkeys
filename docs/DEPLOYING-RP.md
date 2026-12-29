# Deploying a LinkKeys Relying Party

A relying party (RP) is a LinkKeys server deployed with different configuration.
It uses the same Docker image and Helm chart as a full identity provider. The RP
holds domain keys, signs auth requests, and decrypts tokens on behalf of web
applications — but doesn't serve a login UI or manage human user accounts.

## Architecture

```
┌──────────────────────────────────────────────────┐
│            Your Application Stack                │
│                                                  │
│  ┌──────────────┐    ┌────────────────────────┐  │
│  │   Web App    │    │   LinkKeys RP Server   │  │
│  │  (any lang)  │───►│  (same linkkeys image) │  │
│  │              │    │                        │  │
│  │  HTML/CSS    │    │  ENABLE_API_KEY_AUTH   │  │
│  │  Sessions    │    │  Holds domain keys     │  │
│  │  Redirects   │    │  Signs auth requests   │  │
│  │              │    │  Decrypts tokens       │  │
│  └──────────────┘    └────────────────────────┘  │
│                                                  │
│  Web app calls RP with CSIL-RPC and an API key.  │
│  Web app NEVER touches private keys.             │
└──────────────────────────────────────────────────┘
```

## Helm Deployment

Use the standard linkkeys Helm chart with RP-mode values:

```yaml
# values-rp.yaml
server:
  domainName: "linkidspec.com"
  domainKeyPassphrase: "<your-passphrase>"
  httpsPort: 8443
  tcpPort: 9000

database:
  backend: sqlite
  url: "/data/linkkeys-rp.db"

rp:
  enabled: true
  apiKeyAuth: true
  passwordAuth: false
```

Deploy:
```bash
helm install linkkeys-rp ./helm_chart -f values-rp.yaml -n linkkeys-rp
```

## Initial Setup

After the RP pod is running, exec into it to initialize domain keys and create
a service account for your web app:

```bash
# Initialize domain keys
kubectl exec -n linkkeys-rp deploy/linkkeys-rp -- \
  linkkeys domain init

# Create an application account for the web app
kubectl exec -n linkkeys-rp deploy/linkkeys-rp -- \
  linkkeys user create my-webapp "My Web Application" \
    --application-id my-webapp --relation api_access

# Save the printed API key — it won't be shown again
```

The web app can be on any https host. It does not have to be in the RP
domain. The application account is the application principal: the account,
this domain, and its `application_id` (`my-webapp` above). Only an
administrator sets the application id; the app cannot choose it. The IDP
consent screen shows the account display name ("My Web Application"), and
users give standing consent to each application separately.

### Manage applications in the browser

1. Sign in as a domain administrator. Open **Admin > Applications**.
2. Enter the application ID and display name. Leave the username blank to use
   the application ID as the username. Select **Create application**.
3. Save the initial API token in a secret store. You can see the full token
   only in this window.
4. Select **Manage application and tokens**. Select **Grant API access**
   if the application must call the relying party API.
5. Set the limits for this application. To rotate a token, allow space for
   one additional active token.

To rotate a token, enter a name and select **Create token**. Configure the
application with the new token. Verify a sign-in. Then select **Revoke token**
for the old token. Check the name and the last four characters before you confirm.

If you disable an application, the server revokes all its tokens. After you
enable it again, create a new token. A change to the application ID requires
new user consent.

### A relying party shared by many applications

Give each application its own application account. The RP then keeps the
applications apart:

- A token or assertion issued for one application is refused for any other
  (`RpError` `application_mismatch`).
- `Admin/set-account-limits` sets an API-key maximum, a distinct-user limit
  (`max_distinct_users` in a rolling window), and a request rate for one
  account. `Admin/get-application-usage` reports the distinct users and the
  daily `Rp` call counts.
- `Admin/create-api-key`, `list-api-keys`, and `revoke-api-key` manage named
  keys. `Admin/rename-user` renames an account; its id stays.
- Keep `RP_ISSUE_CLAIMS` empty: `Rp/issue-attestation` signs with the shared
  domain key for every tenant.
- Set `server.headless: true` when no person signs in at the RP. Then the
  browser UI, password sign-in, and `/csil/v1/rpc` are off. Publish only
  `tcp=` in `_linkkeys_apis`. Admin is served over TCP only.
- Also set `server.headlessApplicationRpc: true` (`HEADLESS_APPLICATION_RPC`)
  when an application of a headless RP can use only HTTPS. Then
  `/csil/v1/rpc` is on, but it serves only these services: `Ops`,
  `Handshake`, `DomainKeys`, `UserKeys`, `Rp`, `ApplicationKeys`,
  `ApplicationClaims`, and `ActAs`. It refuses `Admin`, `Account`, `Device`,
  `LocalRp`, and the browser services. This setting has no effect when
  `server.headless` is false.
- To reach a peer LinkKeys server on a private network, list it in
  `server.privatePeerAllowlist` as `host=address`.

Then check your DNS TXT record:
```bash
kubectl exec -n linkkeys-rp deploy/linkkeys-rp -- \
  linkkeys domain dns-check
```

Publish the printed TXT record at `_linkkeys.linkidspec.com` in your DNS.

## Web App Integration

Your web app drives the RP server's `Rp` service with CSIL-RPC. It can use
the TCP carrier or the HTTPS carrier (`POST /csil/v1/rpc`). Both carriers
give the operations the same outbound context, so the full flow completes on
each. The old `POST /v1alpha/*.json` HTTP routes are removed.

Each `Rp` operation needs an API key with the `api_access` relation in the
envelope `auth` field. A browser session cookie does not satisfy it.

```
Rp/sign-request      — sign an auth request before redirecting the user
Rp/decrypt-token     — decrypt the encrypted token from the callback
Rp/verify-assertion  — verify the decrypted assertion against the IDP
Rp/userinfo-fetch    — (optional) fetch the user's claims from the IDP
Rp/verify-claims     — (optional) verify claims, with a result for each signing domain
```

### An application that can use only HTTPS

Some applications cannot open a TCP connection, for example because of a
firewall or a platform limit. Such an application talks HTTPS to its own RP
server:

```
Application ──HTTPS /csil/v1/rpc──► RP server ──TCP CSIL-RPC──► other domains
            (API key, api_access)            (server-to-server)
```

- The application sends each `Rp` call to `POST /csil/v1/rpc` of its RP
  server. The `Rp` operations and `ActAs/refresh-grant` work there, as on
  TCP.
- `Admin/recheck-pins` works on `/csil/v1/rpc` only when the RP server is not
  headless. A headless RP server refuses the `Admin` service on
  `/csil/v1/rpc`, also with `server.headlessApplicationRpc: true`. On a
  headless RP server, send `Admin/recheck-pins` over TCP.
- The RP server makes the server-to-server calls. Server-to-server traffic
  stays on TCP. The RP server itself must have outbound TCP to other domains.
- `Identity/get-user-info` still needs the TCP carrier with a client proof in
  the channel binding (`Handshake/bind`), because HTTPS cannot prove the
  domain of the caller. An application uses
  `Rp/userinfo-fetch` instead.
- On a headless RP server, set `server.headlessApplicationRpc: true` (see
  "A relying party shared by many applications").

### Human trust on the RP domain

Enable human endorsements and [configure the seeds](social-trust.md) on the RP.
Use a separate application account with API access. In `Rp/sign-request`,
request one required Boolean `is_human` claim with `verified_by = "rp_domain"`.
See [the configuration example](rp-claims.example.toml).
Use this verifier only for this claim.

The RP requests permission to receive the portable endorsement path.
The home domain can send the signed path to the RP after approval.
The RP checks the signatures and applies its own trust policy. A positive
claim from the home domain alone is insufficient. The application receives
a claim and a refresh ticket through `Rp/userinfo-fetch`. It gets no path.

Check the claim with `Rp/verify-claims`. Use the verified user's ID and home
domain as the subject. Require a valid RP domain signature, the value
`true` and a future expiry. Keep the ticket on the server. Bind it to the
application, subject, login nonce and session. Before the claim expires
(at most five minutes), call `Rp/refresh-human` with the ticket and the same
application account. Check the new claim. Refuse access on failure.
This operation checks the current RP graph. It does not fetch remote changes.
After 24 hours, sign in again. Discard the ticket on sign-out.

### Claims that the home domain must verify

To require a claim that the user's home domain verified, set `verified_by`
to `home_domain` on the `RequestedClaim` in `Rp/sign-request`. You can also
set it in `RP_CLAIMS_CONFIG` (see `docs/rp-claims.example.toml`):

- The IDP shows the claim as missing until the user has a value that the
  home domain signed. For `email`, the user confirms the address on the
  account page.
- The RP server records the requirement, and enforces it in
  `Rp/userinfo-fetch`. It removes each claim of that type that the home
  domain did not verify. When no claim of a required type is left, it
  refuses the login with the `RpError` code `required_claim_unverified`.

To require a confirmed email address, request `email` and `email_verified`,
both required and with `verified_by = home_domain`. Then check that the
`email_verified` value is `true`. The LinkKeys reference server signs both
claims only after the user opens the confirmation link that it sent to the
address. You do not have to send your own confirmation message.

`Rp/verify-claims` gives the same check outside sign-in, for example for a
claim that the application stored. A claim is verified by a domain when its
`claim_status` is `valid` and the `signing_domains` entry of that domain is
`valid`.

The app sends the browser to the IDP with a form `POST`. The page that the
app sends submits this form when it loads:

```html
<form method="post" action="https://<user-domain>/auth/authorize">
  <input type="hidden" name="signed_request" value="<signed-request>">
  <input type="hidden" name="username" value="alice">
  <button type="submit">Continue</button>
</form>
```

Do not put `signed_request` in a URL. With post-quantum keys it is larger than
the 8 KB request-line limit of many proxies. The IDP still accepts the old
`GET /auth/authorize?signed_request=...` form for small requests.

The `username` field is optional. The IDP uses it only to fill the
Username field. The IDP still verifies `signed_request`, and the user must
still authenticate. HTML-escape the values in the form. The IDP also accepts
`user_hint` from old integrations, but new integrations must use `username`.

The IDP returns the browser to the callback URL with a form `POST`. The body
is `application/x-www-form-urlencoded` and has the field `encrypted_token`.
The callback route must accept `POST`. This `POST` is a cross-site
navigation, so the browser does not send a `SameSite=Lax` cookie with it. Set
the pending-login cookie with `SameSite=None; Secure`.

The user can sign in with a bare username, such as `alice`. The user can also
sign in with a full name, such as `alice@example.com`, when the suffix matches
the IDP `DOMAIN_NAME`. The IDP rejects a full name for a different domain.

The CSIL-RPC request envelope's `auth` field carries the raw API key (no
`Bearer ` prefix — that convention belongs to the remaining HTTP surfaces).
Every `Rp` op additionally requires the caller to hold the `api_access`
relation (SEC-06); see Initial Setup above.

Worked, compile-verified examples per language live beside the local-RP SDKs:
`sdks/local-rp/<language>/example.md` (rust, go, typescript, python, php,
java, kotlin, ...). Rust apps can use the packaged `linkkeys-rpc-client`
crate; `demoappsite/` is the reference integration.

Identity providers get the public keys of the RP server for token encryption
with `DomainKeys/get-domain-keys` over TCP. The server removed the
`/v1alpha/domain-keys` HTTP routes.

## Demoappsite Example

The demoappsite is a reference integration. Deploy it with:

```yaml
# demoappsite values
rp:
  serviceUrl: "https://linkkeys-rp.linkkeys-rp.svc.cluster.local:8443"
  apiKey: "<the-api-key-from-above>"
  domain: "linkidspec.com"
demoapp:
  allowInvalidCerts: "true"  # only if RP uses self-signed certs
```

## Differences from a Full IDP

| Feature | Full IDP | RP Server |
|---------|---------|-----------|
| Domain keys | Yes | Yes |
| User accounts | Human users + services | Application accounts (API key auth) |
| Password login form | `/auth/authorize` | Disabled |
| RP endpoints | Optional | Enabled |
| Claims | Yes | Not typically used |
| TCP protocol | Yes | Yes |
| Same Docker image | Yes | Yes |
| Same Helm chart | Yes | Yes (different values) |

## DNS

Publish a `_linkkeys` TXT record for your RP domain:

```
_linkkeys.linkidspec.com TXT "v=lk1 api=https://linkidspec.com fp=<fingerprint1> fp=<fingerprint2> fp=<fingerprint3>"
```

The `domain dns-check` command shows the expected record. Identity providers
look up this record to fetch your public keys for token encryption.

Also publish a `_linkkeys_apis` record advertising your service endpoints. The
`tcp=` endpoint is the first-class, server-to-server transport (the
CSIL-RPC/LinkKeys protocol); `https=` is the browser-adjacent API base:

```
_linkkeys_apis.linkidspec.com TXT "v=lk1 tcp=linkidspec.com https=linkidspec.com"
```

The `tcp=` host (port defaults to 4987) is what peer IDPs/RPs dial — and, behind
a gateway, the SNI hostname they present. Server-to-server traffic
(domain-key fetch, userinfo redemption, attestation deposit) flows over `tcp=`.
Browsers use the `https=` web API. An application can call its own RP server
on either carrier; see "An application that can use only HTTPS".

## Gateway: TLS passthrough for the protocol port

The LinkKeys TCP protocol does its own TLS 1.3. After the handshake, each side
that speaks for a domain signs the TLS exporter value of that session with a
domain signing key (`Handshake/bind`). The peer checks the key against the
DNS-published key fingerprints. A gateway that terminates TLS makes two TLS
sessions with two different exporter values, so the binding fails. A gateway
must therefore **not** terminate TLS on the protocol port — it must pass the
connection through.

With the Gateway API, enable the chart's `gateway.tlsRoute` (SNI-routed
passthrough). It requires a Gateway listener with `protocol: TLS` and
`tls.mode: Passthrough` on the protocol port; the route matches the client's SNI
(your `tcp=` host) and forwards to the service's `tcp` port. Several domains can
share one passthrough listener, distinguished by SNI. Example values:

```yaml
gateway:
  tlsRoute:
    enabled: true
    parentGateway: contour
    parentNamespace: projectcontour
    parentSection: linkkeys-tls   # a protocol: TLS, mode: Passthrough listener
    hostnames:
      - linkidspec.com
```

For a gateway that routes a whole port (no SNI sharing), use `gateway.tcpRoute`
instead. Both work on any cluster with the Gateway API installed (TLSRoute is in
the experimental channel).

See [Deploying at scale](deploying-at-scale.md) for file-descriptor limits,
the TCP listen backlog, and connection tracking settings a deployment needs
once it holds many concurrent protocol connections through this path.
