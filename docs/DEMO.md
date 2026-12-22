# LinkKeys Browser Auth Demo

This demonstrates the full cross-domain browser authentication flow with
mutual authentication and encrypted token exchange: a user authenticates at
their LinkKeys domain server, and a separate demo application verifies their
identity through a relying party (RP) LinkKeys instance.

## Architecture

Three services run together:

1. **IDP** — The identity provider (full LinkKeys server). Holds user accounts, keys, and claims.
2. **RP** — The relying party (LinkKeys server in RP mode). Holds its own domain keys, signs auth requests, decrypts tokens.
3. **Demo App** — A pure web app (no crypto). Calls the RP service for all cryptographic operations.

```
Browser -> Demo App POST /login
  Demo App -> RP  TCP Rp/sign-request  (sign auth request; API key in the
                                        CSIL-RPC envelope's auth field)
  <- page that auto-submits a form to IDP /auth/authorize
     (fields: signed_request, username)

Browser -> IDP POST /auth/authorize  (verifies signed request, hands it to the
                                      browser app at /app/authorize in the
                                      page, not in a URL)
Browser app -> IDP POST /csil/v1/rpc  (Session/login-password, then
                                       BrowserAuthorization/inspect + complete:
                                       consent, encrypt token for RP)
Browser app -> IDP POST /auth/return  (same origin only; the answer is a
                                       page that auto-submits a form)
  <- browser posts encrypted_token to Demo App /callback

Browser -> Demo App POST /callback  (form field: encrypted_token)
  Demo App -> RP  TCP Rp/decrypt-token     (decrypt the token)
  Demo App -> RP  TCP Rp/verify-assertion  (verify against IDP's keys;
                                            RP makes the onward S2S call)
  Demo App -> RP  TCP Rp/userinfo-fetch    (get user info + claims)
  <- Set session cookie, redirect to /
```

All Demo App -> RP calls are TCP CSIL-RPC via the `Rp` service (see
`demoappsite/src/main.rs`, which uses `linkkeys-rpc-client`). The old
`POST /v1alpha/*.json` HTTP routes were removed when S2S moved to TCP.

The demo app sends the local part of the identity in the optional `username`
query parameter. For example, it sends `alice` for `alice@example.com`. The
IDP uses this value only to fill the Username field. The signed request is
still mandatory, and the user must still authenticate.

A bare domain, such as `example.com`, selects the IDP without a username
hint. The demo rejects malformed input before it creates a redirect. It also
rejects schemes, paths, invalid ports, empty DNS labels, internal spaces, and
values with more than one `@` character.

## Prerequisites

- Rust toolchain
- Both `postgres` and `sqlite` features enabled (default)

## Quick Start

### Terminal 1: Identity Provider (IDP)

```bash
export DOMAIN_KEY_PASSPHRASE=demo-passphrase
export DATABASE_BACKEND=sqlite
export DATABASE_URL=linkkeys-idp.db
export DOMAIN_NAME=localhost:8443

cargo run --bin linkkeys -- domain init
cargo run --bin linkkeys -- user create alice "Alice Smith" --password alice123

# Note the user UUID printed above, then set some claims
cargo run --bin linkkeys -- claim set <UUID> display_name "Alice Smith"
cargo run --bin linkkeys -- claim set <UUID> email "alice@example.com"
cargo run --bin linkkeys -- claim set <UUID> role "admin"
cargo run --bin linkkeys -- claim set <UUID> over_21 "true"

cargo run --bin linkkeys -- serve
```

The IDP runs on `https://localhost:8443`.

### Terminal 2: Relying Party (RP)

```bash
export DOMAIN_KEY_PASSPHRASE=rp-passphrase
export DATABASE_BACKEND=sqlite
export DATABASE_URL=linkkeys-rp.db
export DOMAIN_NAME=localhost:9443
export HTTPS_PORT=9443
export ENABLE_API_KEY_AUTH=true
export ENABLE_PASSWORD_AUTH=false

cargo run --bin linkkeys -- domain init
cargo run --bin linkkeys -- user create demoapp "Demo App Service" --application-id demoapp --relation api_access
# Save the printed API key! (api_access is required for the Rp service ops
# and is not auto-provisioned.)

cargo run --bin linkkeys -- serve
```

The RP runs on `https://localhost:9443`.

### Terminal 3: Demo App

```bash
export RP_SERVICE_URL=https://127.0.0.1:9443
export RP_API_KEY=<the-api-key-from-above>
export RP_DOMAIN=localhost:9443
export ALLOW_INVALID_CERTS=true

cargo run --bin demoappsite
```

The demo app runs on `https://localhost:9090`.

### Browser

1. Visit `https://localhost:9090/`
2. Accept the self-signed certificate warning
3. Enter identity: `alice@localhost:8443`
4. Click "Log In with LinkKeys"
5. You'll be redirected to the IDP's login page
6. Accept the self-signed certificate warning for the IDP
7. Confirm the username `alice`, and enter password: `alice123`
8. You'll be redirected back to the demo app
9. The dashboard shows your verified identity and claims

### Token Flow

The IDP encrypts the signed assertion to the RP's X-Wing encryption key (X-Wing KEM + HKDF-SHA256 + AES-256-GCM sealed box). The RP's signing key vouches for that encryption key. Only the RP can decrypt the token. The demo app never sees raw cryptographic material — it passes opaque base64url strings between services.

### Logout

Click "Log Out" on the dashboard. This clears the session cookie.

## Environment Variables

### IDP (Identity Provider)
- `DOMAIN_KEY_PASSPHRASE` — Required. Passphrase for domain key material.
- `DATABASE_BACKEND` — `postgres` or `sqlite` (default: `postgres`)
- `DATABASE_URL` — Connection string
- `DOMAIN_NAME` — The domain's identity (e.g., `localhost:8443`)
- `HTTPS_PORT` — HTTP server port (default: `8443`)
- `TCP_PORT` — TCP server port (default: `4987`)
- `DISPLAY_NAME_MAX_CHARS` — Longest account display name, in characters (default: `256`)

### RP (Relying Party)
Same as IDP, plus:
- `ENABLE_API_KEY_AUTH` — Set to `true` to enable bearer token auth
- `ENABLE_PASSWORD_AUTH` — Set to `false` to disable password login UI

### Demo App
- `DEMO_PORT` — HTTP server port (default: `9090`)
- `RP_SERVICE_URL` — URL of the RP service (default: `https://127.0.0.1:8443`)
- `RP_API_KEY` — Bearer token for authenticating to the RP service
- `RP_DOMAIN` — The RP's domain name (used in auth requests)
- `ALLOW_INVALID_CERTS` — Set to `true` to accept self-signed certs (dev only)
