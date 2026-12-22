# Accepting regular (DNS-anchored) LinkKeys logins from Node/TypeScript

This document is **not** about the `@linkkeys/local-rp` package in this
directory. That SDK implements the DNS-less **local RP** mode
(`dns-less-local-rp-design.md`). Use it for a LAN box or a desktop app that has
no public domain.

This document is about the other case: an ordinary web application whose users
log in with LinkKeys identities on real domains (`alice@example.com`), through
the application's own RP server. For that case, use the packaged regular-RP
SDK, `@linkkeys/regular-rp`, in `sdks/regular-rp/typescript/`. Its README
([`../../regular-rp/typescript/README.md`](../../regular-rp/typescript/README.md))
is the full guide.

Earlier versions of this file had a hand-written client with its own CBOR
codec and an SPKI-pinned TLS dial. That client does not work with the current
protocol: the TCP transport now uses a channel binding, the signatures are
ML-DSA-65, and the browser hand-offs are form POSTs. Do not copy code from old
versions of this file.

## Regular RP vs. local RP: which one do you need?

| | This SDK (`@linkkeys/local-rp`) | `@linkkeys/regular-rp` |
|---|---|---|
| User's identity | DNS-less: fingerprint of a locally generated key | A real LinkKeys domain (`user@example.com`) |
| Your app's identity | A locally generated ML-DSA-65 + X-Wing identity, self-asserted, admin-approved per IDP | A full LinkKeys domain with its own DNS records |
| Deployment | Import the SDK; you need no server of your own | Run your own LinkKeys server in RP mode with your app |
| Transport | TCP CSIL-RPC, bound to the IDP's DNS `fp=` set; the login *request* is signed | TCP CSIL-RPC, bound to your RP server's fingerprints, API-key authenticated |
| Where the domain signing key is | In your app's own storage (`LocalRpKeyMaterial`) | Inside your RP server; your app **never** touches it |

## Architecture

```
Browser ──HTTPS──> Your Node app ──TCP CSIL-RPC (TLS 1.3 + channel binding, API key)──> Your RP server
                        |                                                                   |
                   sessions, nonces,                                         holds the domain key,
                   API key storage                                           signs/decrypts/verifies
```

1. Your backend calls `RegularRpClient.beginLogin`. The RP server signs the
   login request (`Rp/sign-request`).
2. Your app sends the browser with a form POST to the user's IDP
   (`/auth/authorize`, fields `signed_request` and `username`). Use the
   `form` value that `beginLogin` returns. A post-quantum signed request is
   several KB, so a GET URL can be too long for a proxy.
3. The IDP sends the browser with a form POST back to your callback URL. The
   form field is `encrypted_token`. The `lk_state` value is in the callback
   URL query. Read both with `readLoginCallback`.
4. Your backend calls `RegularRpClient.completeLogin`. The RP server decrypts
   the token (`Rp/decrypt-token`), verifies the assertion
   (`Rp/verify-assertion`), and fetches the released user information
   (`Rp/userinfo-fetch`). The SDK checks the nonce, the domain, the audience,
   the times, and every claim signature.

## TCP transport

The RP server presents a throwaway self-signed TLS certificate. The
certificate carries no trust. The SDK uses TLS 1.3 only and offers
X25519MLKEM768 first. After the handshake, the first frame is
`Handshake/bind`. The server signs the TLS exporter value of this session
(label `EXPORTER-linkkeys-binding`, no context) with its ML-DSA-65 domain key.
The SDK accepts the server only if:

- the proof role is `server`,
- the key fingerprint is in the configured fingerprint set, and
- the signature verifies.

The SDK sends no request, and no API key, before this proof verifies. A proof
from a different TLS session does not verify, so a relay cannot forward it.

## Cookies

The callback POST is a cross-site top-level navigation. The browser does not
send a `SameSite=Lax` or `SameSite=Strict` cookie with it. If your callback
needs a cookie (for example, the session that you give as `sessionBinding`),
set that cookie with `SameSite=None; Secure`.

## App responsibilities

The RP server proves cryptographic facts (a signature is valid, a token
decrypts). It does not know your app's sessions. These items stay your job:

- **Pending state.** Implement `PendingLoginStore` with a shared datastore.
  Its `take` operation must read and delete one record in one atomic
  operation.
- **Sessions.** Give the same application session value to `beginLogin` and
  `completeLogin`.
- **API key storage.** Keep the RP API key in a secret store. The domain
  private key stays inside the RP server.

## Keep the API key on the server

An API key that can call `Rp/sign-request` and `Rp/decrypt-token` can make and
decrypt login tokens for your RP. Never send it to browser code. The browser
entry point, `@linkkeys/regular-rp/browser`, only calls your backend and
posts the IDP form. The browser carries only opaque signed or encrypted
values in form bodies. It never holds a key or a credential.
