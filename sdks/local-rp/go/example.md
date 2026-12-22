# Worked example: accepting regular (DNS-pinned) LinkKeys logins in Go

This document is **not** about the `localrp` package this directory implements.
That package is for the *DNS-less local RP* mode (`dns-less-local-rp-design.md`
at the repo root) — apps with no public DNS, identified by a locally-generated
key fingerprint instead of a domain.

This document is for the far more common case: a Go web app that has (or is
willing to run) its own domain, and wants to accept logins from any LinkKeys
identity — "Sign in with LinkKeys" for `alice@example.com`. That's **regular
RP mode**. There is no packaged Go SDK for it (see "Why there's no packaged
client" below); this document shows you the ~150 lines of glue you write
yourself, reusing the pieces of this local-RP SDK that are already exported
and reusable.

Everything below was compiled and `go vet`-checked as a real module before
being pasted into this document — see "What was compiled" at the end.

## Architecture

Per `docs/DEPLOYING-RP.md`: your app runs alongside its **own** LinkKeys
server deployed in RP mode (the same Docker image/binary as a full identity
provider, different configuration — `ENABLE_API_KEY_AUTH`/`rp.enabled` Helm
values). The RP server holds your domain's private keys, signs auth requests,
and decrypts callback tokens on your behalf. **Your app never touches private
keys** — it authenticates to its own RP server with a plain API key over TCP
CSIL-RPC and asks it to do the crypto.

```
┌──────────────────────────────────────────────────────────┐
│                   Your Application Stack                  │
│                                                            │
│   ┌──────────────┐  TCP CSIL-RPC   ┌────────────────────┐ │
│   │   Go Web App │  (API-key auth, │  LinkKeys RP Server │ │
│   │              │  TLS, bound to  │  (same linkkeys     │ │
│   │  This doc's  │──DNS `fp=`────►│   image, RP config)  │ │
│   │  glue code   │                 │  Holds domain keys  │ │
│   └──────┬───────┘                 └──────────┬──────────┘ │
│          │ form POST                           │ TCP CSIL-RPC
└──────────┼──────────────────────────────────────┼──────────┘
           ▼                                       ▼
     user's browser                    the *user's* LinkKeys domain
   (goes to their IDP's                (verify-assertion / userinfo-fetch
    /auth/authorize)                    make an onward S2S call here)
```

## Prerequisites

1. **Deploy your RP server.** Follow `docs/DEPLOYING-RP.md` end to end
   (Helm chart with `rp.enabled: true`, `linkkeys domain init` inside the pod,
   and publish the `_linkkeys`/`_linkkeys_apis` DNS TXT records it prints via
   `linkkeys domain dns-check`). You need a real domain you control — this is
   what makes it "regular" (DNS-pinned) RP mode as opposed to local-RP mode.

2. **Create a service account (API key) for your app and grant it
   `api_access`.** This is not optional: every `Rp` CSIL-RPC operation
   (`sign-request`, `decrypt-token`, `verify-assertion`, `userinfo-fetch`,
   `issue-attestation`) requires the caller's key to hold the dedicated
   `api_access` relation on the RP's domain (SEC-06,
   `crates/linkkeys/src/services/authorization.rs:102`, gated in
   `crates/linkkeys/src/tcp/mod.rs` around line 795). A bare valid API key is
   **not** enough — you'll see `server error (4): Forbidden` from
   `resp.AsTransportError()` until it's granted, and nothing provisions it
   automatically (no startup/Helm bootstrap step does this for you).

   The account must also be an **application account**. The RP server takes
   the application from the account, so `Rp/sign-request` has no
   `application_id` field. A call from a key that is not an application
   account gets an `RpError` reply with code `not_application_account`.

   One command does all of this (it makes the application account, mints the
   key, and grants the relation):

   ```sh
   kubectl exec -n <rp-namespace> deploy/<rp-deployment> -- \
     linkkeys user create my-webapp "My Web Application" \
       --application-id my-webapp --relation api_access
   # Save the printed API key — it is shown exactly once.
   ```

   If you already minted a key without `--relation` or need to repair an
   under-provisioned key, grant it
   separately — this is DB-direct and idempotent, so it's also how you
   bootstrap the very first key (`relation grant` over TCP needs an admin key
   to already exist; this doesn't):

   ```sh
   kubectl exec -n <rp-namespace> deploy/<rp-deployment> -- \
     linkkeys relation grant-local my-webapp api_access
   ```

   This repo's own cluster wrappers do the same two things:
   `./deploy/live.sh api-key <user> <relation...>` (mint + grant) and
   `./deploy/live.sh grant <user> <relation>` (grant to an existing user).

   `api_access` is one of five relations `user create --relation` /
   `relation grant-local` validate against
   (`GRANTABLE_RELATIONS` in `services/authorization.rs`): `admin`,
   `manage_users`, `manage_claims`, `api_access`, `issue_claims`. Grant only
   `api_access` — least privilege for a pure RP delegate.

3. **Know your RP server's TCP address and pinned fingerprints.** Your app
   trusts the RP server the same way any LinkKeys peer trusts a domain: by
   the signing-key fingerprints in that domain's `_linkkeys` DNS TXT record
   (`linkkeys domain dns-check` on the RP prints the exact value to publish,
   and you can read it back the same way). The RP server's TLS certificate
   is a throwaway certificate. After the TLS 1.3 handshake, the RP server
   signs the TLS exporter with one of these keys (channel binding). The app
   sends no request until that proof verifies. Configure your app with:
   - `RP_TCP_ADDR` — `host:port` for the RP server's CSIL-RPC listener
     (default TCP port is `4987`, `liblinkkeys::dns::DEFAULT_TCP_PORT`).
   - `RP_FINGERPRINTS` — comma-separated fingerprint set, pinned to the RP's
     own `_linkkeys` record.
   - `RP_API_KEY` — the key from step 2.

   These three env var names match the reference Rust integration
   (`demoappsite/src/main.rs`'s `RpConfig`) — reuse them verbatim if you're
   deploying alongside this repo's Helm chart, or rename to taste.

## The login flow

Six steps, all but the browser hand-off happening over TCP CSIL-RPC to your
own RP server (**not** the user's IDP — your RP server makes any onward
server-to-server calls to the IDP on your behalf):

1. **`Rp/sign-request`** `{callback_url, nonce, ?requested_claims}` →
   `{signed_request}`. Your app picks a fresh single-use `nonce` and its own
   callback URL; the RP server signs an auth request with your domain key.
   Omit `requested_claims` to fall back to the RP server's own
   `RP_CLAIMS_CONFIG`-configured defaults.
2. **Send the browser to the IDP with a form POST**:
   `POST https://<browser host>/auth/authorize` with the form fields
   `signed_request` and the optional `username`. A post-quantum signed
   request is about 13 KB, which is too long for a URL on many proxies.
   `user_domain` is whatever LinkKeys domain the *user* chose to log in with
   (e.g. from an `alice@example.com`-shaped identity string) — this is
   **not** your RP's own domain. The browser host is the `https=` endpoint
   of `_linkkeys_apis.<user_domain>`, or `https://<user_domain>`. The IDP
   also accepts `user_hint` from old integrations, and still accepts the GET
   form for small requests. No other fields have an effect.
3. The user authenticates and consents at their IDP. The IDP posts the form
   field `encrypted_token` to your `callback_url` (for one release, an IDP
   can still send `GET <callback_url>?encrypted_token=<...>`). This POST is
   a cross-site navigation: a cookie that finds the pending login must be
   `SameSite=None; Secure`.
4. **`Rp/decrypt-token`** `{encrypted_token}` → `{signed_assertion}`. Only
   your RP server (holder of your domain's private key) can decrypt this.
5. **`Rp/verify-assertion`** `{signed_assertion, expected_domain}` →
   `{assertion, verified}`. Your RP server checks the assertion's signature
   against the *issuing* domain's published keys. **Check `verified` — a
   `nil` Go error only means the call round-tripped, not that the assertion
   is trustworthy.** Reject unless `verified == true`. Nonce single-use is
   your app's job (see below) — this call does not enforce it.
6. **Optional: `Rp/userinfo-fetch`** `{token, api_base, domain}` →
   `UserInfo{user_id, domain, display_name, claims}`. Fetches the user's
   consented claims. `token` is the **`signed_assertion` string from step 4's
   decrypt-token result** — not the raw `encrypted_token` from the callback.
   The CSIL doc comment on `RpUserInfoRequest.token` says exactly this
   ("URL-param-encoded SignedIdentityAssertion (the decrypt-token result)"),
   and the IDP end of the chain parses it as one
   (`Identity/get-user-info` in `crates/linkkeys/src/tcp/mod.rs` runs it
   through `assertion_from_url_param`). Skip this step if you only need proof
   of identity (no claims).

## API-key envelope auth

All five `Rp` operations are authenticated the same way: the API key rides
the CSIL-RPC envelope's `auth` field, not an application-level parameter.
Server-side, `crates/linkkeys/src/tcp/mod.rs`'s `authenticate_tcp_request`
reads exactly `envelope.auth` (an `Option<String>`); the Go transport
library's request builder exposes this as
`RpcRequest.WithAuth(apiKey string)` (`csilgen/transports/go/rpc.go`). There
is no client certificate involved on this leg — your app presents no domain
key of its own; it's the RP server that holds one, which is why the app
authenticates with a bearer-style API key instead.

## Why there's no packaged client — and what this example reuses

`sdks/local-rp/go`'s `rpc.go` doc comment explains why this SDK hand-builds
CSIL-RPC calls instead of using csilgen's generated `go-client` target: at
the time, that generator emitted a lowercased/re-cased service and op name
instead of the verbatim CSIL names the server's dispatch matches on. That
csilgen defect has since been fixed (regenerated clients emit
`"DomainKeys"`/`"get-domain-keys"` verbatim), so a generated `Rp` client is
now a viable alternative. Until a Go regular-RP SDK is packaged either way,
this is why the pattern below — building
requests directly against `RpcRequest`/`RpcResponse`/`StreamCarrier` with
literal, correct strings — is the right one for `Rp`, too, and it's exactly
what `demoappsite/src/main.rs` (the Rust reference integration) does for the
same reason.

This example reuses two things from this repository, both **already
exported** and safe for an external app to depend on:

- **`github.com/catalystcommunity/csilgen/transports/go`** — the CSIL-RPC
  envelope codec and framing (`RpcRequest`/`RpcResponse`/`StreamCarrier`).
  Not part of this SDK; a standalone transport library this SDK itself
  depends on the same way.
- **`github.com/catalystcommunity/linkkeys/sdks/local-rp/go/generated`**
  (package `api`) — the CSIL-generated `Rp*Request`/`Rp*Response` structs and
  their `Encode*`/`Decode*` functions. Each `Encode*` function returns the
  bytes and an error. An error means that the value has no wire form (for
  example, a timestamp outside UTC years 0001-9999). This subpackage is
  generic generated types + codec for the *whole* `linkkeys.csil`, not local-RP-specific; it
  happens to live under this SDK's module because that's where it's checked
  in, but it has no dependency on anything local-RP-specific.

It also reuses a few small **exported** helpers from the top-level `localrp`
package where doing so avoided reimplementing something this SDK already
gets right: `localrp.NewStdTransport()` (dial + timeouts),
`localrp.DialBound()` (TLS 1.3 + the channel binding, `rpc.go`), the browser
form helpers (`ResolveBrowserBase`, `BuildBrowserForm`,
`BrowserForm.AutoSubmitHTML`, `EncryptedTokenFromRequest`, `browser.go`),
and the DNS TXT parsing helpers (`LinkKeysApisDNSName`,
`ParseLinkKeysApisTXT`, `DefaultDNSResolver`, `DnsResolver`) from `dns.go`.

**What it does *not* reuse, and why:** the SDK's own call routine (`call`
in `sdks/local-rp/go/rpc.go`) is unexported. It sends no API key, and it
does not read the `Rp` reply variants. Thus `rpCall` below sends its own
request on the `DialBound` connection. If a future regular-RP Go SDK gets
packaged, this is the piece it would centralize.

## The code

### `go.mod`

A real external app doesn't need a `replace` directive — per this SDK's own
`go.mod` comment, Go's module proxy resolves nested-module subdirectories by
commit pseudo-version directly from the public repo (the same way this SDK
itself depends on `github.com/catalystcommunity/csilgen/transports/go`). The
`replace` here exists only because this example was written and compiled
inside this repo, against an unpublished local checkout.

```go
module example.com/regularrp

go 1.26.4

require (
	github.com/catalystcommunity/csilgen/transports/go v0.0.0-20260926220402-baec1dad191c
	github.com/catalystcommunity/linkkeys/sdks/local-rp/go v0.0.0-00010101000000-000000000000
)

require (
	github.com/cloudflare/circl v1.6.5 // indirect
	golang.org/x/crypto v0.54.0 // indirect
	golang.org/x/sys v0.47.0 // indirect
)

// Delete this line in a real external app — see the paragraph above.
replace github.com/catalystcommunity/linkkeys/sdks/local-rp/go => /path/to/local/checkout/sdks/local-rp/go
```

### `rpclient.go` — the RP-call glue

```go
package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"strings"

	rpctransport "github.com/catalystcommunity/csilgen/transports/go"
	localrp "github.com/catalystcommunity/linkkeys/sdks/local-rp/go"
	api "github.com/catalystcommunity/linkkeys/sdks/local-rp/go/generated"
)

// rpConfig is this app's connection to its own co-located RP server: a TCP
// CSIL-RPC address, the RP domain's signing-key fingerprints (the `fp=`
// values of its `_linkkeys` TXT record, printed by `linkkeys domain
// dns-check` on the RP), and the API key minted for this app (see
// "Prerequisites"). The RP server proves its domain with one of these keys in
// the channel binding before this app sends anything.
type rpConfig struct {
	tcpAddr      string
	fingerprints []string
	apiKey       string
}

func rpConfigFromEnv() (rpConfig, error) {
	cfg := rpConfig{
		tcpAddr:      os.Getenv("RP_TCP_ADDR"),
		fingerprints: splitNonEmpty(os.Getenv("RP_FINGERPRINTS"), ","),
		apiKey:       os.Getenv("RP_API_KEY"),
	}
	if cfg.tcpAddr == "" || len(cfg.fingerprints) == 0 || cfg.apiKey == "" {
		return rpConfig{}, fmt.Errorf("RP_TCP_ADDR, RP_FINGERPRINTS, and RP_API_KEY must all be set")
	}
	return cfg, nil
}

func splitNonEmpty(s, sep string) []string {
	var out []string
	for _, part := range strings.Split(s, sep) {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

// rpCall makes one API-key-authenticated CSIL-RPC call to the `Rp` service on
// this app's own RP server. The API key rides the envelope's `auth` field
// (RpcRequest.WithAuth) — see crates/linkkeys/src/tcp/mod.rs's
// authenticate_tcp_request, which reads exactly that field, and
// services/authorization.rs's required_relation_for_op("Rp", op), which then
// requires the caller's key to hold the `api_access` relation (SEC-06).
//
// The `sign-request`, `decrypt-token`, `verify-assertion`, and
// `userinfo-fetch` operations reply with typed arms. A successful reply has
// status 0 and a `variant` that names the arm: wantVariant (for example
// "RpSignResponse") or "RpError". rpCall decodes an "RpError" arm into an
// *rpError and returns it as the error. It rejects any other variant.
//
// localrp.DialBound opens the connection: TLS 1.3, then the channel binding
// (the RP server signs the TLS exporter with a key in cfg.fingerprints). It
// sends no request when the proof fails. The TLS certificate is a throwaway
// certificate; nothing pins it.
func rpCall(cfg rpConfig, op string, payload []byte, wantVariant string) ([]byte, error) {
	conn, err := localrp.DialBound(localrp.NewStdTransport(), &localrp.DomainEndpoint{
		Fingerprints: cfg.fingerprints,
		TCPAddr:      cfg.tcpAddr,
	})
	if err != nil {
		return nil, fmt.Errorf("dial RP: %w", err)
	}
	defer conn.Close()
	carrier := conn.Carrier()

	req := rpctransport.NewRpcRequest("Rp", op, payload).WithAuth(cfg.apiKey)
	frame, err := req.Encode()
	if err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}
	if err := carrier.SendFrame(frame); err != nil {
		return nil, fmt.Errorf("send frame: %w", err)
	}

	respBytes, err := carrier.RecvFrame()
	if err != nil {
		return nil, fmt.Errorf("recv frame: %w", err)
	}
	if respBytes == nil {
		return nil, fmt.Errorf("connection closed before response")
	}

	resp, err := rpctransport.DecodeRpcResponse(respBytes)
	if err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	if err := resp.AsTransportError(); err != nil {
		return nil, fmt.Errorf("Rp/%s: %w", op, err)
	}
	if resp.Variant == nil {
		return nil, fmt.Errorf("Rp/%s: reply has no variant", op)
	}
	switch *resp.Variant {
	case wantVariant:
		return resp.Payload, nil
	case "RpError":
		rpErr, err := api.DecodeRpError(resp.Payload)
		if err != nil {
			return nil, fmt.Errorf("Rp/%s: decode RpError: %w", op, err)
		}
		return nil, &rpError{Op: op, Code: rpErr.Code, Message: rpErr.Message}
	default:
		return nil, fmt.Errorf("Rp/%s: unexpected reply variant %q", op, *resp.Variant)
	}
}

// rpError is a typed error that the RP server returned. Code is the
// api.RpErrorCode (for example api.RpErrorCodeNotApplicationAccount when the
// API key does not belong to an application account). Use errors.As to read
// it.
type rpError struct {
	Op      string
	Code    api.RpErrorCode
	Message string
}

func (e *rpError) Error() string {
	label, err := e.Code.MarshalText()
	if err != nil {
		label = []byte(fmt.Sprintf("code %d", int64(e.Code)))
	}
	return fmt.Sprintf("Rp/%s: %s: %s", e.Op, label, e.Message)
}

// signRequest is step 1 of the login flow: sign an auth request addressed to
// the user's chosen LinkKeys domain, naming this app's callback URL and a
// fresh single-use nonce. The request has no application id: the RP server
// takes the application from the API key's application account.
func signRequest(cfg rpConfig, callbackURL, nonce string) (string, error) {
	payload, err := api.EncodeRpSignRequest(api.RpSignRequest{
		CallbackUrl: callbackURL,
		Nonce:       nonce,
	})
	if err != nil {
		return "", fmt.Errorf("encode sign-request: %w", err)
	}
	respBytes, err := rpCall(cfg, "sign-request", payload, "RpSignResponse")
	if err != nil {
		return "", err
	}
	resp, err := api.DecodeRpSignResponse(respBytes)
	if err != nil {
		return "", fmt.Errorf("decode sign-request response: %w", err)
	}
	return resp.SignedRequest, nil
}

// decryptToken is step 4: exchange the callback's encrypted_token for the
// signed identity assertion inside it. Only the RP server (which holds this
// app's domain private key) can do this. The returned signed_assertion string
// (base64url(CBOR(SignedIdentityAssertion))) is what the two follow-up calls
// consume — verify-assertion and userinfo-fetch both take it, never the raw
// encrypted_token.
func decryptToken(cfg rpConfig, encryptedToken string) (string, error) {
	payload, err := api.EncodeRpDecryptRequest(api.RpDecryptRequest{EncryptedToken: encryptedToken})
	if err != nil {
		return "", fmt.Errorf("encode decrypt-token: %w", err)
	}
	respBytes, err := rpCall(cfg, "decrypt-token", payload, "RpDecryptResponse")
	if err != nil {
		return "", err
	}
	resp, err := api.DecodeRpDecryptResponse(respBytes)
	if err != nil {
		return "", fmt.Errorf("decode decrypt-token response: %w", err)
	}
	return resp.SignedAssertion, nil
}

// verifyAssertion is step 5: verify the decrypted assertion against the
// issuing domain's published keys. Callers MUST check the returned `verified`
// flag — a non-nil error only covers transport/decode failures, not signature
// or trust-chain rejection.
func verifyAssertion(cfg rpConfig, signedAssertion, expectedDomain string) (api.IdentityAssertion, bool, error) {
	payload, err := api.EncodeRpVerifyRequest(api.RpVerifyRequest{
		SignedAssertion: signedAssertion,
		ExpectedDomain:  expectedDomain,
	})
	if err != nil {
		return api.IdentityAssertion{}, false, fmt.Errorf("encode verify-assertion: %w", err)
	}
	respBytes, err := rpCall(cfg, "verify-assertion", payload, "RpVerifyResponse")
	if err != nil {
		return api.IdentityAssertion{}, false, err
	}
	resp, err := api.DecodeRpVerifyResponse(respBytes)
	if err != nil {
		return api.IdentityAssertion{}, false, fmt.Errorf("decode verify-assertion response: %w", err)
	}
	return resp.Assertion, resp.Verified, nil
}

// userInfoFetch is the optional step 6: fetch the user's consented claims
// from the issuing IDP, via this app's RP server (which proves possession of
// the domain key on the app's behalf). signedAssertion is the decrypt-token
// result — per csil/linkkeys.csil, RpUserInfoRequest.token carries "the
// decrypt-token result" (a URL-param-encoded SignedIdentityAssertion), NOT
// the raw encrypted_token from the callback; the IDP's Identity/get-user-info
// parses it as such (crates/linkkeys/src/tcp/mod.rs, assertion_from_url_param).
// apiBase is the issuing domain's browser-facing HTTPS API base — see
// resolveAPIBase.
func userInfoFetch(cfg rpConfig, signedAssertion, apiBase, domain string) (api.UserInfo, error) {
	payload, err := api.EncodeRpUserInfoRequest(api.RpUserInfoRequest{
		Token:   signedAssertion,
		ApiBase: apiBase,
		Domain:  domain,
	})
	if err != nil {
		return api.UserInfo{}, fmt.Errorf("encode userinfo-fetch: %w", err)
	}
	respBytes, err := rpCall(cfg, "userinfo-fetch", payload, "UserInfo")
	if err != nil {
		return api.UserInfo{}, err
	}
	return api.DecodeUserInfo(respBytes)
}

// newNonce generates a fresh single-use login nonce.
func newNonce() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand failing is unrecoverable
	}
	return hex.EncodeToString(b)
}

// resolveAPIBase looks up the domain's `_linkkeys_apis` TXT record for its
// published HTTPS API base, falling back to `https://<domain>` if the domain
// publishes no override — the same DNS name and format
// sdks/local-rp/go/dns.go's LinkKeysApisDNSName/ParseLinkKeysApisTXT already
// parse for the local-RP SDK, reused here via the DnsResolver seam rather
// than reimplemented.
func resolveAPIBase(dns localrp.DnsResolver, domain string) string {
	fallback := "https://" + domain
	txts, err := dns.TxtLookup(localrp.LinkKeysApisDNSName(domain))
	if err != nil {
		return fallback
	}
	for _, txt := range txts {
		apis, err := localrp.ParseLinkKeysApisTXT(txt)
		if err != nil || apis.HTTPSBase == nil {
			continue
		}
		return *apis.HTTPSBase
	}
	return fallback
}

// pendingLogin is what the app persists between beginLogin and the callback
// arriving — an ordinary server-side session record (cookie-backed session,
// DB row, whatever the app already uses). This example keeps it in memory
// for clarity; a real app must persist it durably and scope it to the
// browser session that initiated the login.
type pendingLogin struct {
	nonce      string
	userDomain string
}

// beginLogin is steps 1-2: sign an auth request via the RP server and build
// the browser form POST to the user's chosen LinkKeys domain. The form posts
// signed_request and the optional username to /auth/authorize on the
// domain's browser host (its `_linkkeys_apis` `https=` endpoint, or
// `https://<domain>`). A post-quantum signed request is too long for a URL on
// many proxies, so the form sends it in the body.
func beginLogin(cfg rpConfig, dns localrp.DnsResolver, userDomain, userHint, callbackURL string) (*localrp.BrowserForm, pendingLogin, error) {
	nonce := newNonce()
	signedRequest, err := signRequest(cfg, callbackURL, nonce)
	if err != nil {
		return nil, pendingLogin{}, fmt.Errorf("sign-request: %w", err)
	}

	base, err := localrp.ResolveBrowserBase(dns, userDomain)
	if err != nil {
		base = "https://" + userDomain
	}
	form, err := localrp.BuildBrowserForm(base, localrp.BrowserRouteAuthorize, signedRequest, userHint)
	if err != nil {
		return nil, pendingLogin{}, fmt.Errorf("browser form: %w", err)
	}
	return form, pendingLogin{nonce: nonce, userDomain: userDomain}, nil
}

// usedNonces is a placeholder single-use-nonce store. A real app persists
// this durably (a DB table, or Redis SETNX with a TTL past the assertion's
// expires_at) so a leaked/replayed encrypted_token can't be redeemed twice —
// nonce single-use is entirely the app's responsibility; the RP server and
// generated types only hand back the nonce for the app to compare
// (RpVerifyResponse.Assertion.Nonce), they don't enforce it for you at this
// layer. (The IDP itself separately burns the assertion once for the
// userinfo-fetch call, server-side — but callback replay before that point is
// still this app's to guard.)
var usedNonces = map[string]bool{}

// handleCallback is steps 3-5: decrypt the callback's token, verify the
// assertion, and enforce nonce single-use and domain/verified checks before
// trusting the result. It also returns the signed_assertion string from
// decrypt-token, because the optional step 6 (userinfo-fetch) needs that —
// not the raw encrypted_token — as its token.
func handleCallback(cfg rpConfig, pending pendingLogin, encryptedToken string) (api.IdentityAssertion, string, error) {
	signedAssertion, err := decryptToken(cfg, encryptedToken)
	if err != nil {
		return api.IdentityAssertion{}, "", fmt.Errorf("decrypt-token: %w", err)
	}

	assertion, verified, err := verifyAssertion(cfg, signedAssertion, pending.userDomain)
	if err != nil {
		return api.IdentityAssertion{}, "", fmt.Errorf("verify-assertion: %w", err)
	}
	if !verified {
		return api.IdentityAssertion{}, "", fmt.Errorf("assertion did not verify against %s's published keys", pending.userDomain)
	}

	if assertion.Domain != pending.userDomain {
		return api.IdentityAssertion{}, "", fmt.Errorf("domain mismatch: expected %s, got %s", pending.userDomain, assertion.Domain)
	}
	if assertion.Nonce != pending.nonce {
		return api.IdentityAssertion{}, "", fmt.Errorf("nonce mismatch — possible replay")
	}
	if usedNonces[assertion.Nonce] {
		return api.IdentityAssertion{}, "", fmt.Errorf("token already redeemed")
	}
	usedNonces[assertion.Nonce] = true

	return assertion, signedAssertion, nil
}
```

### `main.go` — wiring it into HTTP handlers

```go
package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"log"
	"net/http"
	"sync"
	"time"

	localrp "github.com/catalystcommunity/linkkeys/sdks/local-rp/go"
)

// sessionStore is a minimal in-memory stand-in for whatever session
// mechanism the app already uses (signed cookie, Redis, a DB table). It maps
// an opaque browser-session id to that browser's pendingLogin while the user
// is off at the IDP, and — after a successful callback — to a logged-in
// session's user facts. A real app should not keep this in a process-local
// map; it won't survive a restart or work behind more than one replica.
type sessionStore struct {
	mu       sync.Mutex
	pending  map[string]pendingLogin
	sessions map[string]loggedInSession
}

type loggedInSession struct {
	userID      string
	userDomain  string
	displayName string
	claims      map[string]string
	expiresAt   time.Time
}

func newSessionStore() *sessionStore {
	return &sessionStore{
		pending:  map[string]pendingLogin{},
		sessions: map[string]loggedInSession{},
	}
}

func newSessionID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

// app wires the RP client glue in rpclient.go into HTTP handlers. This is
// the shape a real Go web app's login/callback routes would take; sessions,
// CSRF/state handling, and error pages are simplified for the walkthrough.
type app struct {
	rpCfg   rpConfig
	dns     localrp.DnsResolver
	store   *sessionStore
	baseURL string // this app's own public origin, e.g. "https://app.example.com"
}

// handleLogin starts a login for a user-supplied LinkKeys domain (e.g. typed
// into a "Sign in with LinkKeys" form as "alice@example.com" or
// "example.com") and sends the browser to that domain's authorize page with
// a form POST.
func (a *app) handleLogin(w http.ResponseWriter, r *http.Request) {
	userDomain := r.URL.Query().Get("domain")
	userHint := r.URL.Query().Get("username")
	if userDomain == "" {
		http.Error(w, "missing domain", http.StatusBadRequest)
		return
	}

	callbackURL := a.baseURL + "/auth/callback"
	form, pending, err := beginLogin(a.rpCfg, a.dns, userDomain, userHint, callbackURL)
	if err != nil {
		log.Printf("begin login failed: %v", err)
		http.Error(w, "could not start login", http.StatusBadGateway)
		return
	}

	sessionID := newSessionID()
	a.store.mu.Lock()
	a.store.pending[sessionID] = pending
	a.store.mu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     "lk_pending",
		Value:    sessionID,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		// The IDP's callback is a cross-site POST. The browser sends a
		// cookie with it only when the cookie is SameSite=None; Secure.
		SameSite: http.SameSiteNoneMode,
		MaxAge:   600, // the login round trip should complete within 10 minutes
	})
	// The page posts the form on load; without JavaScript, the user selects
	// "Continue". It holds a signed request, so it must not be cached.
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	fmt.Fprint(w, form.AutoSubmitHTML())
}

// handleAuthCallback is the app's own callback route (the callbackURL passed
// to beginLogin). After the user authenticates and consents, the IDP posts
// the form field `encrypted_token` here. For one release, an IDP can also
// send `GET ?encrypted_token=...`; localrp.EncryptedTokenFromRequest reads
// both.
func (a *app) handleAuthCallback(w http.ResponseWriter, r *http.Request) {
	encryptedToken, err := localrp.EncryptedTokenFromRequest(r)
	if err != nil {
		http.Error(w, "missing encrypted_token", http.StatusBadRequest)
		return
	}

	cookie, err := r.Cookie("lk_pending")
	if err != nil {
		http.Error(w, "no pending login found — it may have expired", http.StatusBadRequest)
		return
	}
	a.store.mu.Lock()
	pending, ok := a.store.pending[cookie.Value]
	if ok {
		delete(a.store.pending, cookie.Value) // consume: one callback per beginLogin
	}
	a.store.mu.Unlock()
	if !ok {
		http.Error(w, "no pending login found — it may have expired", http.StatusBadRequest)
		return
	}

	assertion, signedAssertion, err := handleCallback(a.rpCfg, pending, encryptedToken)
	if err != nil {
		log.Printf("callback verification failed: %v", err)
		http.Error(w, "login could not be verified", http.StatusForbidden)
		return
	}

	// Optional: fetch the user's consented claims (email, display name, ...)
	// via the RP server. Skippable if the app only needs proof of identity.
	// The token here is the signed_assertion from decrypt-token — NOT the raw
	// encrypted_token (see userInfoFetch's doc comment).
	claims := map[string]string{}
	apiBase := resolveAPIBase(a.dns, pending.userDomain)
	userInfo, err := userInfoFetch(a.rpCfg, signedAssertion, apiBase, pending.userDomain)
	if err != nil {
		log.Printf("userinfo-fetch failed (continuing without claims): %v", err)
	} else {
		for _, c := range userInfo.Claims {
			claims[c.ClaimType] = string(c.ClaimValue)
		}
	}

	sessionID := newSessionID()
	a.store.mu.Lock()
	a.store.sessions[sessionID] = loggedInSession{
		userID:      assertion.UserId,
		userDomain:  assertion.Domain,
		displayName: derefOr(assertion.DisplayName, assertion.UserId),
		claims:      claims,
		expiresAt:   time.Now().Add(24 * time.Hour),
	}
	a.store.mu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     "lk_session",
		Value:    sessionID,
		Path:     "/",
		HttpOnly: true,
		Secure:   true,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int((24 * time.Hour).Seconds()),
	})
	http.SetCookie(w, &http.Cookie{Name: "lk_pending", Path: "/", MaxAge: -1})
	fmt.Fprintf(w, "Logged in as %s@%s\n", assertion.UserId, assertion.Domain)
}

func derefOr(s *string, fallback string) string {
	if s == nil {
		return fallback
	}
	return *s
}

func main() {
	cfg, err := rpConfigFromEnv()
	if err != nil {
		log.Fatalf("RP client config: %v", err)
	}

	a := &app{
		rpCfg:   cfg,
		dns:     localrp.DefaultDNSResolver(),
		store:   newSessionStore(),
		baseURL: "https://app.example.com",
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/auth/login", a.handleLogin)
	mux.HandleFunc("/auth/callback", a.handleAuthCallback)

	log.Println("listening on :8080")
	log.Fatal(http.ListenAndServe(":8080", mux))
}
```

## App responsibilities

Exactly parallel to what `doc.go`/README.md already document for the
local-RP SDK — this glue code hands back verified protocol facts, and these
responsibilities are entirely yours, whether you write this glue by hand (as
here) or eventually use a packaged regular-RP SDK:

- **Nonce single-use.** `handleCallback` above compares the assertion's
  nonce against the one this app minted and rejects a mismatch, but the
  `usedNonces` map is a placeholder — persist it durably (a unique DB
  constraint, or a cache entry with a TTL past the assertion's
  `expires_at`) so a replayed `encrypted_token` can't be redeemed twice
  server-side. Nothing in the `Rp` service enforces this for your app's
  callback step (the IDP does separately burn the assertion once, but only
  at the point your RP server calls `userinfo-fetch` — replay of the
  callback itself, before that point, is on you).
- **Sessions.** This example's `sessionStore` is a toy (process-local map).
  Use your app's real session mechanism, and make sure `lk_pending` (the
  state tying a browser to its in-flight login) and `lk_session` (the
  logged-in session) are separate, and that `lk_pending` is single-use and
  short-lived.
- **API key storage.** `RP_API_KEY` (step 2 above) authorizes signing and
  decrypting on your domain's behalf — treat it with the same care as a
  database credential, not as ordinary configuration. It's shown once at
  creation time and cannot be retrieved again (mint a new one and
  `deactivate-user`/re-grant if it leaks).
- **Local user records / authorization.** This glue returns
  `IdentityAssertion`/`UserInfo` — protocol facts. Mapping `UserId`+`Domain`
  to a local account, first-login provisioning, and any app-level
  authorization decisions are entirely your app's to make.

## Local-RP vs regular-RP

| | Local RP (`localrp` package, this directory) | Regular RP (this document) |
|---|---|---|
| App identity | A locally-generated ML-DSA-65 key fingerprint (SSH-host-key style) | A DNS domain your app owns |
| DNS required | No | Yes — `_linkkeys` + `_linkkeys_apis` TXT records |
| Where keys live | In the app itself (`LocalRpIdentityToBytes`) | In a separate RP server process your app talks to over TCP |
| Admission | Explicit per-domain approval (`linkkeys local-rp approve <fingerprint>`) — pending until an admin approves | Ordinary DNS `fp=` trust with channel binding, same as any LinkKeys peer |
| Go SDK | This package (`localrp.BeginLocalLogin`/`CompleteLocalLogin`) | None packaged — hand-write the glue this document shows, reusing `generated` + `csilgen/transports/go` |
| Best for | LAN tools, self-hosted apps with no public DNS, desktop apps | Any app that already has (or can get) a domain |

If your app has a domain, use this document's approach. If it doesn't (a LAN
jukebox, a local dev tool), see this package's own `doc.go`/README.md
instead.

## No JSON HTTP path for these calls

There is no JSON-over-HTTPS integration API for these operations: the old
`POST /v1alpha/*.json` RP routes were removed when the server-to-server
surface moved to TCP CSIL-RPC (the remaining `/v1alpha/*` S2S routes in
`crates/linkkeys/src/web/mod.rs` are marked deprecated for the same reason).
**This document drives `Rp/sign-request`, `Rp/decrypt-token`,
`Rp/verify-assertion`, `Rp/userinfo-fetch`, and `Rp/issue-attestation` over
TCP CSIL-RPC.** The same CSIL-RPC envelope also works on the HTTPS carrier
`POST /csil/v1/rpc`. That carrier gives the `Rp` ops the same outbound
context as TCP. `docs/DEPLOYING-RP.md` documents both carriers; if
you find older material referencing `/v1alpha/sign-request.json` and
friends, it predates the TCP migration.

## What was compiled

`rpclient.go` and `main.go` above are copied verbatim from a real module
built and checked in a scratch directory outside this repo, last after the
post-quantum change (channel binding and form POST); `go.mod` is the same
except its `replace` path was genericized (the compiled one pointed at this
checkout's `sdks/local-rp/go`). It was compiled, not run against a live RP
server:

```sh
source "${CATALYST_TOOLS:-$HOME/.local/catalyst-tools}/env.sh"   # go 1.26.4
go mod tidy
go build -buildvcs=false ./...   # clean
GOFLAGS=-buildvcs=false go vet ./...   # clean
gofmt -l .                       # no output — already gofmt-clean
```

`-buildvcs=false` is only needed because the scratch directory isn't itself
a git repo; a real app checked into its own repo doesn't need it.
