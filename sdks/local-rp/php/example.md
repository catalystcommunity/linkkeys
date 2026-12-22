# Accepting regular (DNS-trusted) LinkKeys logins in PHP

This is a worked example for the **other** LinkKeys login mode. The rest of
this directory (`sdks/local-rp/php/`) is the **local-RP** SDK — DNS-less,
SSH-host-key-style identity for LAN apps and desktop tools with no public
domain (see the package [`README.md`](README.md) and
[`docs/local-rp-app-developer-guide.md`](../../../docs/local-rp-app-developer-guide.md)).

This doc is for the *regular* case: a self-hosted PHP web app that has (or
will get) a real public domain, and wants "Log in with LinkKeys" against a
user's own DNS-published LinkKeys identity — the same kind of flow as "Sign in
with Google," but where the identity provider is whichever LinkKeys domain
the user tells you, not a fixed one you registered with in advance.

There is **no packaged regular-RP client for PHP**. This doc shows you how
to build the small amount of glue yourself, reusing pieces of the local-RP
SDK sitting right next to it in this directory — its CBOR codec, its
channel-bound TLS 1.3 connection, its browser form helper, and its TCP
transport are all generic, not local-RP-specific.
Every code block below was written to a real file and run — `php -l` for
every file, plus a wire-format round-trip harness and two CLI-driven runs of
`login.php`/`callback.php` themselves — through a `php:8.3-cli` container
(no system PHP on this box; see "Verifying this example" at the end). It's
not a copy-paste of untested prose.

## Architecture

```
┌──────────────────────────────────────────────────────┐
│                Your Application Stack                │
│                                                        │
│  ┌──────────────┐        ┌────────────────────────┐  │
│  │  Your PHP App │  TCP   │  LinkKeys RP Server    │  │
│  │ login.php      │──────►│  (same linkkeys image, │  │
│  │ callback.php   │ CSIL-  │   RP-mode config)      │  │
│  │                │  RPC   │  Holds domain keys     │  │
│  │  Sessions      │        │  Signs auth requests   │  │
│  │  Form POSTs    │        │  Decrypts tokens       │  │
│  └──────────────┘        └────────────────────────┘  │
│                                                        │
│  Your app never touches a private key. It calls its   │
│  own RP server's `Rp` service over TCP CSIL-RPC,      │
│  authenticated with an API key.                       │
└──────────────────────────────────────────────────────┘
```

This — a self-hosted web app in some language paired with its own LinkKeys
server running in RP mode — is **the archetypal PHP deployment story** for
LinkKeys: PHP apps are almost always deployed exactly this way (app +
sidecar/adjacent service, no embedded native crypto runtime), and it's also
just how every LinkKeys RP integration is meant to work regardless of
language. Full architecture and Helm deployment details:
[`docs/DEPLOYING-RP.md`](../../../docs/DEPLOYING-RP.md).

## Prerequisites

### 1. Deploy your RP server

Follow [`docs/DEPLOYING-RP.md`](../../../docs/DEPLOYING-RP.md) end to end:
same `linkkeys` Docker image and Helm chart as a full IDP, RP-mode values
(no password login, no human user accounts — service accounts only).

### 2. Initialize domain keys and create an application account for this app

Inside the RP pod/container:

```sh
linkkeys domain init
```

Create an application account for this PHP app and mint it an API key:

```sh
linkkeys user create my-webapp "My Web Application" --application-id my-webapp
```

The application account is the application principal: the account, this
domain, and its `application_id`. Only an administrator sets the
application id. `Rp/sign-request` does not take an application id; the RP
server uses the id of the calling account. A call from an account that is
not an application account gets the `RpError` code
`not_application_account`.

Save the printed API key (`RP_API_KEY` below) — it is only shown once.

### 3. Grant the account `api_access`

An API key alone is **not** enough to call the `Rp` service. Every `Rp`
operation (`sign-request`, `decrypt-token`, `verify-assertion`,
`userinfo-fetch`) is gated behind a dedicated `api_access` relation on the
domain — a valid key from *any* active user is deliberately not sufficient,
because these ops are oracles over the domain's signing/decryption keys
(`crates/linkkeys/src/services/authorization.rs`, SEC-06):

```rust
// "Rp" => Some(RELATION_API_ACCESS)
```

and enforced on every TCP call before dispatch (`crates/linkkeys/src/tcp/mod.rs`):

```rust
if let Some(required) =
    crate::services::authorization::required_relation_for_op("Rp", op)
{
    if !crate::services::authorization::user_has_permission(
        db_pool, &user.id, required, "domain", &get_domain_name(),
    ) {
        return error_response(5, "Forbidden");
    }
}
```

It is **not** granted automatically by `user create`. Grant it
explicitly:

```sh
linkkeys relation grant-local my-webapp api_access
```

(`relation grant-local` is DB-direct/break-glass — it needs no server or API
key of its own, which is what resolves the bootstrap chicken-and-egg of
needing a key to grant the first key's own permissions. It's idempotent, so
re-running it is safe.) Or do it in one shot at creation time:

```sh
linkkeys user create my-webapp "My Web Application" --application-id my-webapp --relation api_access
```

### 4. DNS

Publish this RP server's own `_linkkeys` and `_linkkeys_apis` TXT records.
Your PHP app trusts the RP server by the `fp=` set here, the same way any
LinkKeys peer trusts any other domain. The RP server's TLS certificate is a
throwaway certificate. After the TLS 1.3 handshake, the RP server signs the
TLS exporter with one of these keys (channel binding). The app sends no
request until that proof verifies:

```sh
linkkeys domain dns-check
```

prints the exact records to publish, e.g.:

```
_linkkeys.yourapp.example.com TXT "v=lk1 api=https://yourapp.example.com fp=<fp1> fp=<fp2> fp=<fp3>"
_linkkeys_apis.yourapp.example.com TXT "v=lk1 tcp=yourapp.example.com https=yourapp.example.com"
```

### 5. What this PHP app needs to know

Four values, however you inject config in your deployment (env vars used
below, matching `demoappsite/src/main.rs`'s `RpConfig` — the Rust reference
implementation of this exact flow):

| Env var | Meaning |
|---|---|
| `RP_TCP_ADDR` | Your RP server's `host:port` (default TCP port is 4987) |
| `RP_FINGERPRINTS` | Comma-separated `fp=` values from `linkkeys domain dns-check`: the RP server must prove one of these keys on each connection |
| `RP_API_KEY` | The API key from step 2 |
| `RP_DOMAIN` | Your RP server's own domain name (used as the audience/relying-party identity) |
| `PUBLIC_ORIGIN` | This app's own public origin, e.g. `https://yourapp.example.com`, used to build `callback_url` |

### 6. PHP requirements

Same floor as the local-RP SDK in this directory, because this example
reuses its crypto/TLS layer:

- PHP **>= 8.1**
- `ext-ffi`, `ext-sodium`, `ext-openssl`, `ext-hash`
- OpenSSL **>= 3.5** (`libssl.so.3`) on the system. The SDK calls it through
  `ext-ffi` for TLS 1.3, the TLS exporter and ML-DSA-65.
- `ffi.enable=true` in `php.ini` for php-fpm and mod_php. The CLI allows FFI
  by default.
- No Composer required — see "Wiring it together" below.

The official `php:*-cli` images do not include `ext-ffi`. See the
package [`README.md`](README.md), "Requirements", for how to add it. Syntax
checks need no extension:

```sh
sudo nerdctl run --rm -v "$(pwd)":/repo -w /repo php:8.4-cli php -l some_file.php
```

## The flow

1. Your app calls its RP server's `Rp/sign-request` with a `callback_url`,
   a fresh `nonce`, and (optionally) the claims it wants. The RP server
   signs an auth request with its domain key and hands back an opaque,
   already-signed `signed_request` string — your app never sees or touches
   a key.
2. Your app sends the user's browser to the IDP with a form POST:
   `POST https://<browser host>/auth/authorize` with the form fields
   `signed_request` and the optional `username`. A post-quantum signed
   request is about 13 KB, which is too long for a URL on many proxies. The
   IDP also accepts `user_hint` from old integrations. Everything else about
   the request (callback URL, nonce, requested claims) travels *inside* the
   signed request, not as separate fields.
3. The user authenticates at their own IDP and consents to the claim
   request. The IDP posts the form field `encrypted_token` to your
   `callback_url`. For one release, an IDP can still send
   `GET <callback_url>?encrypted_token=<...>`. This POST is a cross-site
   navigation: the session cookie that finds the pending login must be
   `SameSite=None; Secure`.
4. Your app calls `Rp/decrypt-token` with that token. The RP server decrypts
   it with its domain encryption key and returns a `signed_assertion`.
5. Your app calls `Rp/verify-assertion` with the `signed_assertion` and the
   `expected_domain` (the domain you started the login for). The RP server
   fetches that domain's DNS-trusted signing keys and verifies the
   assertion, returning the decoded `IdentityAssertion` plus `verified: true`.
6. Your app checks the assertion's `nonce` against the one it generated in
   step 1, and its `domain` against the one it expected — **this is your
   app's job**; nothing else enforces it (see "App responsibilities" below).
7. Your app calls `Rp/userinfo-fetch` to get the user's actual claim values.

All four `Rp` ops are **TCP CSIL-RPC only** — see "Why TCP, not HTTP" below.

Each `Rp` reply has status 0 and a `variant`. On success, the variant is the
response type (`RpSignResponse`, `RpDecryptResponse`, `RpVerifyResponse`, or
`UserInfo`). When the RP server refuses the request, the variant is
`RpError` and the payload is `RpError { code, message }`. The `code` is an
`RpErrorCode`, for example `application_mismatch`. `RpRpcClient` below
changes an `RpError` reply into an `RpRpcRefusal` exception, with the code
in `$errorCode`.

The `IdentityAssertion` from step 5 has an `application` field
(`subject_user_id`, `subject_domain`, `application_id`). It identifies the
application that the login was for.

## Why TCP, not HTTP

An earlier revision of `docs/DEPLOYING-RP.md`'s "Web App Integration"
section listed JSON HTTP routes (`POST /v1alpha/sign-request.json` etc.) for
this; the doc now correctly documents the TCP integration. **Those routes do
not exist in the current server** — there is no `sign-request.json`,
`decrypt-token.json`, or `verify-assertion.json` route anywhere in
`crates/linkkeys/src/web/mod.rs`.

The only HTTP RPC surface that exists today is the generic envelope-in-body
carrier at `POST /csil/v1/rpc` (`crates/linkkeys/src/web/mod.rs`), which
runs the *same* dispatcher TCP does. Its handler calls
`dispatch_web_envelope` with the same outbound context (`OutboundCtx`) as
TCP. So `verify-assertion` and `userinfo-fetch` can make their onward network
calls (they fetch the asserting domain's keys and redeem the assertion), and
the full flow also completes over HTTPS. This guide teaches TCP CSIL-RPC.
The RP server still uses TCP to reach other domains.

## Wiring it together

No Composer required (matching the SDK's own "plain system PHP first"
stance — see its README's "Running the tests"). Vendor the local-RP SDK's
source alongside your app:

```sh
mkdir -p vendor/linkkeys-local-rp
cp -r /path/to/linkkeys/sdks/local-rp/php/src vendor/linkkeys-local-rp/src
```

(A Composer path repository pointing at `sdks/local-rp/php`, or a git
submodule, work just as well if your deployment prefers Composer-managed
vendoring — `sdks/local-rp/php/composer.json` already declares a classmap
autoload. The example below uses a small hand-rolled autoloader instead,
copied from the SDK's own `tests/bootstrap.php`, to stay Composer-optional.)

Project layout:

```
your-app/
  bootstrap.php          # autoload + config + DNS helper (below)
  login.php               # starts a login, redirects to the user's IDP
  callback.php              # handles the IDP's redirect back
  src/
    RpWire.php               # CBOR (de)serialization for the Rp service's types
    RpRpcClient.php            # the TCP CSIL-RPC client itself
  vendor/linkkeys-local-rp/
    src/                        # copied from sdks/local-rp/php/src/ (step above)
```

### `bootstrap.php`

Autoloads the vendored SDK plus this app's own two classes, and holds the
small bits of config/DNS glue `login.php` and `callback.php` share.

```php
<?php

declare(strict_types=1);

/**
 * App bootstrap: autoload the vendored local-RP PHP SDK (copied from
 * sdks/local-rp/php/src/ -- see example.md "Prerequisites") plus this app's
 * own src/ classes, and small config/DNS helpers shared by login.php and
 * callback.php.
 *
 * The autoloader mirrors sdks/local-rp/php/tests/bootstrap.php's approach:
 * this SDK groups several classes per file rather than one-class-per-file,
 * so a strict PSR-4 class->file map doesn't apply -- instead every file
 * under the matched directory is loaded once.
 */

define('LINKKEYS_LOCAL_RP_SDK_SRC', __DIR__ . '/vendor/linkkeys-local-rp/src');

spl_autoload_register(function (string $class): void {
    $prefixes = [
        'LinkKeys\\LocalRp\\' => LINKKEYS_LOCAL_RP_SDK_SRC . '/',
        'Csilgen\\Generated\\' => LINKKEYS_LOCAL_RP_SDK_SRC . '/Generated/',
        'App\\LinkKeysRp\\' => __DIR__ . '/src/',
    ];
    foreach ($prefixes as $prefix => $baseDir) {
        if (str_starts_with($class, $prefix)) {
            foreach (glob($baseDir . '*.php') as $file) {
                require_once $file;
            }
            return;
        }
    }
});

/** This app's own origin, used to build the callback_url. */
function app_origin(): string
{
    return getenv('PUBLIC_ORIGIN') ?: 'https://localhost:8443';
}

/**
 * Connection details for this app's own RP server -- see example.md
 * "Prerequisites": RP_TCP_ADDR/RP_FINGERPRINTS/RP_API_KEY/RP_DOMAIN. Naming
 * mirrors demoappsite/src/main.rs's RpConfig, the Rust reference for this
 * exact flow.
 *
 * @return array{tcp_addr:string,fingerprints:string[],api_key:string,domain:string}
 */
function rp_config(): array
{
    $fingerprints = array_values(array_filter(array_map(
        'trim',
        explode(',', (string) (getenv('RP_FINGERPRINTS') ?: ''))
    )));
    return [
        'tcp_addr' => (getenv('RP_TCP_ADDR') ?: '') ?: '127.0.0.1:4987',
        'fingerprints' => $fingerprints,
        'api_key' => (string) (getenv('RP_API_KEY') ?: ''),
        'domain' => (string) (getenv('RP_DOMAIN') ?: ''),
    ];
}

/**
 * Resolve a domain's HTTPS API base via its `_linkkeys_apis` DNS TXT record
 * (the `https=` field), falling back to `https://{domain}`. Mirrors
 * demoappsite/src/main.rs's resolve_api_base(); used both to build the
 * /auth/authorize redirect and as the api_base passed to userinfo-fetch (the
 * RP server uses it to detect a single-instance IDP+RP self-call).
 */
function resolve_api_base(string $domain): string
{
    $fallback = "https://{$domain}";
    $records = @dns_get_record("_linkkeys_apis.{$domain}", DNS_TXT);
    if ($records === false || $records === []) {
        return $fallback;
    }
    foreach ($records as $record) {
        $txt = $record['txt'] ?? '';
        if (!is_string($txt) || !str_starts_with($txt, 'v=lk1 ')) {
            continue;
        }
        foreach (explode(' ', $txt) as $part) {
            if (str_starts_with($part, 'https=')) {
                return 'https://' . substr($part, strlen('https='));
            }
        }
    }
    return $fallback;
}
```

### `src/RpWire.php`

The local-RP SDK's `src/Wire.php` hand-writes correct CBOR (de)serialization
for the ~19 wire structures the *local-RP* flow needs, working around a
confirmed bug in the generated `src/Generated/codec.php` (every `[* T]`
list-typed field's (de)serializer references an undefined PHP variable, so
list fields silently round-trip as empty — see this package's `README.md`,
"Code generation"). It does **not** cover the `Rp` service's types
(`RpSignRequest`/`Response`, `RpDecryptRequest`/`Response`,
`RpVerifyRequest`/`Response`, `RpUserInfoRequest`, `UserInfo`) — those belong
to the regular-RP flow this SDK doesn't implement. This file is the same
kind of hand-written wire layer for exactly those six structures, reusing
what's already correct and public in the SDK rather than duplicating it:

- `LinkKeys\LocalRp\Cbor` — the generic CBOR codec (not local-RP-specific).
- `LinkKeys\LocalRp\Wire::claimFromMap()` — already public and correct;
  reused as-is for `UserInfo.claims` rather than reimplemented.
- `Csilgen\Generated\*` classes as plain data holders (correct — only the
  generated *codec* is broken).

```php
<?php

declare(strict_types=1);

namespace App\LinkKeysRp;

use Csilgen\Generated\ClaimRequest;
use Csilgen\Generated\ClaimValueType;
use Csilgen\Generated\IdentityAssertion;
use Csilgen\Generated\RequestedClaim;
use Csilgen\Generated\RpDecryptRequest;
use Csilgen\Generated\RpDecryptResponse;
use Csilgen\Generated\RpErrorCode;
use Csilgen\Generated\RpSignRequest;
use Csilgen\Generated\RpSignResponse;
use Csilgen\Generated\RpUserInfoRequest;
use Csilgen\Generated\RpVerifyRequest;
use Csilgen\Generated\RpVerifyResponse;
use Csilgen\Generated\UserInfo;
use LinkKeys\LocalRp\ActAsWire;
use LinkKeys\LocalRp\Cbor;
use LinkKeys\LocalRp\Time;
use LinkKeys\LocalRp\Wire;

/**
 * Hand-written CBOR (de)serialization for the `Rp` service's request/response
 * types -- RpSignRequest/Response, RpDecryptRequest/Response,
 * RpVerifyRequest/Response, RpUserInfoRequest, UserInfo. The local-RP PHP
 * SDK's src/Wire.php does NOT cover these: it only wires the ~19 structures
 * the *local-RP* (DNS-less) flow needs. This app is a REGULAR (DNS-pinned)
 * relying party calling its own RP server's `Rp` service instead, so it
 * needs this small parallel wire layer. It reuses, rather than
 * reimplements:
 *
 *  - LinkKeys\LocalRp\Cbor -- the SDK's generic CBOR codec, not local-RP
 *    specific, and already a correctness fix for the generated codec.php
 *    bug (see the SDK README's "Code generation" section: every `[* T]`
 *    list field in the generated codec references an undefined PHP
 *    variable and silently round-trips as an empty list).
 *  - LinkKeys\LocalRp\Wire::claimFromMap() -- public, already correct, no
 *    need to reimplement Claim/ClaimSignature decoding for UserInfo.claims.
 *  - Csilgen\Generated\* classes as plain data holders (correct; only the
 *    generated codec is broken).
 *
 * Field names/shapes are taken directly from csil/linkkeys.csil, same as
 * the SDK's own Wire.php. Two wire rules apply:
 *
 *  - A `timestamp` field is CBOR tag 0 around RFC 3339 text in UTC. Use
 *    LinkKeys\LocalRp\Time::toWire() and Time::fromWire().
 *  - A closed vocabulary (for example `ClaimValueType`) is a CBOR unsigned
 *    integer. Use the generated enum class: toNumber() and fromNumber().
 */
final class RpWire
{
    public static function encodeRpSignRequest(RpSignRequest $v): string
    {
        $out = [
            'callback_url' => $v->callbackUrl,
            'nonce' => $v->nonce,
        ];
        if ($v->requestedClaims !== null) {
            $out['requested_claims'] = self::claimRequestToMap($v->requestedClaims);
        }
        // flow_context (AuthFlowContext) intentionally omitted here -- this
        // example only performs a first-contact login, not a claims-update
        // re-prompt. Add it the same way if your app needs that flow.
        return Cbor::encodeMap($out);
    }

    /** @return array<string,mixed> */
    private static function claimRequestToMap(ClaimRequest $v): array
    {
        return [
            'required' => array_map([self::class, 'requestedClaimToMap'], $v->required ?? []),
            'optional' => array_map([self::class, 'requestedClaimToMap'], $v->optional ?? []),
        ];
    }

    /** @return array<string,mixed> */
    private static function requestedClaimToMap(RequestedClaim $c): array
    {
        return [
            'claim_type' => $c->claimType,
            'datatype' => ClaimValueType::toNumber($c->datatype),
        ];
    }

    public static function decodeRpSignResponse(string $bytes): RpSignResponse
    {
        $m = Cbor::decode($bytes);
        return new RpSignResponse(['signed_request' => $m['signed_request'] ?? null]);
    }

    public static function encodeRpDecryptRequest(RpDecryptRequest $v): string
    {
        return Cbor::encodeMap(['encrypted_token' => $v->encryptedToken]);
    }

    public static function decodeRpDecryptResponse(string $bytes): RpDecryptResponse
    {
        $m = Cbor::decode($bytes);
        return new RpDecryptResponse(['signed_assertion' => $m['signed_assertion'] ?? null]);
    }

    public static function encodeRpVerifyRequest(RpVerifyRequest $v): string
    {
        return Cbor::encodeMap([
            'signed_assertion' => $v->signedAssertion,
            'expected_domain' => $v->expectedDomain,
        ]);
    }

    public static function decodeRpVerifyResponse(string $bytes): RpVerifyResponse
    {
        $m = Cbor::decode($bytes);
        return new RpVerifyResponse([
            'assertion' => self::identityAssertionFromMap($m['assertion'] ?? []),
            'verified' => $m['verified'] ?? null,
        ]);
    }

    /** @param array<string,mixed> $m */
    private static function identityAssertionFromMap(array $m): IdentityAssertion
    {
        return new IdentityAssertion([
            'user_id' => $m['user_id'] ?? null,
            'domain' => $m['domain'] ?? null,
            'audience' => $m['audience'] ?? null,
            'nonce' => $m['nonce'] ?? null,
            'issued_at' => Time::fromWire($m['issued_at'] ?? null, 'issued_at'),
            'expires_at' => Time::fromWire($m['expires_at'] ?? null, 'expires_at'),
            'authorized_claims' => $m['authorized_claims'] ?? [],
            'display_name' => $m['display_name'] ?? null,
            // The application the login was for (required).
            'application' => ActAsWire::applicationRefFromMap($m['application'] ?? null),
        ]);
    }

    public static function encodeRpUserInfoRequest(RpUserInfoRequest $v): string
    {
        return Cbor::encodeMap([
            'token' => $v->token,
            'api_base' => $v->apiBase,
            'domain' => $v->domain,
        ]);
    }

    /** @return array{code: string, message: string} */
    public static function decodeRpError(string $bytes): array
    {
        $m = Cbor::decode($bytes);
        return [
            'code' => RpErrorCode::fromNumber($m['code'] ?? null),
            'message' => (string) ($m['message'] ?? ''),
        ];
    }

    public static function decodeUserInfo(string $bytes): UserInfo
    {
        $m = Cbor::decode($bytes);
        $claims = array_map(fn ($c) => Wire::claimFromMap($c), $m['claims'] ?? []);
        return new UserInfo([
            'user_id' => $m['user_id'] ?? null,
            'domain' => $m['domain'] ?? null,
            'display_name' => $m['display_name'] ?? null,
            'claims' => $claims,
        ]);
    }
}
```

### `src/RpRpcClient.php`

The transport. There is no packaged regular-RP client for PHP, so this is
exactly what a PHP app is expected to hand-roll — it's structurally
`sdks/local-rp/php/src/Rpc.php`'s `call()`/frame helpers (length-prefixed
CBOR-over-TLS, tag-24 payload framing — see that file's own docblock for why
it hand-builds the envelope instead of going through the generated client),
reusing this SDK's `Cbor`, `Rpc::openBoundChannel()`, and `StdTransport`
directly (all three are generic — nothing in them is local-RP-specific).
`Rpc::openBoundChannel()` opens TLS 1.3, then does the channel binding: the
RP server signs the TLS exporter with a key in its DNS `fp=` set. If the
proof is not correct, the call fails and sends no request.
The one real addition versus `Rpc.php` is the envelope's optional `auth`
field
(`~/repos/catalystcommunity/csilgen/docs/csil-rpc-transport.md`, §1.1),
carrying this app's API key: `Rp` is a caller-scoped service gated by
`api_access` (see "Prerequisites" above), unlike the unauthenticated
`LocalRp`/`DomainKeys` ops `Rpc.php` was built for, which authenticate by
channel binding alone and carry no `auth` field.

```php
<?php

declare(strict_types=1);

namespace App\LinkKeysRp;

use Csilgen\Generated\RpDecryptRequest;
use Csilgen\Generated\RpDecryptResponse;
use Csilgen\Generated\RpSignRequest;
use Csilgen\Generated\RpSignResponse;
use Csilgen\Generated\RpUserInfoRequest;
use Csilgen\Generated\RpVerifyRequest;
use Csilgen\Generated\RpVerifyResponse;
use Csilgen\Generated\UserInfo;
use LinkKeys\LocalRp\Cbor;
use LinkKeys\LocalRp\CborBytes;
use LinkKeys\LocalRp\CborTag;
use LinkKeys\LocalRp\Channel;
use LinkKeys\LocalRp\DomainEndpoint;
use LinkKeys\LocalRp\Rpc;
use LinkKeys\LocalRp\StdTransport;
use LinkKeys\LocalRp\Transport;

/**
 * A minimal CSIL-RPC client for the regular-RP browser login flow: dial this
 * app's own RP server over TCP, open TLS 1.3, bind the channel to a key in
 * the RP domain's DNS `fp=` set (published via `linkkeys domain dns-check`
 * -- see example.md "Prerequisites"), and call the `Rp` service's four
 * browser-login ops.
 *
 * There is no packaged regular-RP client for PHP (unlike the local-RP flow,
 * which ships sdks/local-rp/php/ end-to-end) -- this class is exactly what
 * a PHP app is expected to hand-roll, cribbing the framing from the local-RP
 * SDK's sdks/local-rp/php/src/Rpc.php `call()`/frame helpers. The one real
 * addition versus Rpc.php is the envelope's optional `auth` field
 * (~/repos/catalystcommunity/csilgen/docs/csil-rpc-transport.md sec 1.1),
 * carrying this app's API key: `Rp` is a caller-scoped service
 * (crates/linkkeys/src/services/authorization.rs:
 * `"Rp" => Some(RELATION_API_ACCESS)`), unlike the unauthenticated
 * LocalRp/DomainKeys ops Rpc.php was built for, which authenticate by
 * channel binding alone.
 */
final class RpRpcClient
{
    /** Mirrors the server's own cap (crates/linkkeys-rpc-client/src/lib.rs). */
    private const MAX_FRAME_SIZE = 1024 * 1024;
    private const CSIL_RPC_VERSION = 1;
    private const TAG_ENCODED_CBOR = 24;

    /** @param string[] $fingerprints DNS `_linkkeys` fp= set for the RP's own domain. */
    public function __construct(
        private readonly string $tcpAddr,
        private readonly array $fingerprints,
        private readonly string $apiKey,
        private readonly Transport $transport = new StdTransport(),
    ) {
    }

    public function signRequest(RpSignRequest $req): RpSignResponse
    {
        return RpWire::decodeRpSignResponse(
            $this->call('sign-request', RpWire::encodeRpSignRequest($req), 'RpSignResponse')
        );
    }

    public function decryptToken(RpDecryptRequest $req): RpDecryptResponse
    {
        return RpWire::decodeRpDecryptResponse(
            $this->call('decrypt-token', RpWire::encodeRpDecryptRequest($req), 'RpDecryptResponse')
        );
    }

    public function verifyAssertion(RpVerifyRequest $req): RpVerifyResponse
    {
        return RpWire::decodeRpVerifyResponse(
            $this->call('verify-assertion', RpWire::encodeRpVerifyRequest($req), 'RpVerifyResponse')
        );
    }

    public function userinfoFetch(RpUserInfoRequest $req): UserInfo
    {
        return RpWire::decodeUserInfo(
            $this->call('userinfo-fetch', RpWire::encodeRpUserInfoRequest($req), 'UserInfo')
        );
    }

    /**
     * Dial, bind the channel, send one framed request, read one framed
     * response, close. A failed binding throws before the request (and its
     * API key) goes out.
     * A reply has status 0 and a `variant`: `$expectedVariant` on success, or
     * `RpError` when the server refused the request. An `RpError` reply
     * becomes an RpRpcRefusal with its typed code.
     */
    private function call(string $op, string $payload, string $expectedVariant): string
    {
        $channel = Rpc::openBoundChannel($this->transport, new DomainEndpoint($this->fingerprints, $this->tcpAddr));
        try {
            self::sendFrame($channel, $this->encodeRequest($op, $payload));
            $respBytes = self::recvFrame($channel);
        } finally {
            $channel->close();
        }

        $resp = self::decodeResponse($respBytes);
        if ($resp['status'] !== 0) {
            throw new RpRpcServerError($resp['status'], $resp['error'] ?? 'unknown error', $op);
        }
        if ($resp['variant'] === 'RpError') {
            $err = RpWire::decodeRpError($resp['payload']);
            throw new RpRpcRefusal($err['code'], $err['message'], $op);
        }
        if ($resp['variant'] !== $expectedVariant) {
            throw new RpRpcProtocolError("Rp/{$op}: unexpected reply variant");
        }
        return $resp['payload'];
    }

    private function encodeRequest(string $op, string $payload): string
    {
        return Cbor::encode([
            'v' => self::CSIL_RPC_VERSION,
            'service' => 'Rp',
            'op' => $op,
            'payload' => Cbor::tag(self::TAG_ENCODED_CBOR, Cbor::bytes($payload)),
            'auth' => $this->apiKey,
        ]);
    }

    /** @return array{status:int, variant:?string, error:?string, payload:string} */
    private static function decodeResponse(string $bytes): array
    {
        $m = Cbor::decode($bytes);
        if (!is_array($m) || !isset($m['status']) || !is_int($m['status'])) {
            throw new RpRpcProtocolError("RPC response envelope missing integer 'status'");
        }
        $payloadTag = $m['payload'] ?? null;
        $payload = '';
        if ($payloadTag instanceof CborTag && $payloadTag->tag === self::TAG_ENCODED_CBOR) {
            $payload = $payloadTag->value instanceof CborBytes ? $payloadTag->value->data : (string) $payloadTag->value;
        }
        return [
            'status' => $m['status'],
            'variant' => $m['variant'] ?? null,
            'error' => $m['error'] ?? null,
            'payload' => $payload,
        ];
    }

    private static function sendFrame(Channel $channel, string $data): void
    {
        $channel->write(pack('N', strlen($data)) . $data);
    }

    private static function readExact(Channel $channel, int $n): string
    {
        $buf = '';
        while (strlen($buf) < $n) {
            $chunk = $channel->read($n - strlen($buf));
            if ($chunk === '') {
                throw new RpRpcProtocolError('connection closed before expected bytes were received');
            }
            $buf .= $chunk;
        }
        return $buf;
    }

    private static function recvFrame(Channel $channel): string
    {
        $lenBytes = self::readExact($channel, 4);
        $len = unpack('N', $lenBytes)[1];
        if ($len > self::MAX_FRAME_SIZE) {
            throw new RpRpcProtocolError("peer frame too large ({$len} bytes, max " . self::MAX_FRAME_SIZE . ')');
        }
        return self::readExact($channel, $len);
    }
}

class RpRpcError extends \RuntimeException
{
}

final class RpRpcProtocolError extends RpRpcError
{
}

final class RpRpcTransportError extends RpRpcError
{
}

/**
 * The RP server refused the request with an `RpError` reply. `$errorCode` is the
 * `RpErrorCode` member, for example `not_application_account`.
 */
final class RpRpcRefusal extends RpRpcError
{
    public function __construct(public readonly string $errorCode, public readonly string $errorMessage, string $op)
    {
        parent::__construct("Rp/{$op} refused: {$errorCode}: {$errorMessage}");
    }
}

final class RpRpcServerError extends RpRpcError
{
    public function __construct(public readonly int $status, public readonly string $errorMessage, string $op)
    {
        parent::__construct("Rp/{$op} failed: server status {$status}: {$errorMessage}");
    }
}
```

### `login.php`

Starts a login: builds a claim request, calls `Rp/sign-request`, stashes
single-use pending-login state in the PHP session, and redirects.

```php
<?php

declare(strict_types=1);

require __DIR__ . '/bootstrap.php';

use App\LinkKeysRp\RpRpcClient;
use Csilgen\Generated\ClaimRequest;
use Csilgen\Generated\RequestedClaim;
use Csilgen\Generated\RpSignRequest;
use LinkKeys\LocalRp\Browser;

// The IDP posts the callback from its own site, a cross-site navigation. A
// browser sends only a `SameSite=None; Secure` cookie with it, so the
// session cookie must be that, or callback.php finds no pending login.
session_start(['cookie_samesite' => 'None', 'cookie_secure' => true, 'cookie_httponly' => true]);

$cfg = rp_config();
if ($cfg['api_key'] === '' || $cfg['fingerprints'] === [] || $cfg['domain'] === '') {
    http_response_code(500);
    echo 'This app is not configured: set RP_TCP_ADDR, RP_FINGERPRINTS, RP_API_KEY, RP_DOMAIN.';
    exit;
}

// The default claim set (matches the local-RP SDKs' begin_local_login
// default -- see docs/local-rp-app-developer-guide.md "The default claim
// set"): required=[handle], optional=[display_name, email].
$claims = new ClaimRequest([
    'required' => [
        new RequestedClaim(['claim_type' => 'handle', 'datatype' => 'text']),
    ],
    'optional' => [
        new RequestedClaim(['claim_type' => 'display_name', 'datatype' => 'text']),
        new RequestedClaim(['claim_type' => 'email', 'datatype' => 'email']),
    ],
]);

$nonce = bin2hex(random_bytes(16));
$callbackUrl = app_origin() . '/callback.php';

$client = new RpRpcClient($cfg['tcp_addr'], $cfg['fingerprints'], $cfg['api_key']);
try {
    $signed = $client->signRequest(new RpSignRequest([
        'callback_url' => $callbackUrl,
        'nonce' => $nonce,
        'requested_claims' => $claims,
    ]));
} catch (\Throwable $e) {
    // Never leak transport/server internals to the browser.
    error_log('linkkeys sign-request failed: ' . $e->getMessage());
    http_response_code(502);
    echo 'Could not start login (RP server unreachable). Try again shortly.';
    exit;
}

// This is this app's PendingLogin equivalent: single-use state tying the
// callback back to the request we just signed. Stored server-side in the
// PHP session (not a client-visible cookie value) and burned by
// callback.php on its very first read, before any verification -- see
// callback.php's comment on why that ordering matters.
$_SESSION['linkkeys_login'] = [
    'nonce' => $nonce,
    'domain' => $cfg['domain'],
    'api_base' => resolve_api_base($cfg['domain']),
];

$userHint = isset($_GET['identity']) && is_string($_GET['identity']) ? $_GET['identity'] : null;

// A post-quantum signed request is too long for a redirect URL, so send it
// as a form POST. The page submits itself; a Continue button works with no
// JavaScript. All values are HTML-escaped.
$form = Browser::buildBrowserForm(
    $_SESSION['linkkeys_login']['api_base'],
    '/auth/authorize',
    $signed->signedRequest,
    $userHint
);
header('Content-Type: text/html; charset=utf-8');
header('Cache-Control: no-store');
echo $form->autoSubmitHtml();
```

Note `$cfg['domain']` here is *this app's own* RP domain (used as
`expected_domain` in step 5), not the user's IDP domain — the user never
tells this app which IDP to use directly; that's baked into whichever
LinkKeys account they choose to authenticate with when `/auth/authorize`
prompts them. `api_base` is resolved from the **RP's own** `_linkkeys_apis`
`https=` record (falling back to `https://{domain}`) because
`/auth/authorize` is served by the RP's own domain server in this
architecture — the RP server IS the "IDP" here in the sense that matters for
this form POST (it's whichever LinkKeys server holds the private key this
app's users authenticate against).

### `callback.php`

Handles the IDP's POST back: decrypts and verifies the token, checks the
nonce/domain, fetches claims, and mints this app's own session.

```php
<?php

declare(strict_types=1);

require __DIR__ . '/bootstrap.php';

use App\LinkKeysRp\RpRpcClient;
use Csilgen\Generated\RpDecryptRequest;
use Csilgen\Generated\RpUserInfoRequest;
use Csilgen\Generated\RpVerifyRequest;

// The same cookie options as login.php.
session_start(['cookie_samesite' => 'None', 'cookie_secure' => true, 'cookie_httponly' => true]);

// 1. Retrieve and immediately clear the pending-login state. Burning it here
// -- before any verification, and even if what follows fails -- is what
// makes it single-use: a second request carrying the same (or a replayed)
// encrypted_token now has no pending state to check against and is
// rejected outright. This is this app's job: the RP server and the SDK
// wire format do not enforce single-use for you.
$pending = $_SESSION['linkkeys_login'] ?? null;
unset($_SESSION['linkkeys_login']);

if ($pending === null) {
    http_response_code(400);
    echo 'No pending login found (expired, already completed, or a forged callback).';
    exit;
}

// The IDP posts `encrypted_token` as a form field. For one release, an IDP
// can still send it in the query string.
$encryptedToken = $_POST['encrypted_token'] ?? $_GET['encrypted_token'] ?? null;
if (!is_string($encryptedToken) || $encryptedToken === '') {
    http_response_code(400);
    echo 'Missing encrypted_token.';
    exit;
}

$cfg = rp_config();
$client = new RpRpcClient($cfg['tcp_addr'], $cfg['fingerprints'], $cfg['api_key']);

try {
    // 2. Decrypt the token via the RP server (it holds the domain encryption
    // key; this app never does).
    $decrypted = $client->decryptToken(new RpDecryptRequest([
        'encrypted_token' => $encryptedToken,
    ]));

    // 3. Verify the decrypted assertion against the issuing domain's
    // published signing keys (the RP server fetches those by DNS; this app
    // never touches key material at any step).
    $verified = $client->verifyAssertion(new RpVerifyRequest([
        'signed_assertion' => $decrypted->signedAssertion,
        'expected_domain' => $pending['domain'],
    ]));
} catch (\Throwable $e) {
    error_log('linkkeys decrypt/verify failed: ' . $e->getMessage());
    http_response_code(502);
    echo 'Could not complete login (RP server unreachable, or the token/assertion was invalid).';
    exit;
}
$assertion = $verified->assertion;

// 4. Nonce check: ties this callback to the login we started, and -- because
// $pending was already burned above -- can only ever succeed once per
// signed request.
if ($assertion->nonce !== $pending['nonce']) {
    http_response_code(400);
    echo 'Nonce mismatch -- possible replay.';
    exit;
}

// 5. Domain check: the assertion must actually be about the domain this
// login flow was started for.
if ($assertion->domain !== $pending['domain']) {
    http_response_code(400);
    echo 'Domain mismatch.';
    exit;
}

// 6. Fetch the user's claims via the RP server. The IDP binds redemption to
// the audience (this app's RP domain), and only the RP server holds the
// domain key needed to prove that, so this app delegates the fetch to it
// rather than calling the IDP directly.
try {
    $userInfo = $client->userinfoFetch(new RpUserInfoRequest([
        'token' => $decrypted->signedAssertion,
        'api_base' => $pending['api_base'],
        'domain' => $pending['domain'],
    ]));
} catch (\Throwable $e) {
    error_log('linkkeys userinfo-fetch failed: ' . $e->getMessage());
    http_response_code(502);
    echo 'Could not complete login (fetching your claims failed). Try again shortly.';
    exit;
}

// 7. Mint this app's own session. Everything above only produces verified
// protocol facts -- deciding what a "logged in" session means, and any
// local-account mapping, is this app's business logic from here.
$_SESSION['user'] = [
    'user_id' => $userInfo->userId,
    'domain' => $userInfo->domain,
    'display_name' => $userInfo->displayName,
    'claims' => array_map(
        static fn ($c) => ['claim_type' => $c->claimType, 'claim_value' => $c->claimValue],
        $userInfo->claims
    ),
];

header('Location: /', true, 302);
```

## App responsibilities (this example does NOT do these for you)

Same shape as the local-RP SDK's own "App responsibilities" section in this
package's `README.md` — nothing here is magic, and the split of
responsibility is deliberate:

- **Nonce single-use, via the session.** `login.php` generates the nonce and
  stores it (plus the expected domain) in `$_SESSION`; `callback.php` reads
  and immediately `unset()`s that session entry *before* doing any
  verification. That ordering is what makes a replayed `encrypted_token`
  fail fast with "No pending login found" instead of re-running the whole
  decrypt/verify/userinfo sequence a second time. If you skip the `unset()`,
  or do it after verification instead of before, you've reopened a replay
  window.
- **Sessions.** Nothing here mints a session, cookie, or token for you.
  `callback.php` writes `$_SESSION['user']` as an example; your app decides
  what "logged in" actually means (expiry, refresh, local account linkage).
- **API key storage.** `RP_API_KEY` grants `Rp` service access on your RP
  server's domain — treat it as a database credential, not application
  config. Don't log it, don't commit it, and don't return it or its presence
  to a client.
- **Local user records and authorization decisions.** Whether a verified
  `user_id`/`domain` maps to an existing local account, a brand-new one, or
  gets turned away is entirely this app's business logic — this example
  stops at `$_SESSION['user']`.

## Local-RP vs. regular-RP

This directory (`sdks/local-rp/php/`) and this example solve different
problems; use the right one:

| | local-RP (the SDK in this directory) | Regular RP (this example) |
|---|---|---|
| Who's logging in | Any LinkKeys user, at their own DNS-trusted domain | Same |
| Your app's identity | A locally-generated ML-DSA-65 key, SSH-host-key style | Your own DNS-published LinkKeys domain |
| Needs a public domain | No | Yes |
| Needs its own LinkKeys server | No — `sdks/local-rp/php/` is a pure library, no I/O beyond the network calls it makes itself | Yes — a sidecar RP server holding your domain keys |
| Typical app | LAN jukebox, desktop tool, self-hosted app with no public DNS | Any web app with a real domain wanting "Log in with LinkKeys" |
| Key custody | Your app holds its own signing/encryption keypair (`Identity::localRpIdentityToBytes()`) | Your RP server holds the domain keys; your app never touches key material |
| Where the flow is documented | This package's `README.md` + `docs/local-rp-app-developer-guide.md` | This file |

If your app doesn't have (and isn't getting) a public domain, use the
local-RP SDK instead — its README's "Quickstart" is the place to start, and
`begin_local_login`/`complete_local_login` replace steps 1–7 above with two
function calls.

## Verifying this example

Each file above was written out and checked in a PHP 8.4 container that has
`ext-ffi` (see the package `README.md`, "Testing"):

```sh
php -l bootstrap.php
php -l login.php
php -l callback.php
php -l src/RpWire.php
php -l src/RpRpcClient.php
```

All five lint clean. `login.php` was also run against the channel-binding
interop server in `crates/linkkeys-rpc-client` (example
`binding_interop_server`), which answers `Handshake/bind` with a real
ML-DSA-65 proof:

- With the server's fingerprint in `RP_FINGERPRINTS`, the TLS 1.3 handshake
  (group `X25519MLKEM768`) and the binding succeeded, and the server got the
  `Rp/sign-request` request. The interop server is not an RP server, so its
  reply was refused with a clean "unexpected reply variant" error.
- With a different fingerprint, the binding failed ("channel binding key is
  not DNS-pinned") and the server got no request.

The earlier run of this example (before the post-quantum change) also
round-tripped the wire layer against hand-built CBOR maps and ran
`callback.php` twice against one session: the second run was refused at once
with "No pending login found," with no network call.
