# Accepting regular (DNS-pinned) LinkKeys logins from Dart

This document is for a Dart app developer who wants to let users log in with
**any** LinkKeys identity provider on the internet — the normal, DNS-pinned
protocol flow ("Sign in with LinkKeys" for `alice@example.com`). That is
**not** what the `linkkeys_local_rp` package in this directory implements —
see "Local-RP vs regular-RP" near the end before you start copying code from
here.

Read this whole document before you connect anything to a real app.

## Architecture: your app never touches a private key

A regular LinkKeys login needs a relying-party (RP) server that holds a
LinkKeys **domain key** — it signs outbound auth requests and decrypts the
tokens that come back. Your Dart app is not supposed to hold that key
itself. Instead you run a second, small deployment: the same `linkkeys`
server binary as any identity provider, just configured in RP mode (no login
UI, no human user accounts, `rp.enabled: true`). Your app talks to *that*
server over the network, authenticated with a plain API key, and never sees
a private key. See `docs/DEPLOYING-RP.md` for the full deployment (Helm
chart, values, gateway TLS passthrough) — this document picks up once that
RP server is running and focuses on the Dart side.

```
 Browser              Your Dart App                                Your RP server            Identity Provider
    |                       |                                            |                          |
    |-- log in with ------->|                                            |                          |
    |   you@idp.example     |-- TLS 1.3, Handshake/bind, Rp/sign-request>|                          |
    |                       |<-- signed_request -------------------------|                          |
    |<-- auto-submit page --|                                            |                          |
    |-- POST idp /auth/authorize (signed_request) ------------------------------------------------->|
    |------------------------------------------- user authenticates at the IDP ------------------->|
    |<-------------------------------------------- auto-submit page: POST to your /callback --------|
    |-- POST /callback ---->|   (encrypted_token form field)             |                          |
    |                       |-- Rp/decrypt-token ----------------------->|                          |
    |                       |<-- signed_assertion -----------------------|                          |
    |                       |-- Rp/verify-assertion -------------------->|-- verifies vs IDP's ---->|
    |                       |<-- verified assertion ---------------------|    published keys        |
    |                       |-- Rp/userinfo-fetch ---------------------->|-- redeems claims ------->|
    |                       |<-- UserInfo -------------------------------|                          |
    |<-- session cookie ----|                                            |                          |
```

Your RP server is a full participant in the DNS-pinned trust model. It has
its own `_linkkeys` and `_linkkeys_apis` TXT records. Your app trusts the
connection to it because of the RP server's DNS-published key
fingerprints, not because of a certificate authority.

## TLS and channel binding

The SDK's `BoundConnection` makes the connection to the RP server. It does
these steps:

1. It opens a TCP connection to `RP_TCP_ADDR`.
2. It does a TLS 1.3 handshake through the system OpenSSL (3.5 or later).
   The key exchange groups are `X25519MLKEM768`, then `X25519`. TLS 1.2 is
   refused. The SDK accepts any server certificate, but OpenSSL verifies
   the handshake signature of that certificate.
3. It exports 32 bytes of keying material from the session (label
   `EXPORTER-linkkeys-binding`, no context).
4. It sends `Handshake/bind` as the first frame. The RP server replies
   with a proof: an ML-DSA-65 signature over the CBOR array
   `["linkkeys-tls-binding-v1alpha", domain, 1, bstr(exporter)]`.
5. It verifies the proof: the role is server (1), the SHA-256 fingerprint
   of the proof key is in `RP_FINGERPRINTS`, and the signature is correct
   for this session's exporter. A proof from another session (a relayed
   connection) does not verify.
6. If a step fails, the SDK closes the connection. It sends no request.
   The error is an `SdkException` of kind `channelBinding` or `tls`.

The API key goes out only after step 5. Thus a server that does not hold
an RP domain key cannot get the API key.

`dart:io`'s own TLS stack (BoringSSL) cannot do steps 2 and 3, so the SDK
uses OpenSSL through `dart:ffi`. The host must have OpenSSL 3.5 or later
(`libssl.so.3`/`.so.4` and `libcrypto`). Set `LINKKEYS_LIBSSL` and
`LINKKEYS_LIBCRYPTO` to use libraries at other paths.

## Prerequisites

1. **Deploy your RP server.** Follow `docs/DEPLOYING-RP.md` end to end
   (Helm chart with `rp.enabled: true`, `linkkeys domain init` inside the
   pod, and publish the `_linkkeys`/`_linkkeys_apis` DNS TXT records
   `linkkeys domain dns-check` prints).

2. **Create a service account (API key) for your app and grant it
   `api_access`.** Every `Rp` CSIL-RPC operation (`sign-request`,
   `decrypt-token`, `verify-assertion`, `userinfo-fetch`) requires the
   caller's key to hold the dedicated `api_access` relation on the RP's
   domain (SEC-06) — a bare valid API key is **not** enough, and nothing
   provisions this automatically. One command does both:

   ```sh
   kubectl exec -n <rp-namespace> deploy/<rp-deployment> -- \
     linkkeys user create my-webapp "My Web Application" --api-key --relation api_access
   # Save the printed API key -- it is shown exactly once.
   ```

   If you already minted a key without `--relation`, grant it separately
   (DB-direct, idempotent):

   ```sh
   kubectl exec -n <rp-namespace> deploy/<rp-deployment> -- \
     linkkeys relation grant-local my-webapp api_access
   ```

   This repo's own cluster wrappers do the same two things:
   `./deploy/live.sh api-key <user> <relation...>` and
   `./deploy/live.sh grant <user> <relation>`.

3. **Know your RP server's fingerprints.** `linkkeys domain dns-check` on
   the RP prints the `fp=` values. Put them in `RP_FINGERPRINTS`
   (comma-separated). When the RP server rotates its keys, update this
   value. An app can also read the values from DNS at start-up with the
   SDK's `discoverDomainEndpoint`.

4. **Install OpenSSL 3.5 or later** on the host of the app.

## The login flow, wire-level

Everything below is TCP CSIL-RPC (`csil/linkkeys.csil`'s `Rp` service, sent
on a `BoundConnection`). The old `POST /v1alpha/*.json` HTTP routes were removed when
S2S moved to TCP. The HTTPS carrier `POST /csil/v1/rpc` also completes
`verify-assertion`/`userinfo-fetch` now; see `docs/DEPLOYING-RP.md`'s "Web App
Integration":

```
service Rp {
    sign-request:      RpSignRequest      -> RpSignResponse / RpError,
    decrypt-token:      RpDecryptRequest   -> RpDecryptResponse / RpError,
    verify-assertion:   RpVerifyRequest    -> RpVerifyResponse / RpError,
    userinfo-fetch:     RpUserInfoRequest  -> UserInfo / RpError,
    issue-attestation:  RpIssueAttestationRequest -> RpIssueAttestationResponse
}
```

The first four operations have two reply arms. The response envelope has
status 0 and a `variant` field. The `variant` is the name of the success
type (for example `RpSignResponse`), or `RpError`. An `RpError` payload is
`{code: RpErrorCode, message: text}`. The client must examine `variant` and
must show an `RpError` as an error.

Wire types in these messages:

- A `timestamp` field is CBOR tag 0 around RFC 3339 text in UTC
  (`c0 74 "2026-01-01T00:00:00Z"`).
- A closed vocabulary (`ClaimValueType`, `RpErrorCode`, ...) is a CBOR
  unsigned integer. For `ClaimValueType`: text=1, url=2, email=3, bool=4,
  int=5, float=6, decimal=7, date=8, timestamp=9, opaque=10. For
  `RpErrorCode`: not_application_account=1, application_mismatch=2,
  application_user_limit=3, bad_request=4, upstream_failed=5, internal=6.

1. **`Rp/sign-request`** `{callback_url, nonce, ?requested_claims}` →
   `{signed_request}`. Your app mints a fresh single-use `nonce` before ever
   sending the browser to the IDP. The request has no `application_id`. The RP
   server names the application from the API-key account that calls it,
   so this account must be an application account.
2. **Send the browser** to `https://<API base of the user's domain>/auth/authorize`
   with a form POST. The fields are `signed_request` and the optional
   `username`. A signed request with an ML-DSA-65 signature is 5 KB to
   13 KB, which is too long for a URL in some browsers and proxies. The
   SDK's `buildBrowserForm` makes the form, and `renderAutoSubmitPage`
   makes an HTML page that submits it. The page has a "Continue" button
   for browsers without scripts. `GET /auth/authorize` still works for
   short requests.
3. The identity provider authenticates the user. Then it sends the browser
   to your `callback_url` with a form POST that has one field,
   `encrypted_token`. IDPs of the previous release use a GET with
   `?encrypted_token=<...>`. The SDK's `readCallbackRequest` reads both.
4. **`Rp/decrypt-token`** `{encrypted_token}` → `{signed_assertion}`. Only
   your RP server (holder of your domain's private key) can do this.
5. **`Rp/verify-assertion`** `{signed_assertion, expected_domain}` →
   `{assertion, verified}`. The `assertion` includes `application`
   (`{subject_user_id, subject_domain, application_id}`), the application
   that the login is for. **Check `verified` explicitly** — a call that
   doesn't throw only means the round trip succeeded, not that the assertion
   is trustworthy. Nonce single-use is your app's job, not the server's.
6. **`Rp/userinfo-fetch`** (optional) `{token, api_base, domain}` → claims.
   `token` here is the `signed_assertion` string from step 4 (per the CSIL
   doc comment: "URL-param-encoded SignedIdentityAssertion (the
   decrypt-token result)") — not the original `encrypted_token` from the
   callback.

## API-key envelope auth, and the carrier

All five `Rp` operations are authenticated the same way: the API key rides
the CSIL-RPC envelope's `auth` field as a **raw key with no `Bearer `
prefix** (that convention belongs to the separate, browser-facing HTTP
surfaces) — `crates/linkkeys/src/tcp/mod.rs`'s `authenticate_tcp_request`
reads exactly `envelope.auth`. There is no client certificate on this leg;
your app presents no domain key of its own (the RP server holds one), which
is why API-key auth is used instead of mutual TLS.

This example uses the `Rp` service over TCP CSIL-RPC. The old
`POST /v1alpha/*.json` HTTP routes were removed when server-to-server traffic
moved to TCP. The HTTPS carrier `POST /csil/v1/rpc` also completes
`verify-assertion` and `userinfo-fetch` now. It gives them the same outbound
context as TCP, and it uses the same raw API key in the envelope `auth`
field. An application that cannot use the TCP path can use that carrier to
reach its own RP server. The RP server still
uses TCP to reach other domains. `docs/DEPLOYING-RP.md`'s "Web App
Integration" section describes both carriers.

## Why there's no packaged Dart client, and what this reuses

There is no packaged regular-RP client for Dart — the `linkkeys_local_rp`
package in this directory implements the *different* DNS-less local-RP
mode. What follows hand-builds a small RP client, reusing what this SDK's
public barrel (`lib/linkkeys_local_rp.dart`) actually exports, and inlining
only what it doesn't:

**Reused from the SDK's public API (not specific to local-RP mode):**

- **`BoundConnection`, `DomainEndpoint`, `RpcReply`**
  (`lib/src/rpc/rpc_client.dart`) -- the TLS 1.3 connection with channel
  binding (see "TLS and channel binding"). `BoundConnection.send` puts the
  API key in the envelope `auth` field and returns the reply `variant`.
- **`Transport` / `StdTransport`** -- the TCP dial seam.
- **`DnsResolver` / `SystemDnsResolver`** and `linkkeysApisDnsName`,
  `parseLinkKeysApisTxt`, `isValidFingerprint` -- to find the API base of
  the user's domain and to check `RP_FINGERPRINTS` at start-up.
- **`buildBrowserForm`, `renderAutoSubmitPage`, `browserRouteAuthorize`**
  -- the form POST to `/auth/authorize`.
- **`readCallbackRequest`** -- reads `encrypted_token` from the callback
  POST (or the GET of the previous release).
- **`Claim` / `ClaimSignature`** -- `UserInfo.claims` decodes into these
  types.

**Not exported, so written here:**

- **A CBOR codec** (`cbor_lite.dart`). The SDK's codec in
  `lib/src/wire/cbor.dart` is not public. `cbor_lite.dart` has only what
  the `Rp` shapes need.
- **The `Rp` request and response shapes** (`RpSignRequest`,
  `IdentityAssertion`, `UserInfo`, and others). They are specific to the
  regular-RP flow. `rp_client.dart` writes them from `csil/linkkeys.csil`.

## The code

Everything below was `dart analyze`-checked and `dart compile exe`-compiled
as a real package (path-dependent on a local checkout of this SDK) — see
"What was verified" at the end.

### `pubspec.yaml`

```yaml
name: regular_rp_example
description: Example Dart web app accepting regular (DNS-pinned) LinkKeys logins via an RP server.
publish_to: none
version: 0.0.1

environment:
  sdk: ^3.7.0

dependencies:
  # This SDK is publish_to: none (see sdks/local-rp/dart/pubspec.yaml) --
  # it is not on pub.dev. A real external app depends on it via git:
  #
  #   linkkeys_local_rp:
  #     git:
  #       url: https://github.com/catalystcommunity/linkkeys.git
  #       path: sdks/local-rp/dart
  #       ref: main
  #
  # This doc's own compile verification instead used a `path:` dependency
  # against a local checkout -- delete this comment and use the `git:` form
  # above in a real app.
  linkkeys_local_rp:
    path: /path/to/local/checkout/sdks/local-rp/dart

dev_dependencies:
  lints: ^5.0.0
```

### `lib/cbor_lite.dart` — the hand-written CBOR codec

```dart
// A minimal canonical CBOR (RFC 8949) encoder/decoder for exactly the
// `Rp` CSIL-RPC service's request/response shapes.
//
// linkkeys_local_rp's own `lib/src/wire/cbor.dart` is NOT part of this
// package's public API (the barrel `linkkeys_local_rp.dart` does not export
// it), so this app cannot import it -- and per AGENTS.md/this SDK's own
// precedent, hand-writing the small subset of CBOR a client needs is the
// established pattern here rather than reaching into `lib/src/` internals
// or taking on a full third-party CBOR package for ~10 field types. This
// mirrors the *shape* of `wire/cbor.dart` (definite-length-only, canonical
// map key ordering, tag 24 for the CSIL-RPC envelope's inner payload) but is
// independently written for this app.
//
// Supported subset: unsigned/negative integers, byte strings, UTF-8 text
// strings, booleans, null, definite-length arrays and maps (text-string keys
// only, RFC 8949 4.2.1 canonical key ordering on encode), tag 24
// ("encoded CBOR data item", used only for the RPC envelope's `payload`
// field), and tag 0 (a CSIL `timestamp`: RFC 3339 text in UTC, decoded to a
// UTC `DateTime`). Indefinite-length items are not supported -- the CSIL-RPC
// transport and this protocol never emit them.
library;

import 'dart:convert';
import 'dart:typed_data';

/// Wraps the bytes of a nested CBOR-encoded item, i.e. CBOR tag 24. Used
/// only for the RPC envelope's `payload` field, whose value is itself the
/// CBOR encoding of a request/response struct.
class CborTag24 {
  final Uint8List bytes;
  const CborTag24(this.bytes);
}

/// Encode [value] as canonical CBOR. Accepted Dart types: `null`, `bool`,
/// `int`, `String` (-> CBOR text), `Uint8List` (-> CBOR byte string),
/// `List<Object?>` (-> CBOR array, non-`Uint8List` only), `Map<String,
/// Object?>` (-> CBOR map, keys sorted by their own encoded bytes), and
/// [CborTag24].
Uint8List cborEncode(Object? value) {
  final out = BytesBuilder(copy: false);
  _writeValue(value, out);
  return out.toBytes();
}

void _writeHead(BytesBuilder out, int major, int arg) {
  final mt = (major & 0x7) << 5;
  if (arg < 24) {
    out.addByte(mt | arg);
  } else if (arg <= 0xff) {
    out.addByte(mt | 24);
    out.addByte(arg);
  } else if (arg <= 0xffff) {
    out.addByte(mt | 25);
    out.addByte((arg >> 8) & 0xff);
    out.addByte(arg & 0xff);
  } else {
    out.addByte(mt | 26);
    out.addByte((arg >> 24) & 0xff);
    out.addByte((arg >> 16) & 0xff);
    out.addByte((arg >> 8) & 0xff);
    out.addByte(arg & 0xff);
  }
}

int _compareBytes(Uint8List a, Uint8List b) {
  final n = a.length < b.length ? a.length : b.length;
  for (var i = 0; i < n; i++) {
    final diff = a[i] - b[i];
    if (diff != 0) return diff;
  }
  return a.length - b.length;
}

void _writeValue(Object? value, BytesBuilder out) {
  switch (value) {
    case null:
      out.addByte(0xf6);
    case bool b:
      out.addByte(b ? 0xf5 : 0xf4);
    case CborTag24 t:
      _writeHead(out, 6, 24);
      _writeValue(t.bytes, out);
    case Uint8List bytes:
      _writeHead(out, 2, bytes.length);
      out.add(bytes);
    case int i:
      if (i >= 0) {
        _writeHead(out, 0, i);
      } else {
        _writeHead(out, 1, -1 - i);
      }
    case String s:
      final utf8Bytes = utf8.encode(s);
      _writeHead(out, 3, utf8Bytes.length);
      out.add(utf8Bytes);
    case List<Object?> list:
      _writeHead(out, 4, list.length);
      for (final item in list) {
        _writeValue(item, out);
      }
    case Map<String, Object?> map:
      final keys = map.keys.toList();
      final encodedKeys = <String, Uint8List>{
        for (final k in keys) k: cborEncode(k),
      };
      keys.sort((a, b) => _compareBytes(encodedKeys[a]!, encodedKeys[b]!));
      _writeHead(out, 5, keys.length);
      for (final k in keys) {
        out.add(encodedKeys[k]!);
        _writeValue(map[k], out);
      }
    default:
      throw ArgumentError('cannot CBOR-encode ${value.runtimeType}');
  }
}

/// Thrown when [cborDecode] or one of the `cborRequire*` accessors below
/// hits malformed or unexpected-shape input.
class CborLiteDecodeException implements Exception {
  final String message;
  CborLiteDecodeException(this.message);

  @override
  String toString() => 'CborLiteDecodeException: $message';
}

/// Decode a single top-level CBOR data item. Returns `null`, `bool`, `int`,
/// `String`, `Uint8List`, `List<Object?>`, `Map<String, Object?>`,
/// [CborTag24] (for a tag-24-wrapped byte string), or a UTC `DateTime` (for
/// a tag-0 timestamp). Trailing bytes after the
/// item are rejected -- every wire message this app decodes is exactly one
/// CBOR item.
Object? cborDecode(Uint8List data) {
  final r = _Reader(data);
  final v = r.readValue();
  if (r.pos != data.length) {
    throw CborLiteDecodeException(
        'trailing bytes after CBOR item: ${data.length - r.pos} byte(s)');
  }
  return v;
}

class _Reader {
  final Uint8List data;
  int pos = 0;
  _Reader(this.data);

  int _byte() {
    if (pos >= data.length) {
      throw CborLiteDecodeException('unexpected end of CBOR input');
    }
    return data[pos++];
  }

  Uint8List _take(int n) {
    if (pos + n > data.length) {
      throw CborLiteDecodeException('unexpected end of CBOR input');
    }
    final out = Uint8List.sublistView(data, pos, pos + n);
    pos += n;
    return out;
  }

  int _arg(int ai) {
    if (ai < 24) return ai;
    switch (ai) {
      case 24:
        return _byte();
      case 25:
        return (_byte() << 8) | _byte();
      case 26:
        var v = 0;
        for (var i = 0; i < 4; i++) {
          v = (v << 8) | _byte();
        }
        return v;
      default:
        throw CborLiteDecodeException(
            'unsupported CBOR additional info $ai (indefinite lengths are not supported)');
    }
  }

  Object? readValue() {
    final head = _byte();
    final major = head >> 5;
    final ai = head & 0x1f;
    switch (major) {
      case 0:
        return _arg(ai);
      case 1:
        return -1 - _arg(ai);
      case 2:
        return _take(_arg(ai));
      case 3:
        return utf8.decode(_take(_arg(ai)));
      case 4:
        final n = _arg(ai);
        return <Object?>[for (var i = 0; i < n; i++) readValue()];
      case 5:
        final n = _arg(ai);
        final out = <String, Object?>{};
        for (var i = 0; i < n; i++) {
          final k = readValue();
          final v = readValue();
          if (k is! String) {
            throw CborLiteDecodeException('map key is not a CBOR text string');
          }
          out[k] = v;
        }
        return out;
      case 6:
        final tag = _arg(ai);
        final inner = readValue();
        if (tag == 24) {
          if (inner is! Uint8List) {
            throw CborLiteDecodeException(
                'tag 24 payload is not a byte string');
          }
          return CborTag24(inner);
        }
        if (tag == 0) {
          // CSIL `timestamp`: RFC 3339 text with an explicit offset.
          if (inner is! String ||
              !RegExp(r'([Zz]|[+-]\d{2}:\d{2})$').hasMatch(inner)) {
            throw CborLiteDecodeException('tag 0 is not RFC 3339 text');
          }
          final t = DateTime.tryParse(inner);
          if (t == null) {
            throw CborLiteDecodeException('tag 0 is not RFC 3339 text');
          }
          return t.toUtc();
        }
        throw CborLiteDecodeException('unsupported CBOR tag $tag');
      case 7:
        if (ai == 20) return false;
        if (ai == 21) return true;
        if (ai == 22) return null;
        throw CborLiteDecodeException('unsupported CBOR simple value ai=$ai');
      default:
        throw CborLiteDecodeException('unsupported CBOR major type $major');
    }
  }
}

// -----------------------------------------------------------------
// Small typed accessors over a decoded `Map<String, Object?>`, mirroring
// the shape of linkkeys_local_rp's own (unexported) `Cbor.require*`
// helpers closely enough to keep the call sites in rp_client.dart readable.
// -----------------------------------------------------------------

Object? cborMapGet(Object? map, String key) {
  if (map is! Map<String, Object?>) return null;
  return map[key];
}

Object? cborRequire(Object? map, String key) {
  final v = cborMapGet(map, key);
  if (v == null) {
    throw CborLiteDecodeException("missing required field '$key'");
  }
  return v;
}

String cborAsText(Object? v) {
  if (v is String) return v;
  throw CborLiteDecodeException('expected a CBOR text string, got $v');
}

int cborAsInt(Object? v) {
  if (v is int) return v;
  throw CborLiteDecodeException('expected a CBOR integer, got $v');
}

/// A CSIL `timestamp` (tag 0). Text without the tag is refused.
DateTime cborAsTime(Object? v) {
  if (v is DateTime) return v;
  throw CborLiteDecodeException('expected a CBOR tag 0 timestamp, got $v');
}

bool cborAsBool(Object? v) {
  if (v is bool) return v;
  throw CborLiteDecodeException('expected a CBOR bool, got $v');
}

Uint8List cborAsBytes(Object? v) {
  if (v is Uint8List) return v;
  throw CborLiteDecodeException('expected a CBOR byte string, got $v');
}

List<Object?> cborAsArray(Object? v) {
  if (v is List<Object?>) return v;
  throw CborLiteDecodeException('expected a CBOR array, got $v');
}

Map<String, Object?> cborAsMap(Object? v) {
  if (v is Map<String, Object?>) return v;
  throw CborLiteDecodeException('expected a CBOR map, got $v');
}

String cborRequireText(Object? map, String key) =>
    cborAsText(cborRequire(map, key));

bool cborRequireBool(Object? map, String key) =>
    cborAsBool(cborRequire(map, key));

Map<String, Object?> cborRequireMap(Object? map, String key) =>
    cborAsMap(cborRequire(map, key));

List<Object?> cborRequireArray(Object? map, String key) =>
    cborAsArray(cborRequire(map, key));

String? cborOptText(Object? map, String key) {
  final v = cborMapGet(map, key);
  return v == null ? null : cborAsText(v);
}

int cborRequireInt(Object? map, String key) => cborAsInt(cborRequire(map, key));

DateTime cborRequireTime(Object? map, String key) =>
    cborAsTime(cborRequire(map, key));

DateTime? cborOptTime(Object? map, String key) {
  final v = cborMapGet(map, key);
  return v == null ? null : cborAsTime(v);
}
```

### `lib/rp_client.dart` — the RP-call glue

```dart
// A minimal regular-RP client: talks the `Rp` CSIL-RPC service on this
// app's own RP server, authenticated with an API key (envelope `auth`
// field, raw key, no "Bearer " prefix). NOT part of linkkeys_local_rp --
// that package implements the different, DNS-less local-RP mode.
//
// The connection is the SDK's `BoundConnection`: TLS 1.3 (key exchange
// X25519MLKEM768, then X25519) through OpenSSL 3.5 or later, then a
// `Handshake/bind` exchange. The RP server signs the TLS exporter of this
// session with a key from its DNS `fp=` set. The SDK sends no request until
// that proof verifies. The TLS certificate itself is not checked against a
// CA; the channel binding is the trust check.
//
// This file hand-writes the `Rp` request and response shapes (with
// `cbor_lite.dart`). The SDK does not export them.
library;

import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:linkkeys_local_rp/linkkeys_local_rp.dart';

import 'cbor_lite.dart';

/// Raised for both transport-level failures and non-OK CSIL-RPC statuses.
class RpCallError implements Exception {
  final String message;
  RpCallError(this.message);

  @override
  String toString() => 'RpCallError: $message';
}

/// The `RpError` reply arm of an `Rp` operation. [code] is the CSIL
/// `RpErrorCode` number (not_application_account=1, application_mismatch=2,
/// application_user_limit=3, bad_request=4, upstream_failed=5, internal=6).
class RpErrorReply implements Exception {
  final int code;
  final String message;
  RpErrorReply(this.code, this.message);

  @override
  String toString() => 'RpErrorReply($code): $message';
}

/// This app's connection to its own RP server (see `docs/DEPLOYING-RP.md`).
class RpConfig {
  /// `host:port` of the RP server's TCP CSIL-RPC port.
  final String tcpAddr;

  /// The RP server's DNS `fp=` set (`linkkeys domain dns-check` on the RP).
  /// The SDK accepts the server only when its channel-binding proof is
  /// signed by a key with one of these fingerprints.
  final List<String> fingerprints;

  final String apiKey;

  /// This app's own RP domain. Informational only in this client (used for
  /// logging/diagnostics), never sent on the wire -- the API key is the
  /// authentication credential.
  final String domain;

  RpConfig({
    required this.tcpAddr,
    required this.fingerprints,
    required this.apiKey,
    required this.domain,
  }) {
    if (fingerprints.isEmpty) {
      throw ArgumentError('RpConfig.fingerprints must not be empty');
    }
    for (final fp in fingerprints) {
      if (!isValidFingerprint(fp)) {
        throw ArgumentError(
            'RpConfig.fingerprints: not a valid fingerprint: $fp');
      }
    }
  }

  factory RpConfig.fromEnv() {
    final tcpAddr = Platform.environment['RP_TCP_ADDR'];
    final fpList = Platform.environment['RP_FINGERPRINTS'];
    final apiKey = Platform.environment['RP_API_KEY'];
    final domain = Platform.environment['RP_DOMAIN'];
    if (tcpAddr == null || fpList == null || apiKey == null || domain == null) {
      throw StateError(
          'RP_TCP_ADDR, RP_FINGERPRINTS, RP_API_KEY, and RP_DOMAIN must all be set');
    }
    final fingerprints = fpList
        .split(',')
        .map((s) => s.trim())
        .where((s) => s.isNotEmpty)
        .toList();
    return RpConfig(
        tcpAddr: tcpAddr,
        fingerprints: fingerprints,
        apiKey: apiKey,
        domain: domain);
  }
}

/// Make one API-key-authenticated `Rp/<op>` call on a new channel-bound
/// connection. [transport] is the SDK's [Transport] seam (usually
/// [StdTransport]).
///
/// [okVariant] is the name of the success reply type (for example
/// `RpSignResponse`). A reply with variant `RpError` throws [RpErrorReply].
/// A reply with a different variant throws [RpCallError].
Future<Uint8List> rpCall(Transport transport, RpConfig rp, String op,
    Uint8List payload, String okVariant) async {
  final BoundConnection conn;
  try {
    conn = await BoundConnection.open(
        transport, DomainEndpoint(rp.fingerprints, rp.tcpAddr));
  } on SdkException catch (e) {
    // A channel-binding failure is SdkExceptionKind.channelBinding. The SDK
    // closed the connection and sent no request.
    throw RpCallError('Rp/$op: ${e.kind.name}: ${e.message}');
  }
  try {
    final RpcReply resp;
    try {
      resp = await conn.send('Rp', op, payload, auth: rp.apiKey);
    } on SdkException catch (e) {
      throw RpCallError('Rp/$op: ${e.kind.name}: ${e.message}');
    }
    if (resp.status != 0) {
      final detail = resp.error == null ? '' : ': ${resp.error}';
      throw RpCallError('Rp/$op: server status ${resp.status}$detail');
    }
    if (resp.variant == 'RpError') {
      final err = cborDecode(resp.payload);
      throw RpErrorReply(
          cborRequireInt(err, 'code'), cborRequireText(err, 'message'));
    }
    if (resp.variant != okVariant) {
      throw RpCallError(
          'Rp/$op: unexpected reply variant ${resp.variant}, want $okVariant');
    }
    return resp.payload;
  } finally {
    await conn.close();
  }
}

// -----------------------------------------------------------------
// `Rp` service request/response shapes (csil/linkkeys.csil) -- hand-written
// for the same reason as the envelope codec above.
// -----------------------------------------------------------------

/// `csil/linkkeys.csil`'s `ClaimValueType` numbers (the ones this example
/// uses). On the wire, `datatype` is the number.
const int claimValueTypeText = 1;
const int claimValueTypeEmail = 3;

Map<String, Object?> _requestedClaim(String claimType, int datatype) =>
    {'claim_type': claimType, 'datatype': datatype};

/// Adjust to whatever claims your app actually needs. Matches the shape of
/// `csil/linkkeys.csil`'s `ClaimRequest`/`RequestedClaim`.
Map<String, Object?> defaultClaimRequest() => {
      'required': [_requestedClaim('display_name', claimValueTypeText)],
      'optional': [_requestedClaim('email', claimValueTypeEmail)],
    };

/// Step 1: sign an auth request addressed to the user's chosen LinkKeys
/// domain, naming this app's callback URL and a fresh single-use nonce.
Future<String> signRequest(
  Transport transport,
  RpConfig rp, {
  required String callbackUrl,
  required String nonce,
  Map<String, Object?>? requestedClaims,
}) async {
  final payload = cborEncode(<String, Object?>{
    'callback_url': callbackUrl,
    'nonce': nonce,
    'requested_claims': requestedClaims ?? defaultClaimRequest(),
  });
  final respBytes =
      await rpCall(transport, rp, 'sign-request', payload, 'RpSignResponse');
  return cborRequireText(cborDecode(respBytes), 'signed_request');
}

/// Step 4: exchange the callback's `encrypted_token` for the signed
/// identity assertion inside it. Only the RP server (holder of this app's
/// domain private key) can do this.
Future<String> decryptToken(
    Transport transport, RpConfig rp, String encryptedToken) async {
  final payload =
      cborEncode(<String, Object?>{'encrypted_token': encryptedToken});
  final respBytes = await rpCall(
      transport, rp, 'decrypt-token', payload, 'RpDecryptResponse');
  return cborRequireText(cborDecode(respBytes), 'signed_assertion');
}

/// `csil/linkkeys.csil`'s `ApplicationRef`: the application that a login
/// is for.
class AssertionApplication {
  final String subjectUserId;
  final String subjectDomain;
  final String applicationId;

  const AssertionApplication({
    required this.subjectUserId,
    required this.subjectDomain,
    required this.applicationId,
  });

  static AssertionApplication _fromCbor(Object? v) => AssertionApplication(
        subjectUserId: cborRequireText(v, 'subject_user_id'),
        subjectDomain: cborRequireText(v, 'subject_domain'),
        applicationId: cborRequireText(v, 'application_id'),
      );
}

/// `csil/linkkeys.csil`'s `IdentityAssertion`.
class IdentityAssertion {
  final String userId;
  final String domain;
  final String audience;
  final String nonce;
  final DateTime issuedAt;
  final DateTime expiresAt;
  final List<String> authorizedClaims;
  final String? displayName;
  final AssertionApplication application;

  const IdentityAssertion({
    required this.userId,
    required this.domain,
    required this.audience,
    required this.nonce,
    required this.issuedAt,
    required this.expiresAt,
    required this.authorizedClaims,
    this.displayName,
    required this.application,
  });

  static IdentityAssertion _fromCbor(Object? v) {
    final claims = cborRequireArray(v, 'authorized_claims');
    return IdentityAssertion(
      userId: cborRequireText(v, 'user_id'),
      domain: cborRequireText(v, 'domain'),
      audience: cborRequireText(v, 'audience'),
      nonce: cborRequireText(v, 'nonce'),
      issuedAt: cborRequireTime(v, 'issued_at'),
      expiresAt: cborRequireTime(v, 'expires_at'),
      authorizedClaims: [for (final c in claims) cborAsText(c)],
      displayName: cborOptText(v, 'display_name'),
      application:
          AssertionApplication._fromCbor(cborRequireMap(v, 'application')),
    );
  }
}

class VerifyResult {
  final IdentityAssertion assertion;
  final bool verified;
  const VerifyResult(this.assertion, this.verified);
}

/// Step 5: verify the decrypted assertion against the issuing domain's
/// published keys. Callers MUST check [VerifyResult.verified] -- a call
/// that doesn't throw only means the round trip succeeded, not that the
/// assertion is trustworthy.
Future<VerifyResult> verifyAssertion(
  Transport transport,
  RpConfig rp, {
  required String signedAssertion,
  required String expectedDomain,
}) async {
  final payload = cborEncode(<String, Object?>{
    'signed_assertion': signedAssertion,
    'expected_domain': expectedDomain,
  });
  final respBytes = await rpCall(
      transport, rp, 'verify-assertion', payload, 'RpVerifyResponse');
  final resp = cborDecode(respBytes);
  return VerifyResult(
    IdentityAssertion._fromCbor(cborRequireMap(resp, 'assertion')),
    cborRequireBool(resp, 'verified'),
  );
}

Claim _decodeClaim(Object? v) {
  final sigs = cborRequireArray(v, 'signatures');
  return Claim(
    claimId: cborRequireText(v, 'claim_id'),
    userId: cborRequireText(v, 'user_id'),
    claimType: cborRequireText(v, 'claim_type'),
    claimValue: cborAsBytes(cborRequire(v, 'claim_value')),
    signatures: [for (final s in sigs) _decodeClaimSignature(s)],
    attestedAt: cborRequireTime(v, 'attested_at'),
    createdAt: cborRequireTime(v, 'created_at'),
    expiresAt: cborOptTime(v, 'expires_at'),
    revokedAt: cborOptTime(v, 'revoked_at'),
  );
}

ClaimSignature _decodeClaimSignature(Object? v) => ClaimSignature(
      domain: cborRequireText(v, 'domain'),
      signedByKeyId: cborRequireText(v, 'signed_by_key_id'),
      signature: cborAsBytes(cborRequire(v, 'signature')),
    );

/// `csil/linkkeys.csil`'s `UserInfo`. [claims] reuses linkkeys_local_rp's
/// own exported `Claim`/`ClaimSignature` types (`wire/types.dart`, exported
/// by the barrel) -- these ARE part of the SDK's public API, unlike the
/// `Rp`-specific shapes above.
class UserInfo {
  final String userId;
  final String domain;
  final String displayName;
  final List<Claim> claims;

  const UserInfo({
    required this.userId,
    required this.domain,
    required this.displayName,
    required this.claims,
  });
}

/// Step 6 (optional): fetch the user's consented claims from the issuing
/// IDP, via this app's RP server. [token] is the `signed_assertion` string
/// [decryptToken] returned (per `csil/linkkeys.csil`'s `RpUserInfoRequest`
/// doc comment) -- not the original `encrypted_token` from the callback.
Future<UserInfo> userInfoFetch(
  Transport transport,
  RpConfig rp, {
  required String token,
  required String apiBase,
  required String domain,
}) async {
  final payload = cborEncode(<String, Object?>{
    'token': token,
    'api_base': apiBase,
    'domain': domain,
  });
  final respBytes =
      await rpCall(transport, rp, 'userinfo-fetch', payload, 'UserInfo');
  final resp = cborDecode(respBytes);
  final claims = cborRequireArray(resp, 'claims');
  return UserInfo(
    userId: cborRequireText(resp, 'user_id'),
    domain: cborRequireText(resp, 'domain'),
    displayName: cborRequireText(resp, 'display_name'),
    claims: [for (final c in claims) _decodeClaim(c)],
  );
}

// -----------------------------------------------------------------
// DNS: resolve the issuing IDP's browser-facing HTTPS API base, reusing
// the SDK's own exported `_linkkeys_apis` TXT parsing (`dns/dns.dart`) --
// not local-RP-specific, so it's a legitimate reuse for this flow too.
// -----------------------------------------------------------------

Future<String> resolveApiBase(DnsResolver dns, String domain) async {
  final fallback = 'https://$domain';
  try {
    final txts = await dns.txtLookup(linkkeysApisDnsName(domain));
    for (final txt in txts) {
      try {
        final apis = parseLinkKeysApisTxt(txt);
        if (apis.httpsBase != null) return apis.httpsBase!;
      } on DnsParseError {
        continue; // try the next TXT record
      }
    }
  } catch (_) {
    // best-effort, matching the Rust/Go/Python reference clients' fallback
  }
  return fallback;
}

// -----------------------------------------------------------------
// Login flow glue: begin / handle-callback
// -----------------------------------------------------------------

/// What the app persists between [beginLogin] and [handleCallback] --
/// tied to the browser session that initiated the login, and used at most
/// once (see example.md's "App responsibilities").
class RegularRpPendingLogin {
  final String nonce;
  final String userDomain;
  final String apiBase;
  const RegularRpPendingLogin(
      {required this.nonce, required this.userDomain, required this.apiBase});
}

/// Generates an unguessable random hex token -- used both as the
/// single-use login `nonce` sent to the RP server and (by `bin/main.dart`)
/// as opaque session/pending-login handles.
String newRandomHexToken({int bytes = 16}) {
  final rnd = Random.secure();
  final buf = Uint8List(bytes);
  for (var i = 0; i < bytes; i++) {
    buf[i] = rnd.nextInt(256);
  }
  return buf.map((b) => b.toRadixString(16).padLeft(2, '0')).join();
}

/// Steps 1-2: sign an auth request via the RP server and build the form
/// POST to `/auth/authorize` at the user's chosen LinkKeys domain. The
/// fields are `signed_request` and the optional `username`. Send the
/// browser there with [renderAutoSubmitPage]: a signed request with an
/// ML-DSA-65 signature is too long for a URL.
Future<(BrowserForm form, RegularRpPendingLogin pending)> beginLogin(
  Transport transport,
  DnsResolver dns,
  RpConfig rp, {
  required String userDomain,
  required String callbackUrl,
  String? userHint,
}) async {
  final nonce = newRandomHexToken();
  final signedRequest =
      await signRequest(transport, rp, callbackUrl: callbackUrl, nonce: nonce);
  final apiBase = await resolveApiBase(dns, userDomain);
  final form = buildBrowserForm(apiBase, browserRouteAuthorize, signedRequest,
      username: userHint == null || userHint.isEmpty ? null : userHint);
  return (
    form,
    RegularRpPendingLogin(
        nonce: nonce, userDomain: userDomain, apiBase: apiBase),
  );
}

class LoginResult {
  final IdentityAssertion assertion;
  final UserInfo? userInfo;
  const LoginResult(this.assertion, this.userInfo);
}

/// Steps 3-5 (plus the optional step 6): decrypt the callback's token,
/// verify the assertion, and enforce domain/nonce checks before trusting
/// the result. Nonce single-use itself is enforced by the caller (see
/// `bin/main.dart`'s pending-login store) -- this function only checks that
/// the nonce in the assertion matches the one this login attempt minted.
Future<LoginResult> handleCallback(
  Transport transport,
  RpConfig rp,
  RegularRpPendingLogin pending,
  String encryptedToken,
) async {
  final signedAssertion = await decryptToken(transport, rp, encryptedToken);

  final result = await verifyAssertion(
    transport,
    rp,
    signedAssertion: signedAssertion,
    expectedDomain: pending.userDomain,
  );
  if (!result.verified) {
    throw RpCallError(
        "assertion did not verify against ${pending.userDomain}'s published keys");
  }
  if (result.assertion.domain != pending.userDomain) {
    throw RpCallError(
        'domain mismatch: expected ${pending.userDomain}, got ${result.assertion.domain}');
  }
  if (result.assertion.nonce != pending.nonce) {
    throw RpCallError('nonce mismatch -- possible replay');
  }

  UserInfo? userInfo;
  try {
    userInfo = await userInfoFetch(
      transport,
      rp,
      token: signedAssertion,
      apiBase: pending.apiBase,
      domain: pending.userDomain,
    );
  } catch (_) {
    userInfo = null; // optional step: proceed with proof of identity only
  }

  return LoginResult(result.assertion, userInfo);
}
```

## Callback handling

`bin/main.dart` below wires two HTTP routes: `/auth/login` (starts a login,
calls `beginLogin` and returns the auto-submit page) and `/auth/callback`
— the route named in `callbackUrl`. The IDP sends the browser there with a
form POST of `encrypted_token`. The `lk_pending` cookie is
`SameSite=None; Secure`, because the browser does not send a `Lax` or
`Strict` cookie with a cross-site POST. The callback handler is the security-sensitive
half of this flow; three things about it matter beyond just "call
`handleCallback`":

1. **Look up and *remove* the pending-login record before doing anything
   else with it.** `pendingLogins.remove(pendingCookie.value)` (not a plain
   lookup) is what makes a given login attempt single-use — whether or not
   verification below succeeds, a second request bearing the same
   `lk_pending` cookie value finds nothing left to redeem. This is the same
   property `demoappsite/src/main.rs`'s `cookies.remove_private("auth_state")`
   achieves via a signed cookie instead of a server-side store; either
   mechanism satisfies "App responsibilities" below, and this example uses
   the server-side-store form (matching the sibling Go/Python examples) to
   avoid pulling in a cookie-signing dependency for a Dart web app that
   might not otherwise need one.
2. **`handleCallback` throwing `RpCallError` means "reject the login," not
   "retry."** A thrown error already covers "did not verify," "domain
   mismatch," and "nonce mismatch" — the callback handler's job is just to
   turn that into an HTTP 403 without leaking which check failed (don't
   echo assertion contents or the encrypted token back into an error page).
3. **`userinfo-fetch` failing is not fatal.** `handleCallback` already
   treats it as optional (`catch (_) { userInfo = null; }`) — the callback
   handler must not treat a `null` `userInfo` as a login failure; it means
   "proof of identity only, no claims," which is a valid outcome your app
   should handle explicitly (e.g. by prompting the user to grant claim
   consent later) rather than crashing on a null claims map.

### `bin/main.dart` — wiring it into HTTP handlers

```dart
// The web app side: two HTTP routes wired to rp_client.dart's login flow.
// Run your RP server separately -- see docs/DEPLOYING-RP.md -- and set
// RP_TCP_ADDR / RP_FINGERPRINTS / RP_API_KEY / RP_DOMAIN before starting
// this.
//
// dart:io's HttpServer is used directly (no web framework dependency) to
// keep this example's dependency footprint to exactly one package: the SDK
// itself, path-referenced. A real app can wire the same two handlers into
// shelf, package:conduit, or whatever framework it already uses.
library;

import 'dart:convert';
import 'dart:io';

import 'package:linkkeys_local_rp/linkkeys_local_rp.dart';

import 'package:regular_rp_example/rp_client.dart';

/// Demo-only storage. A real deployment needs a server-side store shared
/// across worker processes/replicas (Redis, a DB table with an expiry) --
/// see example.md's "App responsibilities". Both maps are lost on restart
/// here, which is fine for a walkthrough, not for production.
final Map<String, RegularRpPendingLogin> pendingLogins = {};
final Map<String, Map<String, Object?>> sessions = {};

Cookie? _findCookie(HttpRequest request, String name) {
  for (final c in request.cookies) {
    if (c.name == name) return c;
  }
  return null;
}

Future<void> _respond(HttpRequest request, int status, String body) async {
  request.response.statusCode = status;
  request.response.write(body);
  await request.response.close();
}

Future<void> handleLogin(
  HttpRequest request,
  Transport transport,
  DnsResolver dns,
  RpConfig rp,
  String callbackUrl,
) async {
  final userDomain = request.uri.queryParameters['domain'];
  if (userDomain == null || userDomain.isEmpty) {
    await _respond(request, HttpStatus.badRequest,
        '?domain=<the identity provider domain> is required');
    return;
  }
  final userHint = request.uri.queryParameters['username'];

  final (BrowserForm, RegularRpPendingLogin) beginResult;
  try {
    beginResult = await beginLogin(
      transport,
      dns,
      rp,
      userDomain: userDomain,
      callbackUrl: callbackUrl,
      userHint: userHint,
    );
  } on RpCallError catch (e) {
    stderr.writeln('begin login failed: $e');
    await _respond(request, HttpStatus.badGateway, 'could not start login');
    return;
  }
  final (form, pending) = beginResult;

  final pendingId = newRandomHexToken();
  pendingLogins[pendingId] = pending;

  // The IDP sends the browser back with a cross-site form POST. The browser
  // does not send a SameSite=Lax or Strict cookie with it, so this cookie
  // must be SameSite=None; Secure.
  request.response
    ..statusCode = HttpStatus.ok
    ..headers.contentType = ContentType.html
    ..headers.set(HttpHeaders.cacheControlHeader, 'no-store')
    ..cookies.add(Cookie('lk_pending', pendingId)
      ..path = '/'
      ..httpOnly = true
      ..secure = true
      ..sameSite = SameSite.none
      ..maxAge = 600) // the round trip should complete within 10 minutes
    ..write(renderAutoSubmitPage(form));
  await request.response.close();
}

Future<void> handleAuthCallback(
    HttpRequest request, Transport transport, RpConfig rp) async {
  // A form POST with `encrypted_token` (current IDPs), or a GET with
  // `?encrypted_token=` (IDPs of the previous release).
  final CallbackRequest? callback;
  try {
    callback = await readCallbackRequest(request);
  } on SdkException {
    await _respond(request, HttpStatus.requestEntityTooLarge, 'too large');
    return;
  }
  if (callback == null) {
    await _respond(request, HttpStatus.badRequest, 'missing encrypted_token');
    return;
  }
  final encryptedToken = callback.encryptedToken;

  final pendingCookie = _findCookie(request, 'lk_pending');
  // Pop, not peek: this is what makes the pending login single-use. Whether
  // or not verification below succeeds, this id can never be replayed --
  // there is nothing left in `pendingLogins` to redeem a second time.
  final pending =
      pendingCookie == null ? null : pendingLogins.remove(pendingCookie.value);
  if (pending == null) {
    await _respond(request, HttpStatus.badRequest,
        'no pending login found -- it may have expired or already been used');
    return;
  }

  final LoginResult result;
  try {
    result = await handleCallback(transport, rp, pending, encryptedToken);
  } on RpCallError catch (e) {
    stderr.writeln('callback verification failed: $e');
    await _respond(
        request, HttpStatus.forbidden, 'login could not be verified');
    return;
  }

  final claims = <String, String>{
    for (final c in result.userInfo?.claims ?? const <Claim>[])
      c.claimType: utf8.decode(c.claimValue, allowMalformed: true),
  };

  final sessionId = newRandomHexToken();
  sessions[sessionId] = {
    'user_id': result.assertion.userId,
    'domain': result.assertion.domain,
    'display_name': result.assertion.displayName ?? result.assertion.userId,
    'claims': claims,
  };

  request.response
    ..statusCode = HttpStatus.found
    ..headers.set(HttpHeaders.locationHeader, '/')
    ..cookies.add(Cookie('lk_session', sessionId)
      ..path = '/'
      ..httpOnly = true
      ..secure = true
      ..sameSite = SameSite.lax
      ..maxAge = 86400)
    ..cookies.add(Cookie('lk_pending', '')
      ..path = '/'
      ..maxAge = 0); // clear the now-consumed pending cookie
  await request.response.close();
}

Future<void> main() async {
  final rp = RpConfig.fromEnv();
  final callbackUrl = Platform.environment['CALLBACK_URL'] ??
      'http://localhost:8080/auth/callback';

  // The SDK's seams: StdTransport for the TCP dial (rp_client.dart adds
  // TLS 1.3 and the channel binding on top), SystemDnsResolver for
  // `_linkkeys_apis` TXT lookups. Neither is local-RP-specific.
  final transport = StdTransport();
  final dns = SystemDnsResolver();

  final server = await HttpServer.bind(InternetAddress.loopbackIPv4, 8080);
  stdout.writeln('listening on :8080');

  await for (final request in server) {
    try {
      switch (request.uri.path) {
        case '/auth/login':
          await handleLogin(request, transport, dns, rp, callbackUrl);
        case '/auth/callback':
          await handleAuthCallback(request, transport, rp);
        default:
          await _respond(request, HttpStatus.notFound, 'not found');
      }
    } catch (e, st) {
      stderr.writeln('unhandled error: $e\n$st');
      try {
        await _respond(
            request, HttpStatus.internalServerError, 'internal error');
      } catch (_) {
        // response may already be closed/detached; nothing more to do
      }
    }
  }
}
```

## App responsibilities

Mirrors what every other LinkKeys SDK in this repo hands back to the app
(see this package's own `README.md`, "App responsibilities"):

- **Nonce single-use.** `handleAuthCallback` above pops (`.remove`, not a
  lookup) the pending-login record keyed by an unguessable `lk_pending`
  cookie value before doing anything else with it — that's what stops the
  same callback URL from being replayed against this app. `pendingLogins`
  and `sessions` are process-local `Map`s here for clarity; a real
  deployment needs a store shared across worker processes/replicas (Redis,
  a DB table with an expiry), or the single-use property breaks the moment
  you run more than one instance.
- **Sessions.** `handleCallback` returns verified protocol facts
  (`LoginResult`: an `IdentityAssertion` plus an optional `UserInfo`) and
  nothing else — it does not create a session, set a cookie, or touch a
  database. Building a local session/user record from those facts is
  entirely your app's call, same as every other reference SDK in this repo.
- **API key storage.** `RpConfig.apiKey` authorizes signing/decrypting on
  your domain's behalf on the RP server — store it with
  the same care as a database credential (environment/secret manager, never
  logged, never committed). It is shown once at creation time; if it leaks,
  mint a new one and re-grant `api_access` rather than trying to recover the
  old value.
- **Fingerprints.** `RP_FINGERPRINTS` is the trust anchor of the
  connection to the RP server. Update it when the RP server rotates its
  keys, or read it from DNS with `discoverDomainEndpoint`.
- **Never log sensitive fields.** Per `AGENTS.md`'s "Error Handling": never
  log the API key, `encrypted_token`, `signed_assertion`, or claim values.
  The error paths above intentionally log only the exception's own message
  (which this SDK's/this example's error types keep free of that content),
  never raw request/response payloads.

## Local-RP vs regular-RP

| | Local RP (`linkkeys_local_rp`, this directory) | Regular RP (this document) |
|---|---|---|
| App identity | The fingerprint of a locally generated ML-DSA-65 key (SSH-host-key style) | A DNS domain your RP server owns |
| DNS required | No | Yes — `_linkkeys` + `_linkkeys_apis` TXT records |
| Where keys live | In the app itself (`localRpIdentityToBytes`) | In a separate RP server process your app talks to over TCP |
| Admission | Explicit per-domain approval (`linkkeys local-rp approve <fingerprint>`) — pending until an admin approves | Ordinary DNS-pinned trust, same as any LinkKeys peer |
| Connection to LinkKeys servers | `BoundConnection` (TLS 1.3 through OpenSSL, channel binding to DNS `fp=`) | The same `BoundConnection`, to your RP server |
| Dart SDK | This package (`beginLocalLogin`/`completeLocalLogin`) | None packaged — hand-write the glue this document shows |
| Best for | LAN tools, self-hosted apps with no public DNS, desktop apps | Any app that already has (or can get) a domain |

If your app has a domain, use this document. If it does not (a LAN
jukebox, a local development tool), see this package's `README.md`.

## What was verified

The code under "The code" is a copy of a real package in a scratch
directory, with a `path:` dependency on `sdks/local-rp/dart` of this
checkout:

```sh
source "${CATALYST_TOOLS:-$HOME/.local/catalyst-tools}/env.sh"
dart pub get
dart analyze                     # No issues found
dart compile exe bin/main.dart   # compiles
```

The connection was also run against the Rust (rustls) interop server
`crates/linkkeys-rpc-client/examples/binding_interop_server.rs`.
`BoundConnection.open` plus one `send` passed with each TLS 1.3 cipher
suite (AES-256-GCM, AES-128-GCM, ChaCha20-Poly1305). The group was
`X25519MLKEM768` each time. With a fingerprint that is not the server's,
the SDK refused the proof and sent no request.

These were not run: the `Rp` operations against a real `linkkeys` RP
server, and the browser steps. Do a real test against your RP server
before you ship.
