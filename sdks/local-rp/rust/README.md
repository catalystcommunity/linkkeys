# linkkeys-local-rp (Rust)

Rust SDK for LinkKeys' **DNS-less local RP identity** mode — see
`dns-less-local-rp-design.md` at the repo root for the full design; this
crate implements its "SDK API Shape" section. It lets a locally installed app
(a LAN jukebox, a desktop tool, a self-hosted service with no public DNS) use
LinkKeys for login without running its own DNS-pinned relying party. The
app's identity is the fingerprint of a locally-generated signing key
(SSH-host-key style), not a domain.

## Layout

This crate is standalone, like the other SDKs under `sdks/local-rp/`. The
empty `[workspace]` table in `Cargo.toml` makes it its own workspace (own
`Cargo.lock` and `target/`). It path-depends on `liblinkkeys`,
`linkkeys-rpc-client`, and `csilgen-transport` in `../../../crates`.
`Cargo.toml` gives the reasons.

Run the tests:

```sh
cd sdks/local-rp/rust && cargo test          # from the crate directory
./tools.sh test-local-rp-rust                # via tools.sh
```

`./tools.sh generate-local-rp-sdks` also exists (layout/tooling parity with
the design doc's proposed command set) but is currently a no-op for Rust —
there is no separate codegen step; this crate consumes `liblinkkeys` (and its
CSIL-generated types) directly as a normal Cargo dependency.

## Keys and algorithms

- The signing key is ML-DSA-65 (FIPS 204). The public key is 1952 bytes.
  The signature is 3309 bytes.
- The encryption key is X-Wing (ML-KEM-768 + X25519). The public key is
  1216 bytes.
- Each private key is a 32-byte seed. The SDK derives the public key from
  the seed.
- The identity fingerprint is the SHA-256 hex of the signing public key.

## Quickstart

```rust
use time::OffsetDateTime;
use linkkeys_local_rp::{
    generate_local_rp_identity, load_local_rp_identity, begin_local_login,
    complete_local_login, form_field, GenerateLocalRpIdentityConfig,
    BeginLocalLoginConfig, CompleteLocalLoginConfig, local_rp_identity_to_bytes,
    ENCRYPTED_TOKEN_FIELD,
};

// Once, at install/setup time — persist the returned bytes with ordinary
// application-secret care (see "Security notes" below).
let identity = generate_local_rp_identity(
    GenerateLocalRpIdentityConfig::new("My LAN Jukebox", OffsetDateTime::now_utc()),
)?;
let stored_bytes = local_rp_identity_to_bytes(&identity)?;
// ... write `stored_bytes` to your app's secret/config store ...

// At each start: load the stored bytes. See "Upgrade from classical keys".
let loaded = load_local_rp_identity(
    &stored_bytes,
    GenerateLocalRpIdentityConfig::new("My LAN Jukebox", OffsetDateTime::now_utc()),
)?;
if loaded.replaced_fingerprint.is_some() {
    let new_bytes = local_rp_identity_to_bytes(&loaded.identity)?;
    // Save `new_bytes` first. Then delete the old bundle.
}
let identity = loaded.identity;

// Per login attempt:
let (redirect, pending) = begin_local_login(BeginLocalLoginConfig::new(
    &identity,
    "http://jukebox.lan:8080/auth/callback",
    "alice@example.com", // a full login prefills alice; a bare domain only selects the IDP
    OffsetDateTime::now_utc(),
))?;
// Persist `pending` (it derives Serialize/Deserialize — e.g. put it in a
// server-side session tied to the browser). Then send the browser to the
// IDP with a form POST: serve `redirect.form.auto_submit_html()` with
// `Cache-Control: no-store`, or post `redirect.form.fields` to
// `redirect.form.action` from your own page.

// On callback, the IDP posts the form field `encrypted_token` to your
// callback URL. Read it from the request body, and pass the request URL:
let encrypted_token = form_field(&request_body, ENCRYPTED_TOKEN_FIELD)
    .ok_or(linkkeys_local_rp::Error::InvalidInput("no encrypted_token".into()))?;
let verified = complete_local_login(CompleteLocalLoginConfig::new(
    &identity,
    &pending,
    &encrypted_token,
    &arrived_url,        // the URL the request actually arrived at
    OffsetDateTime::now_utc(),
))?;
// verified.user_id, verified.user_domain, verified.claims, ... — session
// creation, local user records, and authorization are all your app's job.
```

## Upgrade from classical keys (re-key)

An SDK before the post-quantum release made Ed25519 and X25519 keys. The
IDP refuses these keys. This SDK makes new keys automatically:

1. At each start, call `load_local_rp_identity` with the stored bytes and
   your normal `GenerateLocalRpIdentityConfig`.
2. If the stored identity is post-quantum, the function returns it, and
   `replaced_fingerprint` is `None`.
3. If the stored identity is classical, the function makes a new ML-DSA-65
   and X-Wing identity. `replaced_fingerprint` contains the old
   fingerprint. The function does not change or delete the old bytes.
4. Save the new bytes (`local_rp_identity_to_bytes`). Only after the save
   succeeds, delete the old identity.
5. The new identity has a new fingerprint. On the next login, the IDP shows
   the new descriptor. The operator must approve it again. Tell the operator
   to revoke the old fingerprint.

`local_rp_identity_from_bytes` returns `Error::ClassicalIdentity` for a
classical bundle. It returns `Error::InvalidInput` or `Error::Decode` for a
damaged bundle. `load_local_rp_identity` never replaces a damaged bundle.

## Browser hand-off: form POST

A post-quantum signed request is about 13 KB. That is too long for a URL on
many proxies. Thus the browser sends it in a form body
(`application/x-www-form-urlencoded`):

- **To the IDP.** `begin_local_login` and `begin_act_as` return
  `redirect.form`: the `action` URL (`POST /auth/local-rp` or
  `POST /auth/act-as`, no query) and the `fields` (`signed_request`, and
  `username` for a full login). `BrowserForm::auto_submit_html` gives a page
  that posts the form on load. Without JavaScript, the person selects
  "Continue". `redirect.redirect_url` is the same request as a GET URL. The
  IDP still accepts GET for small requests.
- **From the IDP.** The IDP posts `encrypted_token` to your callback URL.
  Use `form_field(body, ENCRYPTED_TOKEN_FIELD)` to read it. Pass the
  request URL as `arrived_url`; it has no token. For one release, an IDP can
  still send `GET <callback_url>?encrypted_token=...`. The SDK accepts that
  form too: pass the full URL, and the SDK removes the token before it
  compares the URL.
- **Cookies.** The callback POST is a cross-site navigation. The browser
  does not send `SameSite=Lax` or `SameSite=Strict` cookies with it. If a
  cookie finds the pending login, set it `SameSite=None; Secure`. Or keep the
  state on the server and find it by a value in the callback URL.
- The act-as callback does not change. It is a GET with `act_as_grant_id`
  and `nonce`.

## Browser endpoint discovery

`begin_local_login` does one DNS TXT lookup. It reads
`_linkkeys_apis.<identity-domain>` and selects the first valid LinkKeys v1
record with an `https=` endpoint. That endpoint is the browser-facing host
(see `docs/spec/trust-and-anchors.md`). The identity domain is a trust and
discovery domain. It is not always the host that serves the login routes.

The form action (and the GET redirect URL) is built from these parts:

1. The discovered base, for example `https://login.example.com/linkkeys`.
2. The route `/auth/local-rp` (`BROWSER_ROUTE_LOCAL_RP`).
3. The `signed_request` field (and `username` for a full login). The form
   sends them in the body. The GET URL sends them as query parameters.

A path prefix in the `https=` value is preserved. The base must use `https`,
must have a host, and must not carry userinfo, a query, or a fragment.
Records that fail these checks are skipped.

Fallback rule: when the lookup fails, when no valid record carries `https=`,
or when the discovered base is invalid, the SDK uses
`https://<identity-domain>`. This keeps a domain that serves its browser
routes at the apex working without a `_linkkeys_apis` record.

Inject a resolver with `BeginLocalLoginConfig::dns`. `None` selects the
system resolver (`default_dns_resolver`). Tests inject a fake resolver so
that no live DNS request happens.

`PendingLogin::user_domain` always stays the identity domain.
`complete_local_login` binds verification to that domain, never to the
discovered host.

The helpers are exported for other glue (for example a regular RP building
`/auth/authorize`):

```rust
use linkkeys_local_rp::{build_browser_form, resolve_browser_base, BROWSER_ROUTE_AUTHORIZE};

let base = resolve_browser_base(linkkeys_local_rp::default_dns_resolver(), "example.com")?;
let form = build_browser_form(&base, BROWSER_ROUTE_AUTHORIZE, &signed_request_param, None)?;
let page = form.auto_submit_html();
# Ok::<(), linkkeys_local_rp::Error>(())
```

## Storage and single-use responsibilities this SDK assigns to the app

This SDK returns verified protocol facts. It never creates a session, writes
to an app database, or manages local user authorization — per the design
doc: *"SDKs must not own application storage, sessions, database writes, or
local user authorization."* Concretely, the app owns:

- **Key material** (`LocalRpKeyMaterial` / the bytes from
  `local_rp_identity_to_bytes`): persist it wherever the app stores its own
  secrets/configuration, with the care described below.
- **`PendingLogin`**: persist it between `begin_local_login` and
  `complete_local_login` (it derives `Serialize`/`Deserialize`, so any
  session/serialization format works), and **discard it after one completion
  attempt**. This crate owns no storage and cannot enforce single-use itself
  — replay protection at the app boundary is the app's responsibility.
- **Sessions, local user records, authorization decisions**: entirely the
  app's, using the verified facts this SDK returns.

## Security notes

- **Key storage**: the private key fields inside `LocalRpKeyMaterial` don't
  directly identify a user, but they control this app's entire local RP
  identity — anyone holding them can sign login requests and redeem claim
  tickets as this app. Store them with ordinary application-secret care (the
  same tier as a database credential or API key), not merely as
  configuration.
- **Revocation semantics**: revoking this local RP identity at a LinkKeys
  domain stops future logins there and kills that RP's outstanding claim
  tickets immediately (redemption re-checks approval status on every call).
  It does **not** reach into sessions the app already minted from a prior
  successful login — session lifecycle is the app's to manage.
- **No key continuity / rotation**: generating a new identity means a new
  fingerprint and re-approval at every LinkKeys domain that should allow the
  app. There is no "same app, new key" continuity story in this protocol
  version — see the design doc's "One Signing Key and One Encryption Key".
  The post-quantum re-key is the same: a new identity that the operator
  approves again.
- **Network trust anchor**: domain public keys and revocation certificates
  fetched over the network (`linkkeys_local_rp::rpc`) are only ever trusted
  after DNS `fp=` pinning — an unpinned/unauthenticated key can never reach
  the verification chain.
- **Channel binding**: each TCP connection uses TLS 1.3 (X25519MLKEM768
  first). The server certificate is throwaway, and the SDK does not pin it.
  After the handshake, the SDK sends `Handshake/bind`. The server returns an
  ML-DSA-65 signature over the TLS exporter of this session, made with a
  key in the domain's DNS `fp=` set. The SDK verifies the role, the
  fingerprint, and the signature before it sends a request. If a check
  fails, the SDK closes the connection and sends nothing. A relayed proof
  fails, because each TLS session has a different exporter. The default DNS resolver is the OS-configured
  system resolver; LAN resolver spoofing is an accepted, documented tradeoff
  for this mode (the design doc's "Decided" section). Inject a hardened
  `DnsResolver` (e.g. a DoH client) if your deployment needs more.
- **Address policy**: the default `Transport` (`StdTransport`) dials whatever
  address DNS returns, including private/loopback/LAN addresses — that is
  the entire point of this mode (a LAN box talking to wherever
  `_linkkeys_apis` points). Set `StdTransport::policy` to
  `AddressPolicy::PublicOnly` to opt into a stricter SSRF-guard posture if
  your deployment wants it; nothing in this crate applies that restriction by
  default.
- **Expiration**: `check_expirations(identity, now)` reports `notice` (180
  days remaining), `warning` (90 days), `critical` (30 days), and `expired`
  thresholds as facts — this crate never blocks a login or forces rotation on
  its own; that decision is the app's.

## Application-key resolution (DNS-less RP cache)

This SDK also resolves application keys for a peer identity. See
`docs/application-keys.md` for the protocol. This section covers only the
DNS-less RP's own SDK surface.

A DNS-less RP has no DNS identity of its own. This is not a problem for a
public-key read. The SDK reads the same anonymous data as any caller. It
authenticates the home domain's server with channel binding to a DNS-pinned
key. It verifies every
signed record itself.

Call `resolve_application_keys` to fetch and verify one peer's application
keys:

```rust
use time::OffsetDateTime;
use linkkeys_local_rp::{resolve_application_keys, CacheFreshness, ResolveApplicationKeysConfig};

let now = OffsetDateTime::now_utc();
let config = ResolveApplicationKeysConfig::new(
    "peer-user-id",
    "peer.example.com",
    "tinku",
    "peer-instance-1",
    now,
);
let resolved = resolve_application_keys(config)?;

match resolved.freshness {
    CacheFreshness::Fresh | CacheFreshness::Refreshed => {
        // Treat `resolved.keys` as current trust.
    }
    CacheFreshness::Stale => {
        // The home domain was unreachable. These are the last verified
        // records this cache holds, not current trust. Apply your own
        // policy — do not silently treat this as current.
    }
}

// KeyUsage and KeyAlgorithm are liblinkkeys::generated::types.
let key = resolved.keys.key_for_use("peer-key-1", &KeyUsage::Sign, &KeyAlgorithm::MlDsa65)?;
# Ok::<(), linkkeys_local_rp::Error>(())
```

Key points:

- `resolve_application_keys` verifies every attestation and revocation with
  `liblinkkeys::application_keys::verify_application_key_set` — the same
  rules the server-side RP cache uses. This function adds no rule of its own.
- The result carries `freshness` in the same struct as `keys`. There is no
  bare key list. A caller cannot read the keys without also seeing whether
  they are `Fresh`, `Refreshed`, or `Stale`.
- The cache key is the canonical `subject_user_id` + `subject_domain` +
  `application_id` + `instance_id`. It is never a handle. A handle can move
  or be reused; a peer approval must never transfer with it.
- The default cache store is `BoundedInMemoryApplicationKeyCache`, bounded at
  `DEFAULT_MAX_ENTRIES` (512) entries with least-recently-used eviction. It
  cannot grow past its bound under any sequence of inserts. Supply your own
  `ApplicationKeyCacheStore` (for example, backed by a file or a database) if
  your app needs a cache that survives a restart.
- A caller may set `max_cache_age_seconds` to a value STRICTER than the SDK's
  own default ceiling (`DEFAULT_MAX_CACHE_AGE_SECONDS`, 24 hours). A weaker
  value has no effect — the SDK never loosens its own ceiling.
- Concurrent resolves for the same peer identity share one network fetch. The
  SDK coalesces them internally; you do not need to add your own locking.

## Act-as grants

An act-as grant lets this local RP act as a user at an enrolled application.
The local RP is the grantee. The application is the audience. See
`docs/spec/reserved/act-as-grants.md` for the protocol. The protocol is
Reserved and can change.

A local RP can be a grantee only. It cannot be an audience, because a peer
cannot find a local RP's keys through DNS. A local RP can be a grantee only
after its home domain approved it. The home domain must also allow local-RP
grantees.

The descriptor signing key signs every request and presentation. The SDK uses
`liblinkkeys::act_as` (`GranteeSigner::LocalRp`) for each signature.

```rust,no_run
use time::OffsetDateTime;
use linkkeys_local_rp::{
    begin_act_as, complete_act_as_callback, present_act_as, refresh_act_as_grant,
    ApplicationRef, BeginActAsConfig, LocalRpKeyMaterial, RefreshActAsGrantConfig,
};

# fn demo(identity: &LocalRpKeyMaterial, scope_set_cbor: &[u8], arrived_url: &str,
#         audience: &ApplicationRef, digest: &[u8], nonce: &[u8]) -> Result<(), linkkeys_local_rp::Error> {
// 1. Get the signed scope set from the audience (application protocol).
//    Send the user's browser to the home domain.
let mut config = BeginActAsConfig::new(
    identity,
    "alice@example.com",
    scope_set_cbor,
    "http://jukebox.lan:8080/act-as/callback",
    OffsetDateTime::now_utc(),
);
config.requested_lifetime_seconds = Some(3600);
let (redirect, pending) = begin_act_as(config)?;
// Keep `pending`. Serve `redirect.form.auto_submit_html()` (a form POST).

// 2. On the callback, check the nonce and read the grant id.
let grant_id = complete_act_as_callback(&pending, arrived_url)?;

// 3. Fetch the grant. Call again later to renew it.
let refreshed = refresh_act_as_grant(RefreshActAsGrantConfig::new(
    identity,
    &pending.user_domain,
    &grant_id,
    OffsetDateTime::now_utc(),
))?;

// 4. Sign one presentation for each call to the audience.
let presented = present_act_as(&refreshed.grant, audience, digest, OffsetDateTime::now_utc(), nonce, identity)?;
// Send `presented.credential_cbor` with the call.
# Ok(()) }
```

Rules:

- `begin_act_as` decodes the scope set and embeds it unchanged. It finds the
  browser host with `_linkkeys_apis` discovery, the same as
  `begin_local_login`. If discovery fails, it uses `https://<domain>`. The
  route is `/auth/act-as`.
- The request window is 300 seconds by default. The maximum is 900 seconds.
- Keep `PendingActAs` until the callback. Use it one time only.
- `complete_act_as_callback` compares the nonce in constant time. It returns
  an error if the nonce is different, missing, or repeated.
- `refresh_act_as_grant` calls `ActAs/refresh-grant` on the user's home domain
  over channel-bound TCP CSIL-RPC. This is the same path as claim-ticket
  redemption. `signed` is true when the home domain signed a new grant.
- `refresh_act_as_grant` checks that the grant names the requested grant id,
  this local RP, and the home domain. It does not verify the home domain's
  signature. The audience does that.
- Use a new nonce for each presentation. The audience owns replay protection.

## Testing

- `tests/conformance.rs` consumes the conformance vectors under
  `sdks/local-rp/conformance/` (envelopes, callback_box, url_params, dns,
  tickets, expirations, keys, channel_binding), positive and negative cases, exercising this
  SDK's own wrappers where it has one and the underlying `liblinkkeys` calls
  it wraps otherwise.
- `tests/revocations_conformance.rs` consumes `revocations.json`: all nine
  sibling-signed revocation-certificate cases (outcome AND counted-signer
  assertions), CBOR wire round-trips, and the application case run through
  the SDK's own `rpc::fetch_domain_keys` path against a fake IDP — proving a
  valid certificate actually drops its target key from the trusted set and
  flips the fixture's callback envelope from verifying to failing.
- `tests/flow.rs` runs `complete_local_login`'s full verification chain
  end-to-end against a real (but locally spun up) TLS+TCP+CSIL-RPC fake IDP,
  with fake `Transport`/`DnsResolver` implementations injected — a happy path
  plus one test per verification-chain failure (wrong audience, wrong
  issuer, nonce mismatch, expired callback, DNS pin mismatch, revoked signing
  key, tampered claim signature). The callback arrives as a form POST; one
  test sends the older GET form.
- `tests/channel_binding.rs` runs `rpc::fetch_domain_keys` against a fake
  server that sends a good proof, a proof over another exporter (relayed),
  a proof with the client role, a proof by a key not in DNS, and a reply
  that confirms an unproved client domain. For each bad case, it checks that
  the SDK sent no request.
- `src/identity.rs` tests the re-key of a classical bundle.
- `tests/application_key_resolver.rs` runs `resolve_application_keys` against
  a fake home domain the same way: a cache miss fetches and verifies
  (`Refreshed`), a following call within the allowed age is served from cache
  with no further network request (`Fresh`), and an insufficient-quorum
  revocation is rejected rather than silently dropping a key.
- `tests/act_as.rs` reproduces the exact bytes of the `local_rp_grantee`
  case in `sdks/regular-rp/conformance/act_as_grantee_signing.json`. It also
  tests `begin_act_as` with a fake DNS resolver, the callback nonce check,
  and `refresh_act_as_grant` against a fake home domain.
- `src/application_key_cache.rs` has unit tests proving the default store's
  bound: it evicts the least-recently-used entry before growing past its
  configured limit, under any sequence of inserts.
