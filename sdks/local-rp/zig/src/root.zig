//! # linkkeys_local_rp
//!
//! Zig SDK for LinkKeys' DNS-less local RP identity mode
//! (`dns-less-local-rp-design.md` at the repo root — read it first; this
//! module implements its "SDK API Shape" section verbatim, Zig-idiomatically
//! adapted: big-config structs, explicit allocators, error unions).
//!
//! This mode lets a locally-installed app (a LAN jukebox, a desktop tool, a
//! self-hosted service with no public DNS) use LinkKeys for login without
//! running its own DNS-pinned relying party. The app's identity is the
//! fingerprint of a locally-generated signing key (SSH-host-key style), not
//! a domain.
//!
//! ## Quickstart
//!
//! ```zig
//! const lrp = @import("linkkeys_local_rp");
//!
//! // Once, at install/setup time — persist the returned bytes with ordinary
//! // application-secret care (see `identity.zig` module docs).
//! const identity = try lrp.generateLocalRpIdentity(allocator, .{
//!     .app_name = "My LAN Jukebox",
//!     .now = std.time.timestamp(),
//! });
//! const stored_bytes = try lrp.localRpIdentityToBytes(allocator, identity);
//!
//! // Later, per login attempt (re-keys a classical identity; see
//! // `loadLocalRpIdentity`):
//! const loaded = try lrp.loadLocalRpIdentity(allocator, stored_bytes, .{ .now = std.time.timestamp() });
//! if (loaded.rekeyed) try saveDurably(loaded.stored_bytes); // then delete the old bytes
//! const identity2 = loaded.identity;
//! const result = try lrp.beginLocalLogin(allocator, .{
//!     .key_material = identity2,
//!     .callback_url = "http://jukebox.lan:8080/auth/callback",
//!     .user_domain = "example.com",
//!     .now = std.time.timestamp(),
//! });
//! // App: persist `result.pending` (e.g. in a server-side session), then
//! // send the browser `result.redirect.form.autoSubmitHtml(...)` (a form
//! // POST; the signed request is too large for a URL on some browsers).
//! // `beginLocalLogin` discovers the browser host from
//! // `_linkkeys_apis.<domain>` (its `https=` endpoint) and falls back to
//! // `https://<domain>`; set `.dns` to inject a resolver (see browser.zig).
//!
//! // On callback: the IDP POSTs a form to the callback URL with the field
//! // `encrypted_token` (`parseCallbackForm` reads it). `arrived_url` is the
//! // URL the POST arrived at.
//! const verified = try lrp.completeLocalLogin(allocator, .{
//!     .key_material = identity2,
//!     .pending = result.pending,
//!     .encrypted_token = encrypted_token,
//!     .arrived_url = arrived_url,
//!     .now = std.time.timestamp(),
//!     .transport = lrp.defaultTransport(),
//!     .dns = my_dns_resolver,
//! });
//! // `verified` carries user id/domain, claims, domain keys used, the local
//! // RP fingerprint, and expirations — session creation, local user
//! // records, and authorization are all the app's own responsibility.
//! ```
//!
//! ## Storage and single-use responsibilities this SDK assigns to the app
//!
//! - **Key material**: persist the bytes from `localRpIdentityToBytes` with
//!   ordinary application-secret care (same tier as a database credential
//!   or API key) — see `identity.zig` module docs.
//! - **`PendingLogin`**: persist it between `beginLocalLogin` and
//!   `completeLocalLogin`, and discard it after one completion attempt.
//!   This module owns no storage and cannot enforce single-use itself.
//! - **Sessions, local user records, authorization**: entirely the app's.
//!   This module returns verified protocol facts; it never creates a
//!   session or writes to an app database (design doc: "SDKs must not own
//!   application storage, sessions, database writes, or local user
//!   authorization").
//!
//! ## Security notes
//!
//! - Every TCP call (`fetchDomainKeys`, `redeemClaimTicket`, act-as
//!   refresh) runs on TLS 1.3 through the system OpenSSL (`tls.zig`), with
//!   channel binding (`channel_binding.zig`): the server signs the session's
//!   TLS exporter value with a key in the domain's DNS `fp=` set. The SDK
//!   verifies that proof before it sends any request. The TLS certificate
//!   itself is not pinned.
//! - Signatures are ML-DSA-65; callback encryption is X-Wing. Domain keys
//!   that are still Ed25519 verify only before 2027-01-21
//!   (`crypto.classical_sunset_unix`).
//! - A stored classical identity (from an older SDK) is re-keyed by
//!   `loadLocalRpIdentity`. Save the new bytes before you delete the old
//!   ones. The new fingerprint needs operator approval again.
//! - Revoking this local RP identity at the IDP kills future logins AND any
//!   outstanding claim tickets immediately (redemption re-checks approval
//!   status every time) — but it does **not** reach into sessions the app
//!   already minted from a prior successful login. Session lifecycle is the
//!   app's to manage.
//! - Key rotation is not supported as a continuity operation: generating a
//!   new identity means a new fingerprint and re-approval at every LinkKeys
//!   domain. There is no "same app, new key" story in this protocol
//!   version.
//! - Domain keys and revocations fetched over the network are only ever
//!   trusted after DNS `fp=` pinning (`dns.trustKeys`) — an
//!   unpinned/unauthenticated key can never reach the verification chain.
//! - The default DNS resolver is the OS-configured system resolver; LAN
//!   resolver spoofing is an accepted, documented tradeoff for this mode
//!   (matching the design doc's "Decided" section). Inject a hardened
//!   `DnsResolver` if your deployment needs more.
//! - The browser host that `beginLocalLogin` discovers from
//!   `_linkkeys_apis` (`browser.zig`) is a service location only.
//!   `PendingLogin.user_domain` stays the identity domain, and
//!   `completeLocalLogin` binds verification to that domain — never to the
//!   discovered host.

const std = @import("std");

pub const cbor = @import("cbor.zig");
pub const types = @import("types.zig");
pub const crypto = @import("crypto.zig");
pub const local_rp = @import("local_rp.zig");
pub const claims = @import("claims.zig");
pub const revocation = @import("revocation.zig");
pub const dns = @import("dns.zig");
pub const encoding = @import("encoding.zig");
pub const identity = @import("identity.zig");
pub const begin = @import("begin.zig");
pub const browser = @import("browser.zig");
pub const complete = @import("complete.zig");
pub const rpc = @import("rpc.zig");
pub const transport = @import("transport.zig");
pub const tls = @import("tls.zig");
pub const channel_binding = @import("channel_binding.zig");
pub const ossl = @import("ossl.zig");
pub const act_as = @import("act_as.zig");

// ---------------------------------------------------------------------
// Flat re-exports of the "SDK API Shape" surface.
// ---------------------------------------------------------------------

pub const generateLocalRpIdentity = identity.generateLocalRpIdentity;
pub const GenerateLocalRpIdentityConfig = identity.GenerateLocalRpIdentityConfig;
pub const LocalRpKeyMaterial = identity.LocalRpKeyMaterial;

pub const localRpIdentityToBytes = identity.localRpIdentityToBytes;
pub const localRpIdentityFromBytes = identity.localRpIdentityFromBytes;
pub const loadLocalRpIdentity = identity.loadLocalRpIdentity;
pub const LoadLocalRpIdentityConfig = identity.LoadLocalRpIdentityConfig;
pub const LoadedLocalRpIdentity = identity.LoadedLocalRpIdentity;
pub const isClassicalIdentityBytes = identity.isClassicalIdentityBytes;
pub const signingKeyToBytes = identity.signingKeyToBytes;
pub const signingKeyFromBytes = identity.signingKeyFromBytes;
pub const encryptionKeyToBytes = identity.encryptionKeyToBytes;
pub const encryptionKeyFromBytes = identity.encryptionKeyFromBytes;
pub const fingerprintToString = identity.fingerprintToString;
pub const fingerprintFromString = identity.fingerprintFromString;

pub const beginLocalLogin = begin.beginLocalLogin;
pub const BeginLocalLoginConfig = begin.BeginLocalLoginConfig;
pub const LocalLoginRedirect = begin.LocalLoginRedirect;
pub const PendingLogin = begin.PendingLogin;

pub const resolveBrowserBase = browser.resolveBrowserBase;
pub const buildBrowserEndpoint = browser.buildBrowserEndpoint;
pub const browser_route_local_rp = browser.browser_route_local_rp;
pub const browser_route_authorize = browser.browser_route_authorize;
pub const browser_route_act_as = browser.browser_route_act_as;
pub const FormPost = browser.FormPost;
pub const FormField = browser.FormField;
pub const buildBrowserForm = browser.buildBrowserForm;

pub const completeLocalLogin = complete.completeLocalLogin;
pub const CompleteLocalLoginConfig = complete.CompleteLocalLoginConfig;
pub const VerifiedLocalLogin = complete.VerifiedLocalLogin;
pub const parseCallbackForm = complete.parseCallbackForm;

// Act-as grants, grantee side (act_as.zig).
pub const beginActAs = act_as.beginActAs;
pub const BeginActAsConfig = act_as.BeginActAsConfig;
pub const BeginActAsResult = act_as.BeginActAsResult;
pub const ActAsRedirect = act_as.ActAsRedirect;
pub const PendingActAs = act_as.PendingActAs;
pub const completeActAsCallback = act_as.completeActAsCallback;
pub const refreshActAsGrant = act_as.refreshActAsGrant;
pub const RefreshActAsGrantConfig = act_as.RefreshActAsGrantConfig;
pub const RefreshActAsGrantResponse = act_as.RefreshActAsGrantResponse;
pub const presentActAs = act_as.presentActAs;
pub const PresentActAsConfig = act_as.PresentActAsConfig;
pub const PresentedActAs = act_as.PresentedActAs;
pub const ApplicationRef = act_as.ApplicationRef;
pub const SignedActAsGrant = act_as.SignedActAsGrant;
pub const ActAsCredential = act_as.ActAsCredential;

pub const checkExpirations = identity.checkExpirations;
pub const ExpirationStatus = local_rp.ExpirationStatus;
pub const ExpirationLevel = local_rp.ExpirationLevel;

pub const defaultTransport = transport.defaultTransport;
pub const Transport = transport.Transport;
pub const StdTransport = transport.StdTransport;
pub const AddressPolicy = transport.AddressPolicy;

pub const DnsResolver = dns.DnsResolver;
pub const SystemDnsResolver = dns.SystemDnsResolver;

test {
    // Pull every module's tests into `zig build test`'s in-source test run.
    std.testing.refAllDecls(@This());
}
