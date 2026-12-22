// Facade for the DNS-less local RP identity mode (`dns-less-local-rp-design.md`
// at the repo root -- read it first; this SDK implements its "SDK API
// Shape" section verbatim, Dart-idiomatically adapted).
//
// This mode lets a locally-installed app (a LAN jukebox, a desktop tool, a
// self-hosted service with no public DNS) use LinkKeys for login without
// running its own DNS-pinned relying party. The app's identity is the
// fingerprint of a locally generated ML-DSA-65 signing key (SSH-host-key
// style), not a domain. The README has a quickstart.
//
// ## Flow
//
//   1. `loadOrCreateLocalRpIdentityFile` at each start (it also re-keys a
//      classical identity of an older release).
//   2. `beginLocalLogin` returns a `BrowserForm`; serve
//      `renderAutoSubmitPage(begun.form)` to send the browser to the IDP
//      with a form POST. Keep `begun.pending`.
//   3. The IDP sends the browser back with a form POST of
//      `encrypted_token`. `readCallbackRequest` reads it (and the GET of
//      the previous release).
//   4. `completeLocalLogin` verifies the callback and redeems the claim
//      ticket on a TLS 1.3 connection with a verified channel binding.
//
// ## Storage and single-use responsibilities this SDK assigns to the app
//
//   * **Key material**: keep the identity file (or the bytes from
//     [localRpIdentityToBytes]) with ordinary application-secret care.
//   * **Cookies**: a cookie that finds the pending state must be
//     `SameSite=None; Secure`, because the callback is a cross-site POST.
//   * **`PendingLogin`**: persist it between `beginLocalLogin` and
//     `completeLocalLogin`, and discard it after one completion attempt.
//     This SDK owns no storage and cannot enforce single-use itself.
//   * **Sessions, local user records, authorization**: entirely the app's.
//     This SDK returns verified protocol facts; it never creates a session
//     or writes to an app database.
//
// ## Security notes
//
//   * Revoking this local RP identity at the IDP kills future logins AND
//     any outstanding claim tickets immediately, but does NOT reach into
//     sessions the app already minted from a prior successful login.
//   * Key rotation is not supported as a continuity operation: generating a
//     new identity means a new fingerprint and re-approval at every
//     LinkKeys domain.
//   * Domain keys and revocations fetched over the network are only ever
//     trusted after DNS `fp=` pinning -- the SDK never trusts unpinned key
//     material.
//   * No request goes to a LinkKeys server before the server's channel
//     binding proof (signed by a DNS `fp=` key over the TLS exporter of
//     the session) verifies.
//   * The default DNS resolver is a minimal hand-rolled UDP TXT client
//     reading `/etc/resolv.conf`; LAN resolver spoofing is an accepted,
//     documented tradeoff for this mode. Inject a hardened `DnsResolver` if
//     your deployment needs more.
//   * `beginLocalLogin` uses the `_linkkeys_apis` `https=` endpoint as the
//     browser host only. `PendingLogin.userDomain` stays the identity
//     domain, so verification never binds to the discovered host
//     (`browser.dart`).
library;

import 'identity.dart';
import 'local_rp.dart';
import 'wire/codec.dart';

export 'act_as.dart';
export 'begin.dart' hide parseIdentityInput, validateCallbackScheme;
export 'browser.dart';
export 'claims.dart'
    show
        ClaimSpec,
        ClaimSigner,
        DomainKeySet,
        signClaim,
        verifyClaim,
        verifyClaimSignatures,
        maxClaimSignerDomains;
export 'complete.dart' hide maxClaimSignerDomains;
export 'crypto/aead_suite.dart';
export 'dns/dns.dart'
    show
        LinkKeysRecord,
        LinkKeysApis,
        defaultTcpPort,
        linkkeysDnsName,
        linkkeysApisDnsName,
        parseLinkKeysTxt,
        parseLinkKeysApisTxt,
        isValidFingerprint;
export 'dns/dns_resolver.dart';
export 'dns/system_dns_resolver.dart';
export 'encoding.dart';
export 'errors.dart';
export 'identity.dart';
export 'local_rp.dart' show ExpirationLevel, ExpirationStatus, LocalRp;
export 'revocation.dart';
export 'rpc/address_policy.dart';
// `fetchDomainKeys`/`redeemClaimTicket` stay internal; `completeLocalLogin`
// is the supported entry point. `BoundConnection` is exported for apps that
// want their own calls on a channel-bound connection.
export 'rpc/rpc_client.dart'
    show BoundConnection, DomainEndpoint, RpcReply, discoverDomainEndpoint;
export 'rpc/std_transport.dart';
export 'rpc/transport.dart';
export 'wire/act_as_wire.dart';
export 'wire/types.dart';

/// `check_expirations(identity, now) -> ExpirationStatus` (design doc, "SDK
/// API Shape" / "Expiration Helper"). Thin wrapper over
/// `LocalRp.checkExpirations`, taking the identity's descriptor
/// `expires_at` directly. The SDK reports facts; the app decides whether to
/// warn admins, warn users, block login, renew, or ignore.
ExpirationStatus checkExpirations(LocalRpKeyMaterial identity, DateTime now) {
  final descriptor = Codec.decodeLocalRpDescriptor(
    identity.descriptor.descriptor,
  );
  return LocalRp.checkExpirations(descriptor.expiresAt, now);
}
