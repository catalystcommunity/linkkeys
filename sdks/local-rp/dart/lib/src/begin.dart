// `beginLocalLogin` (design doc: "SDK API Shape", "Flow" steps 4-6).
//
// It generates a fresh nonce/state, builds and signs a `LocalRpLoginRequest`
// around the identity's already-signed descriptor, and returns the browser
// form POST (D8) plus the pending-login state the app must persist and
// treat as single-use. The signed request is about 9 KB (ML-DSA-65), so the
// app sends the browser with an auto-submitted form POST
// ([BeginResult.form], [renderAutoSubmitPage]). The GET redirect URL is
// still returned; it works only where the URL length is not limited.
//
// The signing work is pure/offline. The one network touch is a DNS TXT
// lookup of `_linkkeys_apis.<userDomain>` to discover the browser-facing
// HTTPS endpoint (the identity domain is a trust domain, not necessarily the
// host serving the login routes -- see `browser.dart`). The resolver is
// injectable via [BeginLocalLoginConfig.dns]; on any discovery failure the
// redirect falls back to `https://<userDomain>`.
library;

import 'dart:typed_data';

import 'browser.dart';
import 'complete.dart' show defaultDnsResolver;
import 'crypto/crypto.dart';
import 'dns/dns_resolver.dart';
import 'encoding.dart';
import 'errors.dart';
import 'identity.dart';
import 'local_rp.dart';
import 'rfc3339.dart';

/// Default requested claims when the caller doesn't specify any (design
/// doc, "Default Claim Set").
const List<String> defaultRequestedClaims = ['display_name', 'email', 'handle'];

/// Default required claims (design doc, "Default Claim Set").
const List<String> defaultRequiredClaims = ['handle'];

/// Default login-request lifetime: short-lived, matching the callback's own
/// short default lifetime.
const Duration defaultLoginRequestLifetime = Duration(minutes: 5);

/// Input to [beginLocalLogin]. Big-config, single class.
class BeginLocalLoginConfig {
  final LocalRpKeyMaterial keyMaterial;
  final String callbackUrl;

  /// A LinkKeys login or domain. A full login adds a username hint.
  final String userDomain;
  final List<String>? requestedClaims;
  final List<String>? requiredClaims;
  final Duration? requestLifetime;
  final DateTime now;

  /// The DNS TXT lookup seam for browser endpoint discovery
  /// (`_linkkeys_apis.<userDomain>`, its `https=` endpoint). Defaults to
  /// [defaultDnsResolver] when null, same as `CompleteLocalLoginConfig.dns`.
  final DnsResolver? dns;

  const BeginLocalLoginConfig({
    required this.keyMaterial,
    required this.callbackUrl,
    required this.userDomain,
    this.requestedClaims,
    this.requiredClaims,
    this.requestLifetime,
    required this.now,
    this.dns,
  });
}

/// The GET redirect URL of the login request (`?signed_request=`). Prefer
/// [BeginResult.form]: the URL is long. This SDK never performs the
/// redirect itself.
class LocalLoginRedirect {
  final String redirectUrl;
  const LocalLoginRedirect(this.redirectUrl);
}

/// The state [beginLocalLogin] returns for the app to persist (e.g. in a
/// server-side session tied to the browser) and pass unchanged to
/// `completeLocalLogin`. **Single-use**: the app must discard it after one
/// completion attempt.
class PendingLogin {
  final Uint8List nonce;
  final Uint8List state;
  final String userDomain;
  final String callbackUrl;

  /// The claim types this login required. `completeLocalLogin` re-checks
  /// this set against the redemption's verified claims -- it must
  /// round-trip through whatever storage the app persists [PendingLogin]
  /// in, so a login that began requiring e.g. `handle` can't complete
  /// without it just because the requirement was forgotten between `begin`
  /// and `complete`.
  final List<String> requiredClaims;

  const PendingLogin({
    required this.nonce,
    required this.state,
    required this.userDomain,
    required this.callbackUrl,
    required this.requiredClaims,
  });
}

class BeginResult {
  final LocalLoginRedirect redirect;
  final PendingLogin pending;

  /// The form POST to `/auth/local-rp` (fields `signed_request` and an
  /// optional `username`). Serve [renderAutoSubmitPage] of it.
  final BrowserForm form;
  const BeginResult(this.redirect, this.pending, this.form);
}

/// Internal: shared with `act_as.dart`. Not exported from the package.
void validateCallbackScheme(String url) {
  if (!(url.startsWith('http://') || url.startsWith('https://'))) {
    throw SdkException(
      SdkExceptionKind.invalidInput,
      'callback_url must be http:// or https://, got: $url',
    );
  }
}

/// Internal: parse a `username@domain` or `domain` identity input, as
/// [beginLocalLogin] does. Shared with `act_as.dart`. Not exported from the
/// package.
({String? username, String domain}) parseIdentityInput(String value) {
  final identity = value.trim();
  if (identity.isEmpty ||
      identity.codeUnits.any((c) => c > 127) ||
      '@'.allMatches(identity).length > 1) {
    throw SdkException(
      SdkExceptionKind.invalidInput,
      'identity must be a username@domain or a domain',
    );
  }
  final separator = identity.indexOf('@');
  final username = separator >= 0 ? identity.substring(0, separator) : null;
  final domain = separator >= 0 ? identity.substring(separator + 1) : identity;
  if (username != null &&
      !RegExp(
        r"^(?!\.)(?!.*\.\.)[A-Za-z0-9!#$%&'*+\-/=?^_`{|}~.]{1,64}(?<!\.)$",
      ).hasMatch(username)) {
    throw SdkException(
      SdkExceptionKind.invalidInput,
      'identity must be a username@domain or a domain',
    );
  }
  final match = RegExp(r'^([^:]+)(?::([0-9]+))?$').firstMatch(domain);
  final host = match?.group(1) ?? '';
  final portText = match?.group(2);
  final port = portText == null ? null : int.tryParse(portText);
  final validHost =
      host.length <= 253 &&
      (host.contains('.') || port != null) &&
      host
          .split('.')
          .every(
            (label) =>
                label.isNotEmpty &&
                label.length <= 63 &&
                RegExp(r'^(?!-)[A-Za-z0-9-]+(?<!-)$').hasMatch(label),
          );
  if (!validHost ||
      domain.length > 259 ||
      (portText != null && port == null) ||
      (port != null && (port < 1 || port > 65535))) {
    throw SdkException(
      SdkExceptionKind.invalidInput,
      'identity must be a username@domain or a domain',
    );
  }
  return (username: username, domain: domain.toLowerCase());
}

/// `begin_local_login(config) -> (LocalLoginRedirect, PendingLogin)` (design
/// doc, "SDK API Shape"). Generates a fresh nonce/state, builds and signs a
/// `LocalRpLoginRequest` around the identity's descriptor, and returns the
/// form POST (and its GET URL) plus the pending-login state.
///
/// The host comes from `_linkkeys_apis.<userDomain>` discovery
/// ([resolveBrowserForm], with a fallback to the identity domain
/// itself); [PendingLogin.userDomain] stays the identity domain --
/// verification is bound to it, never to the discovered service host.
Future<BeginResult> beginLocalLogin(BeginLocalLoginConfig config) async {
  validateCallbackScheme(config.callbackUrl);
  final identity = parseIdentityInput(config.userDomain);

  final nonce = Crypto.randomBytes(32);
  final state = Crypto.randomBytes(32);

  final requestedClaims = config.requestedClaims ?? defaultRequestedClaims;
  final requiredClaims = config.requiredClaims ?? defaultRequiredClaims;
  final lifetime = config.requestLifetime ?? defaultLoginRequestLifetime;
  final issuedAt = Rfc3339.wholeSeconds(config.now);
  final expiresAt = Rfc3339.wholeSeconds(config.now.add(lifetime));

  final request = LocalRp.buildLocalRpLoginRequest(
    config.keyMaterial.descriptor,
    config.callbackUrl,
    nonce,
    state,
    requestedClaims,
    requiredClaims,
    issuedAt,
    expiresAt,
  );
  final signed = await LocalRp.signLocalRpLoginRequest(
    request,
    config.keyMaterial.signingPrivateKey,
  );

  final encoded = signedLocalRpLoginRequestToUrlParam(signed);

  // Begin route: POST /auth/local-rp (form fields signed_request and
  // username), or GET with the same query parameters. The host comes from
  // `_linkkeys_apis.<domain>` discovery (with a fallback to the identity
  // domain itself).
  final dns = config.dns ?? defaultDnsResolver();
  final form = await resolveBrowserForm(
    dns,
    identity.domain,
    browserRouteLocalRp,
    encoded,
    username: identity.username,
  );

  return BeginResult(
    LocalLoginRedirect(form.getUrl),
    PendingLogin(
      nonce: nonce,
      state: state,
      userDomain: identity.domain,
      callbackUrl: config.callbackUrl,
      requiredClaims: requiredClaims,
    ),
    form,
  );
}
