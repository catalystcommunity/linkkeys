"""linkkeys_local_rp — Python SDK for LinkKeys' DNS-less local RP identity
mode (`dns-less-local-rp-design.md` at the repo root — read it first; this
package implements its "SDK API Shape" section, Python-idiomatically
adapted).

This mode lets a locally-installed app (a LAN jukebox, a desktop tool, a
self-hosted service with no public DNS) use LinkKeys for login without
running its own DNS-pinned relying party. The app's identity is the
fingerprint of a locally-generated signing key (SSH-host-key style), not a
domain.

Quickstart
----------

```python
from datetime import datetime, timezone
from linkkeys_local_rp import (
    generate_local_rp_identity, load_local_rp_identity, begin_local_login,
    complete_local_login, GenerateLocalRpIdentityConfig, BeginLocalLoginConfig,
    local_rp_identity_to_bytes, render_auto_submit_page,
    encrypted_token_from_callback,
)

# At each start of the app: load the stored identity, or make one. A stored
# identity from an SDK before the post-quantum release (Ed25519 + X25519)
# is re-keyed: save the new bundle first, then delete the old one.
config = GenerateLocalRpIdentityConfig(app_name="My LAN Jukebox", now=datetime.now(timezone.utc))
if stored_bytes is None:
    identity = generate_local_rp_identity(config)
    stored_bytes = local_rp_identity_to_bytes(identity)
else:
    loaded = load_local_rp_identity(stored_bytes, config)
    identity = loaded.identity
    if loaded.replaced_fingerprint is not None:
        stored_bytes = local_rp_identity_to_bytes(identity)  # save this first

# Per login attempt:
redirect, pending = begin_local_login(BeginLocalLoginConfig(
    key_material=identity,
    callback_url="http://jukebox.lan:8080/auth/callback",
    user_domain="example.com",
    now=datetime.now(timezone.utc),
))
# App: persist `pending` (e.g. pending.to_dict() into a server-side store),
# then send the browser the auto-submit form page (a signed request is
# several KB, too large for many proxies as a URL):
page = render_auto_submit_page(redirect.form)
#
# begin_local_login reads the `_linkkeys_apis.<domain>` TXT record and sends
# the browser to its `https=` endpoint. Pass `dns=` to inject a resolver. If
# the lookup fails, or no record has a valid `https=` value, the hand-off
# falls back to `https://<domain>`.

# On callback: the IDP sends the browser with POST to callback_url, form
# field `encrypted_token`. This cross-site POST carries no SameSite=Lax or
# SameSite=Strict cookie, so find `pending` without one (or use a
# SameSite=None; Secure cookie).
encrypted_token = encrypted_token_from_callback(body=request_body, url=request_url)
verified = complete_local_login(
    identity, pending, encrypted_token, request_url, datetime.now(timezone.utc)
)
# verified.user_id, verified.user_domain, verified.claims, ... -- session
# creation, local user records, and authorization are all the app's own
# responsibility.
```

Storage and single-use responsibilities this SDK assigns to the app
---------------------------------------------------------------------

- **Key material**: persist the bytes from `local_rp_identity_to_bytes` with
  ordinary application-secret care (same tier as a database credential or
  API key) — see `identity` module docs.
- **`PendingLogin`**: persist it (e.g. via `.to_dict()`/`.from_dict()`)
  between `begin_local_login` and `complete_local_login`, and discard it
  after one completion attempt. This package owns no storage and cannot
  enforce single-use itself.
- **Sessions, local user records, authorization**: entirely the app's. This
  package returns verified protocol facts; it never creates a session or
  writes to an app database.

Security notes
--------------

- Revoking this local RP identity at the IDP kills future logins AND any
  outstanding claim tickets immediately — but it does **not** reach into
  sessions the app already minted from a prior successful login.
- Key rotation is not supported as a continuity operation: generating a new
  identity means a new fingerprint and re-approval at every LinkKeys domain.
- Every TCP connection is bound before a request goes out: the server signs
  the TLS exporter with a key that the DNS `fp=` set pins (`rpc.py`). Domain
  keys fetched over the network are only ever trusted after DNS `fp=`
  pinning — an unpinned key can never reach the verification chain.
- Keys: ML-DSA-65 signatures and X-Wing encryption (post-quantum).
- The default DNS resolver is the OS-configured system resolver via
  `dnspython`; LAN resolver spoofing is an accepted, documented tradeoff for
  this mode. Inject a hardened `DnsResolver` if your deployment needs more.
"""

from .act_as import (
    ACT_AS_GRANT_REQUEST_TAG,
    ACT_AS_PRESENTATION_TAG,
    ACT_AS_REFRESH_REQUEST_TAG,
    ACT_AS_REFRESH_WINDOW_SECONDS,
    DEFAULT_ACT_AS_REQUEST_WINDOW_SECONDS,
    MAX_ACT_AS_REQUEST_WINDOW_SECONDS,
    ActAsError,
    ActAsPresentationResult,
    ActAsRedirect,
    ActAsRefreshResult,
    BeginActAsConfig,
    PendingActAs,
    act_as_grant_hash,
    begin_act_as,
    complete_act_as_callback,
    act_as_time,
    present_act_as,
    refresh_act_as_grant,
    sign_act_as_grant_request,
    sign_act_as_refresh_request,
    signed_act_as_grant_request_to_url_param,
)
from .begin import (
    DEFAULT_LOGIN_REQUEST_LIFETIME,
    DEFAULT_REQUESTED_CLAIMS,
    DEFAULT_REQUIRED_CLAIMS,
    BeginLocalLoginConfig,
    BeginLoginError,
    LocalLoginRedirect,
    PendingLogin,
    begin_local_login,
)
from .browser import (
    BROWSER_ROUTE_ACT_AS,
    BROWSER_ROUTE_AUTHORIZE,
    BROWSER_ROUTE_LOCAL_RP,
    ENCRYPTED_TOKEN_FIELD,
    BrowserEndpointError,
    BrowserFormPost,
    CallbackTokenMissing,
    build_browser_endpoint,
    build_browser_form_post,
    encrypted_token_from_callback,
    render_auto_submit_page,
    resolve_browser_base,
    resolve_browser_base_with_fallback,
    resolve_browser_form_post,
)
from .complete import (
    CompleteLoginError,
    IdentityMismatch,
    RequiredClaimsNotSatisfied,
    VerifiedLocalLogin,
    complete_local_login,
)
from .crypto import (
    AeadSuite,
    SigningAlgorithm,
    aead_suite_from_kdf_label,
    aead_suite_kdf_label,
    all_supported_aead_suites,
)
from .dns import DnsResolver, SystemDnsResolver
from .identity import (
    DEFAULT_LIFETIME,
    ClassicalIdentity,
    GenerateLocalRpIdentityConfig,
    IdentityError,
    LoadedLocalRpIdentity,
    LocalRpKeyMaterial,
    load_local_rp_identity,
    encryption_key_from_bytes,
    encryption_key_to_bytes,
    fingerprint_from_string,
    fingerprint_to_string,
    generate_local_rp_identity,
    local_rp_identity_from_bytes,
    local_rp_identity_to_bytes,
    signing_key_from_bytes,
    signing_key_to_bytes,
)
from .local_rp import DEFAULT_CLOCK_SKEW_SECONDS, ExpirationLevel, ExpirationStatus, LocalRpError
from .local_rp import check_expirations as _check_expirations
from .revocation import REVOCATION_QUORUM, RevocationError, verify_revocation_certificate
from .transport import AddressPolicy, StdTransport, Transport

# Re-exported so app code doesn't need to import the generated package
# directly just to name these types.
from .generated.types import (  # noqa: E402
    ActAsCredential,
    ApplicationRef,
    Claim,
    ClaimSignature,
    DomainPublicKey,
    SignedActAsGrant,
)

__all__ = [
    "generate_local_rp_identity",
    "GenerateLocalRpIdentityConfig",
    "LocalRpKeyMaterial",
    "DEFAULT_LIFETIME",
    "local_rp_identity_to_bytes",
    "local_rp_identity_from_bytes",
    "load_local_rp_identity",
    "LoadedLocalRpIdentity",
    "ClassicalIdentity",
    "signing_key_to_bytes",
    "signing_key_from_bytes",
    "encryption_key_to_bytes",
    "encryption_key_from_bytes",
    "fingerprint_to_string",
    "fingerprint_from_string",
    "begin_local_login",
    "BeginLocalLoginConfig",
    "LocalLoginRedirect",
    "PendingLogin",
    "DEFAULT_REQUESTED_CLAIMS",
    "DEFAULT_REQUIRED_CLAIMS",
    "DEFAULT_LOGIN_REQUEST_LIFETIME",
    "BROWSER_ROUTE_LOCAL_RP",
    "BROWSER_ROUTE_AUTHORIZE",
    "BROWSER_ROUTE_ACT_AS",
    "begin_act_as",
    "BeginActAsConfig",
    "ActAsRedirect",
    "PendingActAs",
    "complete_act_as_callback",
    "refresh_act_as_grant",
    "ActAsRefreshResult",
    "present_act_as",
    "ActAsPresentationResult",
    "sign_act_as_grant_request",
    "sign_act_as_refresh_request",
    "signed_act_as_grant_request_to_url_param",
    "act_as_grant_hash",
    "act_as_time",
    "ActAsError",
    "ACT_AS_GRANT_REQUEST_TAG",
    "ACT_AS_REFRESH_REQUEST_TAG",
    "ACT_AS_PRESENTATION_TAG",
    "ACT_AS_REFRESH_WINDOW_SECONDS",
    "DEFAULT_ACT_AS_REQUEST_WINDOW_SECONDS",
    "MAX_ACT_AS_REQUEST_WINDOW_SECONDS",
    "ActAsCredential",
    "ApplicationRef",
    "SignedActAsGrant",
    "BrowserEndpointError",
    "resolve_browser_base",
    "resolve_browser_base_with_fallback",
    "build_browser_endpoint",
    "BrowserFormPost",
    "build_browser_form_post",
    "resolve_browser_form_post",
    "render_auto_submit_page",
    "encrypted_token_from_callback",
    "ENCRYPTED_TOKEN_FIELD",
    "CallbackTokenMissing",
    "complete_local_login",
    "VerifiedLocalLogin",
    "check_expirations",
    "ExpirationStatus",
    "ExpirationLevel",
    "DEFAULT_CLOCK_SKEW_SECONDS",
    "Transport",
    "StdTransport",
    "AddressPolicy",
    "DnsResolver",
    "SystemDnsResolver",
    "AeadSuite",
    "aead_suite_from_kdf_label",
    "aead_suite_kdf_label",
    "all_supported_aead_suites",
    "SigningAlgorithm",
    "Claim",
    "ClaimSignature",
    "DomainPublicKey",
    "LocalRpError",
    "IdentityError",
    "BeginLoginError",
    "CompleteLoginError",
    "IdentityMismatch",
    "RequiredClaimsNotSatisfied",
    "verify_revocation_certificate",
    "RevocationError",
    "REVOCATION_QUORUM",
]


def check_expirations(identity: LocalRpKeyMaterial, now) -> ExpirationStatus:
    """`check_expirations(identity, now) -> ExpirationStatus` (design doc,
    "SDK API Shape" / "Expiration Helper"). Thin wrapper taking the
    identity's descriptor `expires_at` directly. The SDK reports facts; the
    app decides whether to warn admins, warn users, block login, renew, or
    ignore."""
    from .generated.types import LocalRpDescriptor

    descriptor = LocalRpDescriptor.from_cbor(identity.descriptor.descriptor)
    return _check_expirations(descriptor.expires_at, now)
