"""`begin_local_login` (design doc: "SDK API Shape", "Flow" steps 4-6).
Mirrors `sdks/local-rp/go/begin.go`.

It generates a fresh nonce/state, builds and signs a `LocalRpLoginRequest`
around the identity's already-signed descriptor, and returns the browser
hand-off (a form POST, and a redirect URL for small requests) plus the
pending-login state the app must persist and treat as single-use.

The signing work is pure/offline. The one network touch is a DNS TXT lookup
of `_linkkeys_apis.<user_domain>` to discover the browser-facing HTTPS
endpoint (the identity domain is a trust domain, not necessarily the host
serving the login routes). The resolver is injectable via
`BeginLocalLoginConfig.dns`; on any discovery failure the redirect falls
back to `https://<user_domain>`.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import List, Optional
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from . import encoding, local_rp
from .browser import (
    BROWSER_ROUTE_LOCAL_RP,
    BrowserFormPost,
    resolve_browser_base_with_fallback,
    build_browser_endpoint,
    build_browser_form_post,
)
from .dns import DnsResolver
from .identity import LocalRpKeyMaterial
from .timeutil import to_utc

# Default requested claims when the caller doesn't specify any (design doc,
# "Default Claim Set"): a usable "identity" out of the box with zero claim
# configuration.
DEFAULT_REQUESTED_CLAIMS = ["display_name", "email", "handle"]
# Default required claims (design doc, "Default Claim Set").
DEFAULT_REQUIRED_CLAIMS = ["handle"]
# Default login-request lifetime: short-lived, matching the callback's own
# short default lifetime (design doc: "callback lifetime is short, default
# 5 minutes").
DEFAULT_LOGIN_REQUEST_LIFETIME = timedelta(minutes=5)


class BeginLoginError(Exception):
    pass


@dataclass
class BeginLocalLoginConfig:
    """Input to `begin_local_login`.

    `user_domain` accepts a full login or a bare domain. A full login adds a
    username hint. A bare domain selects only the IDP.

    `dns` is the DNS TXT lookup seam for browser endpoint discovery
    (`_linkkeys_apis.<user_domain>`, its `https=` endpoint). Defaults to
    `dns.SystemDnsResolver()` when `None`, same as `complete_local_login`'s
    `dns` argument.
    """

    key_material: LocalRpKeyMaterial
    callback_url: str
    user_domain: str
    now: datetime
    requested_claims: Optional[List[str]] = None
    required_claims: Optional[List[str]] = None
    request_lifetime: Optional[timedelta] = None
    dns: Optional[DnsResolver] = None


@dataclass
class LocalLoginRedirect:
    """Where the app sends the user's browser. The SDK never performs the
    hand-off itself (design doc: "Browser-only Flow").

    A post-quantum signed request is several KB, so prefer `form`: a form
    POST to `/auth/local-rp` (fields `signed_request` and, for a full login,
    `username`). Render it with `browser.render_auto_submit_page`. Many
    proxies refuse a request line over 8 KB, so `redirect_url` (the same
    values in a GET query) works only for small requests."""

    redirect_url: str
    form: BrowserFormPost


@dataclass
class PendingLogin:
    """The state `begin_local_login` returns for the app to persist (e.g.
    in a server-side session tied to the browser) and pass unchanged to
    `complete_local_login`. **Single-use**: the app must discard it after
    one completion attempt — this package owns no storage and cannot
    enforce that itself.

    `required_claims` is retained (not just `nonce`/`state`/`user_domain`/
    `callback_url`) so `complete_local_login` can enforce, against the
    REDEEMED claims, exactly the claim types this login actually demanded —
    an IDP that omits a required claim (or returns none at all) must not be
    able to complete the login just because the caller forgot to re-check."""

    nonce: bytes
    state: bytes
    user_domain: str
    callback_url: str
    required_claims: List[str]

    def to_dict(self) -> dict:
        """JSON-safe serialization helper (bytes -> hex) so apps can persist
        this in an ordinary JSON session store without inventing their own
        encoding."""
        return {
            "nonce": self.nonce.hex(),
            "state": self.state.hex(),
            "user_domain": self.user_domain,
            "callback_url": self.callback_url,
            "required_claims": list(self.required_claims),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "PendingLogin":
        return cls(
            nonce=bytes.fromhex(data["nonce"]),
            state=bytes.fromhex(data["state"]),
            user_domain=data["user_domain"],
            callback_url=data["callback_url"],
            required_claims=list(data.get("required_claims", [])),
        )


def _default_dns_resolver() -> DnsResolver:
    from .dns import SystemDnsResolver

    return SystemDnsResolver()


def _validate_callback_scheme(url: str) -> None:
    if not (url.startswith("http://") or url.startswith("https://")):
        raise BeginLoginError(f"callback_url must be http:// or https://, got: {url!r}")


def _parse_identity_input(value: str) -> "tuple[Optional[str], str]":
    identity = value.strip()
    if not identity.isascii() or identity.count("@") > 1:
        raise BeginLoginError("identity must be a username@domain or a domain")
    username, separator, domain = identity.partition("@")
    if not separator:
        domain, username = username, None
    elif not re.fullmatch(r"(?!\.)(?!.*\.\.)[A-Za-z0-9!#$%&'*+\-/=?^_`{|}~.]{1,64}(?<!\.)", username):
        raise BeginLoginError("identity must be a username@domain or a domain")
    match = re.fullmatch(r"([^:]+)(?::([0-9]+))?", domain)
    host = match.group(1) if match else ""
    port = int(match.group(2)) if match and match.group(2) else None
    labels = host.split(".")
    valid_host = len(host) <= 253 and ("." in host or port is not None) and all(
        1 <= len(label) <= 63 and re.fullmatch(r"(?!-)[A-Za-z0-9-]+(?<!-)", label)
        for label in labels
    )
    if not valid_host or len(domain) > 259 or (port is not None and not 1 <= port <= 65535):
        raise BeginLoginError("identity must be a username@domain or a domain")
    return username, domain.lower()


def begin_local_login(config: BeginLocalLoginConfig) -> "tuple[LocalLoginRedirect, PendingLogin]":
    """`begin_local_login(config) -> (LocalLoginRedirect, PendingLogin)`
    (design doc, "SDK API Shape"). Generates a fresh nonce/state, builds and
    signs a `LocalRpLoginRequest` (envelope + `linkkeys-local-rp-login-request-v1alpha`
    context) around the identity's descriptor, and returns the full redirect
    URL for the user's LinkKeys domain plus the pending-login state.

    The redirect host comes from a `_linkkeys_apis` DNS TXT lookup (see the
    module docs). The lookup never fails the call: on any discovery failure
    the redirect falls back to `https://<user_domain>`."""
    _validate_callback_scheme(config.callback_url)
    username, domain = _parse_identity_input(config.user_domain)

    nonce = os.urandom(32)
    state = os.urandom(32)

    requested_claims = config.requested_claims if config.requested_claims is not None else list(
        DEFAULT_REQUESTED_CLAIMS
    )
    required_claims = config.required_claims if config.required_claims is not None else list(DEFAULT_REQUIRED_CLAIMS)
    lifetime = config.request_lifetime if config.request_lifetime is not None else DEFAULT_LOGIN_REQUEST_LIFETIME
    issued_at = to_utc(config.now)
    expires_at = to_utc(config.now + lifetime)

    request = local_rp.build_local_rp_login_request(
        config.key_material.descriptor,
        config.callback_url,
        nonce,
        state,
        requested_claims,
        required_claims,
        issued_at,
        expires_at,
    )
    signed = local_rp.sign_local_rp_login_request(request, config.key_material.signing_private_key)

    encoded = encoding.signed_local_rp_login_request_to_url_param(signed)

    # Begin route: `POST /auth/local-rp` with form fields `signed_request`
    # and `username` (D8); `GET /auth/local-rp?signed_request=<...>` still
    # works for small requests. The host comes from
    # `_linkkeys_apis.<user_domain>` discovery (with a fallback to the
    # identity domain itself); `PendingLogin.user_domain` stays the identity
    # domain — verification is bound to it, never to the discovered service
    # host.
    dns = config.dns if config.dns is not None else _default_dns_resolver()
    base = resolve_browser_base_with_fallback(dns, domain)
    redirect_url = build_browser_endpoint(base, BROWSER_ROUTE_LOCAL_RP, encoded)
    if username is not None:
        parts = urlsplit(redirect_url)
        query = parse_qsl(parts.query, keep_blank_values=True) + [("username", username)]
        redirect_url = urlunsplit(parts._replace(query=urlencode(query)))
    form = build_browser_form_post(base, BROWSER_ROUTE_LOCAL_RP, encoded, username)

    return (
        LocalLoginRedirect(redirect_url=redirect_url, form=form),
        PendingLogin(
            nonce=nonce,
            state=state,
            user_domain=domain,
            callback_url=config.callback_url,
            required_claims=required_claims,
        ),
    )
