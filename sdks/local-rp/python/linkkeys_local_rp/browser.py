"""Browser endpoint discovery: resolve an identity domain's browser-facing
HTTPS base from its `_linkkeys_apis` TXT record, and build browser route
URLs against it. Mirrors `sdks/local-rp/go/browser.go`.

The identity domain (the domain the user selected, e.g. `todandlorna.com`)
is a trust and discovery domain. It is not necessarily the host that serves
the browser login routes -- the `https=` endpoint of
`_linkkeys_apis.<identity-domain>` is (docs/spec/trust-and-anchors.md:
"`https=` is the browser-facing endpoint"). These helpers are shared by
`begin_local_login` (route `BROWSER_ROUTE_LOCAL_RP`) and by regular-RP
application glue (route `BROWSER_ROUTE_AUTHORIZE`), so discovery is
implemented once.
"""

from __future__ import annotations

import html
from dataclasses import dataclass, field
from typing import Dict, Optional, Union
from urllib.parse import SplitResult, parse_qs, urlencode, urlsplit, urlunsplit

from . import dns as dns_mod

# The browser route for the DNS-less local-RP login flow.
BROWSER_ROUTE_LOCAL_RP = "/auth/local-rp"

# The browser route for the regular (domain-keyed) RP login flow.
BROWSER_ROUTE_AUTHORIZE = "/auth/authorize"

# The browser route where a grantee asks the user for an act-as grant.
BROWSER_ROUTE_ACT_AS = "/auth/act-as"


class BrowserEndpointError(Exception):
    """A browser base or route is not usable, or no `_linkkeys_apis` record
    yields a valid `https=` base."""


def _validate_browser_base(base: str) -> SplitResult:
    """Check that `base` is a usable https browser base URL: parseable,
    https scheme, a host, an optional path prefix, and nothing else. A TXT
    record value must never smuggle in userinfo, a query, a fragment, or
    (via `parse_linkkeys_apis_txt`'s unconditional `https://` prefix plus
    this check) a non-HTTPS scheme."""
    try:
        u = urlsplit(base)
        _ = u.port  # raises ValueError on a malformed port
    except ValueError as e:
        raise BrowserEndpointError(f"browser base {base!r} is not a valid URL: {e}") from e
    if u.scheme != "https":
        raise BrowserEndpointError(f"browser base {base!r} must use https")
    if not u.hostname:
        raise BrowserEndpointError(f"browser base {base!r} has no host")
    if u.username is not None or u.password is not None or u.query or u.fragment or "?" in base or "#" in base:
        raise BrowserEndpointError(f"browser base {base!r} must be host[:port][/path] only")
    return u


def resolve_browser_base(dns: dns_mod.DnsResolver, identity_domain: str) -> str:
    """Resolve `identity_domain`'s browser-facing HTTPS base URL (e.g.
    `https://linkkeys.todandlorna.com` or
    `https://login.example.com/linkkeys`) from its
    `_linkkeys_apis.<identity_domain>` TXT record.

    Selects the first LinkKeys v1 record whose `https=` endpoint is a valid
    browser base; invalid TXT records and records without `https=` are
    skipped. Raises when the lookup fails (the resolver's own exception
    propagates) or when no record yields a valid base
    (`BrowserEndpointError`) -- the caller decides the fallback
    (`begin_local_login` falls back to `https://<identity_domain>`).

    The resolved base is a service location only. Identity verification
    stays bound to the identity domain -- never bind trust decisions to the
    host this returns."""
    name = dns_mod.linkkeys_apis_dns_name(identity_domain)
    for txt in dns.txt_lookup(name):
        try:
            https_base = dns_mod.parse_linkkeys_apis_txt(txt).https_base
        except dns_mod.DnsParseError:
            continue
        if https_base is None:
            continue
        try:
            _validate_browser_base(https_base)
        except BrowserEndpointError:
            continue
        return https_base
    raise BrowserEndpointError(f"no usable {name} TXT record with an https= endpoint")


def build_browser_endpoint(browser_base: str, route: str, signed_request: str) -> str:
    """Build the full browser URL for `route` (e.g. `BROWSER_ROUTE_LOCAL_RP`)
    under `browser_base`, carrying `signed_request` as the `signed_request`
    query parameter. A path prefix in the base is preserved: base
    `https://login.example.com/linkkeys` and route `/auth/local-rp` produce
    `https://login.example.com/linkkeys/auth/local-rp?...`.

    The URL is assembled with `urllib.parse`. `signed_request` values are
    URL-param-encoded (unpadded base64url) by construction, so query
    encoding passes them through byte-identically."""
    u = _validate_browser_base(browser_base)
    if not route.startswith("/"):
        raise BrowserEndpointError(f"route {route!r} must start with /")
    path = u.path.rstrip("/") + route
    return urlunsplit((u.scheme, u.netloc, path, urlencode({"signed_request": signed_request}), ""))


def resolve_browser_base_with_fallback(dns: dns_mod.DnsResolver, identity_domain: str) -> str:
    """`resolve_browser_base`, or `https://<identity_domain>` when discovery
    fails for any reason."""
    try:
        return resolve_browser_base(dns, identity_domain)
    except Exception:  # noqa: BLE001 - any lookup/selection failure falls back, as in Go
        return f"https://{identity_domain}"


def resolve_browser_endpoint(dns: dns_mod.DnsResolver, identity_domain: str, route: str, signed_request: str) -> str:
    """The begin-flow composition: discover the identity domain's browser
    base and build the route URL, falling back to `https://<identity_domain>`
    when DNS lookup fails, no valid record carries `https=`, or the
    discovered base is invalid. The fallback preserves the pre-discovery
    behavior, so a domain that serves its browser routes at the apex keeps
    working without a `_linkkeys_apis` record."""
    return build_browser_endpoint(resolve_browser_base_with_fallback(dns, identity_domain), route, signed_request)


# ---------------------------------------------------------------------
# Form POST hand-offs (docs/post-quantum-migration.md, D8)
# ---------------------------------------------------------------------
#
# A post-quantum signed request or sealed token is several KB of base64.
# Many proxies limit a request line to 8 KB, and a URL goes into logs and
# browser history. So the browser carries these values in form bodies:
#
# - Entry: the app sends the browser with `POST` to the IDP route (form
#   fields `signed_request` and an optional `username`). GET still works for
#   small requests.
# - Return: the IDP sends the browser with `POST` to `callback_url`, form
#   field `encrypted_token`. This is a cross-site top-level POST, so the
#   browser does not send `SameSite=Lax` or `SameSite=Strict` cookies with
#   it. Keep pending-login state where it does not need such a cookie, or
#   use `SameSite=None; Secure`.

# The form field of the sealed callback token.
ENCRYPTED_TOKEN_FIELD = "encrypted_token"


class CallbackTokenMissing(Exception):
    """The callback request carries no `encrypted_token`."""


@dataclass
class BrowserFormPost:
    """A browser form POST: the target URL and the hidden fields
    (`application/x-www-form-urlencoded`, in order)."""

    action: str
    fields: Dict[str, str] = field(default_factory=dict)
    method: str = "POST"


def build_browser_form_post(
    browser_base: str, route: str, signed_request: str, username: Optional[str] = None
) -> BrowserFormPost:
    """The form POST for `route` under `browser_base`: fields
    `signed_request` and, when given, `username`. The path prefix of the
    base is kept, as in `build_browser_endpoint`."""
    u = _validate_browser_base(browser_base)
    if not route.startswith("/"):
        raise BrowserEndpointError(f"route {route!r} must start with /")
    action = urlunsplit((u.scheme, u.netloc, u.path.rstrip("/") + route, "", ""))
    fields = {"signed_request": signed_request}
    if username is not None:
        fields["username"] = username
    return BrowserFormPost(action=action, fields=fields)


def resolve_browser_form_post(
    dns: dns_mod.DnsResolver,
    identity_domain: str,
    route: str,
    signed_request: str,
    username: Optional[str] = None,
) -> BrowserFormPost:
    """`build_browser_form_post` against the discovered browser base, with
    the same fallback as `resolve_browser_endpoint`."""
    base = resolve_browser_base_with_fallback(dns, identity_domain)
    return build_browser_form_post(base, route, signed_request, username)


def render_auto_submit_page(
    form: BrowserFormPost,
    *,
    script_nonce: Optional[str] = None,
    lang: str = "en",
    title: str = "Continue to sign in",
    message: str = "Select Continue if this page does not change.",
    continue_label: str = "Continue",
) -> str:
    """A complete HTML page that posts `form` at once. Without JavaScript,
    the person selects the Continue button. Every value is HTML-escaped.
    The app supplies localized text; the defaults are English. Set
    `script_nonce` when the page has a `script-src 'nonce-...'` policy.
    Serve the page with `Cache-Control: no-store`."""
    scheme = urlsplit(form.action).scheme
    if scheme not in ("https", "http"):
        raise BrowserEndpointError("form action must be an http or https URL")

    def esc(value: str) -> str:
        return html.escape(value, quote=True)

    inputs = "".join(
        f'<input type="hidden" name="{esc(name)}" value="{esc(value)}">' for name, value in form.fields.items()
    )
    nonce = "" if script_nonce is None else f' nonce="{esc(script_nonce)}"'
    return "".join(
        [
            "<!DOCTYPE html>\n",
            f'<html lang="{esc(lang)}"><head><meta charset="utf-8">',
            '<meta name="viewport" content="width=device-width, initial-scale=1">',
            f"<title>{esc(title)}</title></head><body>",
            f'<form id="linkkeys-handoff" method="post" action="{esc(form.action)}">',
            inputs,
            f"<p>{esc(message)}</p>",
            f'<button type="submit">{esc(continue_label)}</button></form>',
            f'<script{nonce}>document.getElementById("linkkeys-handoff").submit();</script>',
            "</body></html>\n",
        ]
    )


def encrypted_token_from_callback(
    body: Union[str, bytes, None] = None, url: Optional[str] = None
) -> str:
    """The sealed token of a callback request. A POST callback carries it in
    the form body (`application/x-www-form-urlencoded`, field
    `encrypted_token`). For one release a GET callback with
    `?encrypted_token=` also works. Give the raw body and/or the request
    URL. The body wins when both carry a token. Raises
    `CallbackTokenMissing` when neither carries one."""
    if body is not None:
        text = body.decode("utf-8", errors="strict") if isinstance(body, bytes) else body
        values = parse_qs(text, keep_blank_values=False).get(ENCRYPTED_TOKEN_FIELD)
        if values:
            return values[0]
    if url is not None:
        values = parse_qs(urlsplit(url).query, keep_blank_values=False).get(ENCRYPTED_TOKEN_FIELD)
        if values:
            return values[0]
    raise CallbackTokenMissing(f"the callback carries no {ENCRYPTED_TOKEN_FIELD}")
