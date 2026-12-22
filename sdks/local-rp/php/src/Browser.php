<?php

declare(strict_types=1);

namespace LinkKeys\LocalRp;

/**
 * Browser endpoint discovery: resolve an identity domain's browser-facing
 * HTTPS base from its `_linkkeys_apis` TXT record, and build browser route
 * URLs against it. Mirrors `sdks/local-rp/go/browser.go`.
 *
 * The identity domain (the domain the user selected, e.g. `todandlorna.com`)
 * is a trust and discovery domain. It is not necessarily the host that
 * serves the browser login routes — the `https=` endpoint of
 * `_linkkeys_apis.<identity-domain>` is (docs/spec/trust-and-anchors.md:
 * "`https=` is the browser-facing endpoint"). These helpers are shared by
 * {@see Begin::beginLocalLogin} (route {@see Browser::ROUTE_LOCAL_RP}) and
 * by regular-RP application glue (route {@see Browser::ROUTE_AUTHORIZE}), so
 * discovery is implemented once.
 */
final class Browser
{
    /** The browser route for the DNS-less local-RP login flow. */
    public const ROUTE_LOCAL_RP = '/auth/local-rp';

    /** The browser route for the regular (domain-keyed) RP login flow. */
    public const ROUTE_AUTHORIZE = '/auth/authorize';

    /** The browser route where a grantee asks the user for an act-as grant. */
    public const ROUTE_ACT_AS = '/auth/act-as';

    /**
     * Check that `$base` is a usable https browser base URL: parseable,
     * https scheme, a host, an optional path prefix, and nothing else. A
     * TXT record value must never smuggle in userinfo, a query, a fragment,
     * or (via {@see Dns::parseLinkKeysApisTxt}'s unconditional `https://`
     * prefix plus this check) a non-HTTPS scheme.
     *
     * @return array{scheme: string, host: string, port?: int, path?: string}
     */
    private static function validateBrowserBase(string $base): array
    {
        $u = parse_url($base);
        if ($u === false) {
            throw new \InvalidArgumentException("browser base \"{$base}\" is not a valid URL");
        }
        if (($u['scheme'] ?? '') !== 'https') {
            throw new \InvalidArgumentException("browser base \"{$base}\" must use https");
        }
        if (($u['host'] ?? '') === '') {
            throw new \InvalidArgumentException("browser base \"{$base}\" has no host");
        }
        if (isset($u['user']) || isset($u['pass']) || isset($u['query']) || isset($u['fragment'])
            || str_contains($base, '?') || str_contains($base, '#')) {
            throw new \InvalidArgumentException("browser base \"{$base}\" must be host[:port][/path] only");
        }
        return $u;
    }

    /**
     * Resolve `$identityDomain`'s browser-facing HTTPS base URL (e.g.
     * `https://linkkeys.todandlorna.com` or
     * `https://login.example.com/linkkeys`) from its
     * `_linkkeys_apis.<identityDomain>` TXT record.
     *
     * Selects the first LinkKeys v1 record whose `https=` endpoint is a
     * valid browser base; invalid TXT records and records without `https=`
     * are skipped. Throws when the lookup fails (the resolver's own
     * exception propagates) or when no record yields a valid base
     * ({@see DnsParseError} with kind `MISSING_APIS_ENDPOINT`) — the caller
     * decides the fallback ({@see Begin::beginLocalLogin} falls back to
     * `https://<identityDomain>`).
     *
     * The resolved base is a service location only. Identity verification
     * stays bound to the identity domain — never bind trust decisions to
     * the host this returns.
     */
    public static function resolveBrowserBase(DnsResolver $dns, string $identityDomain): string
    {
        $name = Dns::linkkeysApisDnsName($identityDomain);
        foreach ($dns->txtLookup($name) as $txt) {
            try {
                $httpsBase = Dns::parseLinkKeysApisTxt($txt)['https_base'];
            } catch (DnsParseError $e) {
                continue;
            }
            if ($httpsBase === null) {
                continue;
            }
            try {
                self::validateBrowserBase($httpsBase);
            } catch (\InvalidArgumentException $e) {
                continue;
            }
            return $httpsBase;
        }
        throw new DnsParseError(DnsParseError::MISSING_APIS_ENDPOINT, "no usable {$name} TXT record with an https= endpoint");
    }

    /**
     * Build the full browser URL for `$route` (e.g. {@see Browser::ROUTE_LOCAL_RP})
     * under `$browserBase`, carrying `$signedRequest` as the `signed_request`
     * query parameter. A path prefix in the base is preserved: base
     * `https://login.example.com/linkkeys` and route `/auth/local-rp`
     * produce `https://login.example.com/linkkeys/auth/local-rp?...`.
     *
     * The URL is assembled from `parse_url()` parts plus
     * `http_build_query()`. `signed_request` values are URL-param-encoded
     * (unpadded base64url) by construction, so RFC 3986 query encoding
     * passes them through byte-identically.
     */
    public static function buildBrowserEndpoint(string $browserBase, string $route, string $signedRequest): string
    {
        $u = self::validateBrowserBase($browserBase);
        if (!str_starts_with($route, '/')) {
            throw new \InvalidArgumentException("route \"{$route}\" must start with /");
        }
        $path = rtrim($u['path'] ?? '', '/') . $route;
        $query = http_build_query(['signed_request' => $signedRequest], '', '&', PHP_QUERY_RFC3986);
        return self::unparseUrl($u, $path, $query);
    }

    /** The form field that carries the signed request in a browser POST. */
    public const SIGNED_REQUEST_FIELD = 'signed_request';
    /** The optional form field that carries the username hint. */
    public const USERNAME_FIELD = 'username';
    /** The form field of the sealed token in the IDP's POST to the callback URL. */
    public const ENCRYPTED_TOKEN_FIELD = 'encrypted_token';

    /**
     * The form POST for `$route` under `$browserBase` (the same base and
     * path rules as {@see self::buildBrowserEndpoint}), D8. A post-quantum
     * signed request is 10 KB or more, which is too long for a URL on many
     * proxies, so the browser sends it in a form body.
     */
    public static function buildBrowserForm(string $browserBase, string $route, string $signedRequest, ?string $username = null): BrowserForm
    {
        $u = self::validateBrowserBase($browserBase);
        if (!str_starts_with($route, '/')) {
            throw new \InvalidArgumentException("route \"{$route}\" must start with /");
        }
        $action = self::unparseUrl($u, rtrim($u['path'] ?? '', '/') . $route, '');
        $fields = [[self::SIGNED_REQUEST_FIELD, $signedRequest]];
        if ($username !== null && $username !== '') {
            $fields[] = [self::USERNAME_FIELD, $username];
        }
        return new BrowserForm($action, $fields);
    }

    /**
     * The value of `$field` in an `application/x-www-form-urlencoded`
     * body, or null when the field is not there. Use it in the callback
     * handler to read {@see self::ENCRYPTED_TOKEN_FIELD} from the IDP's POST
     * body (or use `$_POST['encrypted_token']`).
     */
    public static function formField(string $body, string $field): ?string
    {
        foreach (explode('&', $body) as $pair) {
            if ($pair === '') {
                continue;
            }
            $parts = explode('=', $pair, 2);
            if (urldecode($parts[0]) === $field) {
                return urldecode($parts[1] ?? '');
            }
        }
        return null;
    }

    /**
     * The begin-flow base: the identity domain's discovered browser base,
     * or `https://<identityDomain>` when DNS lookup fails, no valid record
     * carries `https=`, or the discovered base is invalid. The fallback
     * keeps a domain that serves its browser routes at the apex working
     * without a `_linkkeys_apis` record.
     */
    public static function browserBaseOrApex(DnsResolver $dns, string $identityDomain): string
    {
        try {
            return self::resolveBrowserBase($dns, $identityDomain);
        } catch (\Throwable $e) {
            // Any lookup/selection failure falls back, as in Go.
            return 'https://' . $identityDomain;
        }
    }

    /**
     * The GET URL for `$route` under the discovered base (or the apex
     * fallback). Prefer {@see self::buildBrowserForm}: GET works only for
     * small requests.
     */
    public static function resolveBrowserEndpoint(DnsResolver $dns, string $identityDomain, string $route, string $signedRequest): string
    {
        return self::buildBrowserEndpoint(self::browserBaseOrApex($dns, $identityDomain), $route, $signedRequest);
    }

    /**
     * Reassemble a URL from `parse_url()` authority parts with a replaced
     * path and query. Only scheme/host/port are taken from `$u`; callers
     * have already rejected userinfo and fragments.
     *
     * @param array{scheme: string, host: string, port?: int} $u
     */
    public static function unparseUrl(array $u, string $path, string $query): string
    {
        $authority = $u['host'] . (isset($u['port']) ? ':' . $u['port'] : '');
        return $u['scheme'] . '://' . $authority . $path . ($query === '' ? '' : '?' . $query);
    }
}

/**
 * A browser form POST to an IDP route (docs/post-quantum-migration.md, D8):
 * `POST <action>`, `application/x-www-form-urlencoded`, with `fields`.
 */
final class BrowserForm
{
    /** The absolute https URL of the route, with no query. */
    public string $action;
    /** @var array<int, array{0: string, 1: string}> Fields in order: `signed_request`, then `username` if set. */
    public array $fields;

    /** @param array<int, array{0: string, 1: string}> $fields */
    public function __construct(string $action, array $fields)
    {
        $this->action = $action;
        $this->fields = $fields;
    }

    /** The fields as a name => value map. */
    public function fieldMap(): array
    {
        $out = [];
        foreach ($this->fields as [$name, $value]) {
            $out[$name] = $value;
        }
        return $out;
    }

    /**
     * A small HTML page that posts the form when it loads. Without
     * JavaScript (or when a Content-Security-Policy blocks inline scripts),
     * the person selects "Continue". Serve it with `Cache-Control: no-store`:
     * it holds a signed request.
     */
    public function autoSubmitHtml(): string
    {
        $e = fn (string $v): string => htmlspecialchars($v, ENT_QUOTES | ENT_HTML5 | ENT_SUBSTITUTE, 'UTF-8');
        $inputs = '';
        foreach ($this->fields as [$name, $value]) {
            $inputs .= '<input type="hidden" name="' . $e($name) . '" value="' . $e($value) . '">';
        }
        return '<!DOCTYPE html><html><head><meta charset="utf-8">'
            . '<title>Continue to sign in</title></head><body>'
            . '<form id="linkkeys-post" method="post" action="' . $e($this->action) . '">' . $inputs
            . '<button type="submit">Continue</button></form>'
            . '<script>document.getElementById("linkkeys-post").submit();</script>'
            . '</body></html>';
    }
}
