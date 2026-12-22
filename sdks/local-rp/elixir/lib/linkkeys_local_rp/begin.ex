defmodule LinkkeysLocalRp.Begin do
  @moduledoc """
  `begin_local_login` (design doc: "SDK API Shape", "Flow" steps 4-6).

  It generates a fresh nonce/state, builds and signs a `LocalRpLoginRequest`
  around the identity's already-signed descriptor, and returns a redirect
  URL plus the pending-login state the app must persist and treat as
  single-use.

  The signing work is pure/offline. The one network touch is a DNS TXT
  lookup of `_linkkeys_apis.<user_domain>` to discover the browser-facing
  HTTPS endpoint (the identity domain is a trust domain, not necessarily
  the host serving the login routes — see `LinkkeysLocalRp.Browser`). The
  resolver is injectable via the `:dns` config key; on any discovery
  failure the redirect falls back to `https://<user_domain>`.
  """

  alias LinkkeysLocalRp.Browser
  alias LinkkeysLocalRp.Dns
  alias LinkkeysLocalRp.Encoding
  alias LinkkeysLocalRp.Identity.LocalRpKeyMaterial
  alias LinkkeysLocalRp.LocalRp
  alias LinkkeysLocalRp.Timeutil

  # Default requested claims when the caller doesn't specify any (design
  # doc, "Default Claim Set"): a usable "identity" out of the box with
  # zero claim configuration.
  @default_requested_claims ["display_name", "email", "handle"]
  def default_requested_claims, do: @default_requested_claims

  # Default required claims (design doc, "Default Claim Set").
  @default_required_claims ["handle"]
  def default_required_claims, do: @default_required_claims

  # Default login-request lifetime: short-lived, matching the callback's
  # own short default lifetime (design doc: "callback lifetime is short,
  # default 5 minutes").
  @default_login_request_lifetime_seconds 300
  def default_login_request_lifetime_seconds, do: @default_login_request_lifetime_seconds

  defmodule BeginLoginError do
    defexception [:message]
  end

  defmodule LocalLoginRedirect do
    @moduledoc """
    Where the app sends the user's browser. The SDK never sends the browser
    itself (design doc: 'Browser-only Flow').

    - `form_action` and `form_fields`: use these. Send the browser with a
      form POST (`application/x-www-form-urlencoded`) to `form_action` with
      `form_fields` (`signed_request` and, when given, `username`).
      `auto_submit_page/1` makes the HTML page that does this.
    - `redirect_url`: the same request as a GET URL. The IDP still accepts
      GET for a small request, but a post-quantum signed request is large
      and can pass URL length limits. Prefer the form POST.
    """
    defstruct [:redirect_url, :form_action, form_fields: []]

    @doc "The auto-submit HTML page for this redirect (see `LinkkeysLocalRp.Browser.auto_submit_page/2`)."
    def auto_submit_page(%__MODULE__{form_action: action, form_fields: fields}),
      do: LinkkeysLocalRp.Browser.auto_submit_page(action, fields)
  end

  defmodule PendingLogin do
    @moduledoc """
    The state `begin_local_login/1` returns for the app to persist (e.g.
    in a server-side session tied to the browser) and pass unchanged to
    `complete_local_login/1`. **Single-use**: the app must discard it
    after one completion attempt — this package owns no storage and
    cannot enforce that itself.
    """
    defstruct [:nonce, :state, :user_domain, :callback_url, :required_claims]

    @doc """
    JSON/map-safe serialization helper (bytes -> hex) so apps can persist
    this in an ordinary session store without inventing their own encoding.
    Round-trips `required_claims` too (SEC checklist: "the app-declared
    required claims are actually enforced") — `complete_local_login/1`
    re-checks this set against the redemption's verified claims, so it must
    survive whatever storage the app persists `PendingLogin` in, exactly
    like `nonce`/`state`.
    """
    def to_map(%__MODULE__{} = p) do
      %{
        "nonce" => Base.encode16(p.nonce, case: :lower),
        "state" => Base.encode16(p.state, case: :lower),
        "user_domain" => p.user_domain,
        "callback_url" => p.callback_url,
        "required_claims" => p.required_claims
      }
    end

    def from_map(%{} = m) do
      %__MODULE__{
        nonce: Base.decode16!(Map.fetch!(m, "nonce"), case: :mixed),
        state: Base.decode16!(Map.fetch!(m, "state"), case: :mixed),
        user_domain: Map.fetch!(m, "user_domain"),
        callback_url: Map.fetch!(m, "callback_url"),
        required_claims: Map.fetch!(m, "required_claims")
      }
    end
  end

  @doc false
  def validate_callback_scheme!(url) do
    if not (String.starts_with?(url, "http://") or String.starts_with?(url, "https://")) do
      raise BeginLoginError, message: "callback_url must be http:// or https://, got: #{inspect(url)}"
    end
  end

  @doc false
  # Shared with `LinkkeysLocalRp.ActAs.begin_act_as/1`: one parser for a
  # `user@domain` or `domain` identity input. Returns `{username | nil, domain}`.
  def parse_identity_input!(value) do
    identity = String.trim(value)
    parts = String.split(identity, "@")
    ascii = String.to_charlist(identity) |> Enum.all?(&(&1 <= 127))
    if identity == "" or not ascii or length(parts) > 2, do: invalid_identity!()

    {username, domain} =
      case parts do
        [domain] -> {nil, domain}
        [username, domain] -> {username, domain}
      end

    if username != nil and
         not Regex.match?(~r/^(?!\.)(?!.*\.\.)[A-Za-z0-9!#$%&'*+\-\/?=^_`{|}~.]{1,64}(?<!\.)$/, username),
       do: invalid_identity!()

    case Regex.run(~r/^([^:]+)(?::([0-9]+))?$/, domain) do
      [_, host] -> validate_identity_domain!(domain, host, nil)
      [_, host, port] -> validate_identity_domain!(domain, host, String.to_integer(port))
      _ -> invalid_identity!()
    end

    {username, String.downcase(domain)}
  end

  defp validate_identity_domain!(domain, host, port) do
    labels_valid =
      String.split(host, ".", trim: false)
      |> Enum.all?(fn label ->
        String.length(label) in 1..63 and Regex.match?(~r/^(?!-)[A-Za-z0-9-]+(?<!-)$/, label)
      end)

    if String.length(domain) > 259 or String.length(host) > 253 or
         (not String.contains?(host, ".") and port == nil) or not labels_valid or
         (port != nil and port not in 1..65_535),
       do: invalid_identity!()
  end

  defp invalid_identity!, do: raise(BeginLoginError, message: "identity must be a username@domain or a domain")

  @doc """
  `begin_local_login(config) -> {LocalLoginRedirect, PendingLogin}` (design
  doc, "SDK API Shape"). Generates a fresh nonce/state, builds and signs a
  `LocalRpLoginRequest` (envelope + `linkkeys-local-rp-login-request-v1alpha`
  context) around the identity's descriptor, and returns the full
  redirect URL for the user's LinkKeys domain plus the pending-login
  state.

  `config` (keyword list or map):
  - `:key_material` (required, `LocalRpKeyMaterial`)
  - `:callback_url` (required)
  - `:user_domain` (required login or domain; a full login adds a username hint)
  - `:now` (required, `DateTime.t()`)
  - `:requested_claims` (optional, defaults to #{inspect(@default_requested_claims)})
  - `:required_claims` (optional, defaults to #{inspect(@default_required_claims)})
  - `:request_lifetime_seconds` (optional, defaults to #{@default_login_request_lifetime_seconds})
  - `:dns` (optional, `t:LinkkeysLocalRp.Dns.resolver/0`; defaults to
    `&LinkkeysLocalRp.Dns.system_resolver/1`, same as `complete_local_login/1`).
    Used for browser endpoint discovery: the `https=` endpoint of
    `_linkkeys_apis.<user_domain>`.

  The redirect host comes from `_linkkeys_apis.<user_domain>` discovery
  (`LinkkeysLocalRp.Browser.resolve_browser_endpoint/4`), with a fallback to
  the identity domain itself. `PendingLogin.user_domain` stays the identity
  domain — verification is bound to it, never to the discovered service host.
  """
  def begin_local_login(config) do
    config = Map.new(config)
    key_material = Map.fetch!(config, :key_material)
    callback_url = Map.fetch!(config, :callback_url)
    user_domain = Map.fetch!(config, :user_domain)
    now = Map.fetch!(config, :now)
    dns = Map.get(config, :dns) || (&Dns.system_resolver/1)

    validate_callback_scheme!(callback_url)

    {username, domain} = parse_identity_input!(user_domain)

    nonce = :crypto.strong_rand_bytes(32)
    state = :crypto.strong_rand_bytes(32)

    requested_claims = Map.get(config, :requested_claims) || @default_requested_claims
    required_claims = Map.get(config, :required_claims) || @default_required_claims
    lifetime = Map.get(config, :request_lifetime_seconds) || @default_login_request_lifetime_seconds

    issued_at = Timeutil.whole_seconds(now)
    expires_at = Timeutil.whole_seconds(DateTime.add(now, lifetime, :second))

    %LocalRpKeyMaterial{} = key_material

    request =
      LocalRp.build_local_rp_login_request(
        key_material.descriptor,
        callback_url,
        nonce,
        state,
        requested_claims,
        required_claims,
        issued_at,
        expires_at
      )

    signed = LocalRp.sign_local_rp_login_request(request, key_material.signing_private_key)
    encoded = Encoding.signed_local_rp_login_request_to_url_param(signed)

    # Wire Precision: "Begin route: GET /auth/local-rp?signed_request=<...>"
    # — mirrors the existing GET /auth/authorize?signed_request=... shape.
    # The host comes from `_linkkeys_apis.<domain>` discovery (with a
    # fallback to the identity domain itself); `PendingLogin.user_domain`
    # stays the identity domain.
    redirect_url =
      case Browser.resolve_browser_endpoint(dns, domain, Browser.browser_route_local_rp(), encoded) do
        {:ok, url} -> url
        {:error, reason} -> raise BeginLoginError, message: "browser endpoint could not be built: #{inspect(reason)}"
      end

    redirect_url =
      if username do
        redirect_url
        |> URI.new!()
        |> URI.append_query(URI.encode_query(%{"username" => username}))
        |> URI.to_string()
      else
        redirect_url
      end

    form_fields = [{"signed_request", encoded}] ++ if(username, do: [{"username", username}], else: [])

    {
      %LocalLoginRedirect{
        redirect_url: redirect_url,
        form_action: Browser.form_action(redirect_url),
        form_fields: form_fields
      },
      %PendingLogin{
        nonce: nonce,
        state: state,
        user_domain: domain,
        callback_url: callback_url,
        required_claims: required_claims
      }
    }
  end
end
