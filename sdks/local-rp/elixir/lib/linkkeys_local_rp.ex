defmodule LinkkeysLocalRp do
  @moduledoc """
  Elixir SDK for LinkKeys' DNS-less local RP identity mode
  (`dns-less-local-rp-design.md` at the repo root — read it first; this
  package implements its "SDK API Shape" section, Elixir-idiomatically
  adapted).

  This mode lets a locally-installed app (a LAN jukebox, a desktop tool, a
  self-hosted service with no public DNS) use LinkKeys for login without
  running its own DNS-pinned relying party. The app's identity is the
  fingerprint of a locally-generated signing key (SSH-host-key style), not
  a domain.

  ## Return-value convention

  Fallible operations return `{:ok, result}` / `{:error, reason}` (never
  raise for ordinary protocol failures — a tampered signature or an
  expired timestamp is an expected outcome the app must branch on, not an
  exceptional program state). Pure input-shape violations (e.g. a caller
  passing a 31-byte "32-byte" key, or an empty `app_name`) raise, because
  those indicate an integration bug rather than a protocol-verification
  failure. This mirrors ordinary Elixir/OTP convention (`File.read/1` vs
  `File.read!/1`-style reasoning) rather than a single uniform scheme.

  ## Quickstart

      alias LinkkeysLocalRp, as: LocalRp

      # At each start: load the identity file, or make it. A classical
      # (Ed25519/X25519) identity from an older release is re-keyed to
      # ML-DSA-65 + X-Wing; register the new descriptor again.
      config = [app_name: "My LAN Jukebox", now: DateTime.utc_now()]

      identity =
        case LocalRp.load_or_create_identity_file("/var/lib/jukebox/linkkeys-identity", config) do
          {:current, identity} -> identity
          # New fingerprint: show identity.fingerprint to the operator, who
          # approves it at the LinkKeys domain.
          {:created, identity} -> identity
          {:rekeyed, identity, _old_fingerprint} -> identity
        end

      {redirect, pending} =
        LocalRp.begin_local_login(
          key_material: identity,
          callback_url: "http://jukebox.lan:8080/auth/callback",
          user_domain: "example.com",
          now: DateTime.utc_now()
        )

      # App: persist `pending` (e.g. PendingLogin.to_map(pending) into a
      # session), then serve LocalLoginRedirect.auto_submit_page(redirect):
      # a form POST of redirect.form_fields to redirect.form_action.
      # begin_local_login/1 discovers the browser host from the
      # `https=` value of `_linkkeys_apis.<domain>` (one DNS TXT lookup;
      # inject a resolver with `:dns`). It falls back to
      # `https://<domain>` when discovery fails.

      # On callback: the IDP sends the browser with a form POST to the
      # callback URL. Read the `encrypted_token` form field:
      {:ok, encrypted_token} = LocalRp.encrypted_token_from_request("POST", body, query_string)

      {:ok, verified} =
        LocalRp.complete_local_login(
          key_material: identity,
          pending: pending,
          encrypted_token: encrypted_token,
          arrived_url: arrived_url,
          now: DateTime.utc_now()
        )

      # verified.user_id, verified.user_domain, verified.claims, ... --
      # session creation, local user records, and authorization are all
      # the app's own responsibility.

  ## Storage and single-use responsibilities this SDK assigns to the app

  - **Key material**: persist the bytes from `local_rp_identity_to_bytes/1`
    with ordinary application-secret care (same tier as a database
    credential or API key).
  - **`PendingLogin`**: persist it (e.g. via
    `LinkkeysLocalRp.Begin.PendingLogin.to_map/1` /
    `from_map/1`) between `begin_local_login/1` and
    `complete_local_login/1`, and discard it after one completion
    attempt. This package owns no storage and cannot enforce single-use
    itself.
  - **Sessions, local user records, authorization**: entirely the app's.
    This package returns verified protocol facts; it never creates a
    session or writes to an app database.

  ## Security notes

  - Revoking this local RP identity at the IDP kills future logins AND any
    outstanding claim tickets immediately — but it does **not** reach into
    sessions the app already minted from a prior successful login.
  - Key rotation is not supported as a continuity operation: generating a
    new identity means a new fingerprint and re-approval at every LinkKeys
    domain. The post-quantum re-key on upgrade is such a new identity.
  - Every key this SDK makes is ML-DSA-65 (signing) or X-Wing
    (encryption). It accepts a domain's classical Ed25519 key only before
    2027-01-21T00:00:00Z.
  - Each TCP connection is bound to the domain before any request: the
    server signs the TLS exporter with a DNS-pinned domain key
    (`LinkkeysLocalRp.Rpc.bind/3`). The TLS certificate carries no trust.
    Domain keys fetched over the network are only ever trusted after DNS
    `fp=` pinning — an unpinned/unauthenticated key can never reach the
    verification chain.
  - The default DNS resolver is the OS-configured system resolver via
    OTP's `:inet_res`; LAN resolver spoofing is an accepted, documented
    tradeoff for this mode. Inject a hardened resolver function if your
    deployment needs more.
  - `begin_local_login/1` uses the `_linkkeys_apis` `https=` endpoint as
    the browser host only. `PendingLogin.user_domain` stays the identity
    domain, so verification never binds to the discovered host
    (`LinkkeysLocalRp.Browser`).
  """

  alias LinkkeysLocalRp.ActAs
  alias LinkkeysLocalRp.Begin
  alias LinkkeysLocalRp.Complete
  alias LinkkeysLocalRp.Identity

  # -- Identity ------------------------------------------------------

  defdelegate generate_local_rp_identity(config), to: Identity
  defdelegate local_rp_identity_to_bytes(identity), to: Identity
  defdelegate local_rp_identity_from_bytes(bytes), to: Identity
  defdelegate load_identity(bytes, config), to: Identity
  defdelegate load_or_create_identity_file(path, config), to: Identity
  defdelegate signing_key_to_bytes(key), to: Identity
  defdelegate signing_key_from_bytes(bytes), to: Identity
  defdelegate encryption_key_to_bytes(key), to: Identity
  defdelegate encryption_key_from_bytes(bytes), to: Identity
  defdelegate fingerprint_to_string(fingerprint), to: Identity
  defdelegate fingerprint_from_string(text), to: Identity
  defdelegate check_expirations(identity, now), to: Identity

  # -- Login flow ------------------------------------------------------

  defdelegate begin_local_login(config), to: Begin
  defdelegate complete_local_login(config), to: Complete
  defdelegate encrypted_token_from_request(method, body, query), to: Complete

  # -- Act-as grants (grantee side only; see LinkkeysLocalRp.ActAs) ------

  defdelegate begin_act_as(config), to: ActAs
  defdelegate complete_act_as(pending, callback), to: ActAs
  defdelegate refresh_act_as_grant(config), to: ActAs
  defdelegate present_act_as(config), to: ActAs, as: :present
end
