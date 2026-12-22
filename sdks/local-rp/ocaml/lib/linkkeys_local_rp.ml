(* linkkeys_local_rp -- OCaml SDK for LinkKeys' DNS-less local RP identity
   mode ([dns-less-local-rp-design.md] at the repo root -- read it first;
   this library implements its "SDK API Shape" section, OCaml-idiomatic:
   big-config records with optional-labelled arguments, one closed
   [Error.t] variant, and duck-typed [Transport.t]/[Dns.resolver] seams
   (one-function records rather than module types, so a test fake is a
   one-line value)).

   This mode lets a locally-installed app (a LAN jukebox, a desktop tool, a
   self-hosted service with no public DNS) use LinkKeys for login without
   running its own DNS-pinned relying party. The app's identity is the
   fingerprint of a locally-generated signing key (SSH-host-key style), not
   a domain.

   Quickstart
   ----------

   {[
     (* Once, at install/setup time -- persist the returned bytes with
        ordinary application-secret care. *)
     let identity =
       Linkkeys_local_rp.generate_local_rp_identity
         (Linkkeys_local_rp.Identity.make_config ~app_name:"My LAN Jukebox" ~now:(Unix.gettimeofday ()) ())
       |> Result.get_ok
     in
     let stored_bytes = Linkkeys_local_rp.local_rp_identity_to_bytes identity in

     (* At each start: load the bundle. A classical (Ed25519/X25519) bundle
        from an older SDK is re-keyed: save the new bundle, then delete the
        old one, and approve the new descriptor at the IDP again. *)
     let loaded =
       Linkkeys_local_rp.load_local_rp_identity stored_bytes
         (Linkkeys_local_rp.Identity.make_config ~app_name:"My LAN Jukebox" ~now:(Unix.gettimeofday ()) ())
       |> Result.get_ok
     in
     let identity = loaded.identity in
     let redirect, pending =
       Linkkeys_local_rp.begin_local_login
         (Linkkeys_local_rp.Begin_login.make_config ~key_material:identity
            ~callback_url:"http://jukebox.lan:8080/auth/callback" ~user_domain:"example.com"
            ~now:(Unix.gettimeofday ()) ())
       |> Result.get_ok
     in
     (* App: persist [pending] (e.g. via [Begin_login.pending_login_to_fields]
        into a session), then answer with the auto-submit page
        [Linkkeys_local_rp.Browser.auto_submit_html redirect.form] (a form
        POST; [redirect.redirect_url] is the GET form, for small requests).
        [begin_local_login] discovers the browser host from the [https=] value
        of [_linkkeys_apis.<domain>] (one DNS TXT lookup; inject a resolver
        with [make_config ~dns]). It falls back to [https://<domain>] when
        discovery fails. *)

     (* On callback: the IDP POSTs to the callback URL with the form field
        [encrypted_token]. The POST is a cross-site navigation, so a
        SameSite=Lax/Strict cookie is not sent: keep the pending state in a
        [SameSite=None; Secure] cookie, or key it so that no cookie is
        needed. *)
     let encrypted_token = Linkkeys_local_rp.Complete_login.encrypted_token_of_form_body body |> Result.get_ok in
     let verified =
       Linkkeys_local_rp.complete_local_login
         (Linkkeys_local_rp.Complete_login.make_config ~key_material:identity ~pending ~encrypted_token ~arrived_url
            ~now:(Unix.gettimeofday ()) ())
       |> Result.get_ok
     in
     (* verified.user_id, verified.user_domain, verified.claims, ... --
        session creation, local user records, and authorization are all the
        app's own responsibility. *)
   ]}

   Storage and single-use responsibilities this SDK assigns to the app
   ---------------------------------------------------------------------

   - Key material: persist the bytes from [local_rp_identity_to_bytes] with
     ordinary application-secret care (same tier as a database credential
     or API key) -- see [Identity]'s module docs.
   - [pending_login]: persist it between [begin_local_login] and
     [complete_local_login], and discard it after one completion attempt.
     This package owns no storage and cannot enforce single-use itself.
   - Sessions, local user records, authorization: entirely the app's. This
     package returns verified protocol facts; it never creates a session
     or writes to an app database.

   Security notes
   --------------

   - Revoking this local RP identity at the IDP kills future logins AND any
     outstanding claim tickets immediately -- but it does NOT reach into
     sessions the app already minted from a prior successful login.
   - Key rotation is not supported as a continuity operation: generating a
     new identity means a new fingerprint and re-approval at every LinkKeys
     domain.
   - Domain keys fetched over the network are only ever trusted after DNS
     [fp=] pinning ([Rpc] module) -- an unpinned/unauthenticated key can
     never reach the verification chain. The TCP server proves its domain
     with an ML-DSA-65 signature over the TLS 1.3 exporter before this SDK
     sends a request ([Channel_binding]); the TLS certificate is not
     pinned.
   - The default DNS resolver is a hand-rolled UDP TXT query against the
     system's configured nameserver ([Dns.default_resolver]); LAN resolver
     spoofing is an accepted, documented tradeoff for this mode. Inject a
     hardened DNS resolver value if your deployment needs more.
   - [begin_local_login] uses the [_linkkeys_apis] [https=] endpoint as the
     browser host only. [pending_login.user_domain] stays the identity
     domain, so verification never binds to the discovered host ([Browser]). *)

module Cbor = Cbor
module Hex = Hex
module Timeutil = Timeutil
module Pq = Pq
module Crypto = Crypto
module Types = Types
module Dns = Dns
module Transport = Transport
module Channel_binding = Channel_binding
module Tls_client = Tls_client
module Rpc = Rpc
module Url_params = Url_params
module Error = Error
module Identity = Identity
module Browser = Browser
module Begin_login = Begin_login
module Complete_login = Complete_login
module Act_as = Act_as

(* Whitebox-only surface (SEC fix, "Low" finding -- restrict the public
   surface): [Local_rp], [Claims], and [Revocation] contain the granular
   envelope / callback / claim / revocation verification SUB-STEPS
   [complete_local_login] composes into one atomic, fully-checked login
   (e.g. [Local_rp.verify_local_rp_callback_payload],
   [Local_rp.open_local_rp_callback], [Claims.verify_claim],
   [Revocation.apply_revocations]). Calling one of these directly and
   treating "no exception raised" as "the user is logged in" would
   silently skip everything else in the chain -- ticket redemption,
   identity binding, required-claims enforcement, revocation, and more.
   They are intentionally NOT part of [generate_local_rp_identity] /
   [begin_local_login] / [complete_local_login] / [check_expirations] /
   the byte helpers / the network seams -- this package's supported public
   API -- so an app can't stumble into one by accident. They remain
   reachable, on purpose, only through this explicitly-named [Internal]
   module, so this package's own whitebox test suite
   (test/run_tests.ml) can keep exercising them directly; application code
   should never need to open [Internal]. *)
module Internal = struct
  module Local_rp = Local_rp
  module Claims = Claims
  module Revocation = Revocation
end

let generate_local_rp_identity = Identity.generate_local_rp_identity
let local_rp_identity_to_bytes = Identity.local_rp_identity_to_bytes
let local_rp_identity_from_bytes = Identity.local_rp_identity_from_bytes
let load_local_rp_identity = Identity.load_local_rp_identity
let signing_key_to_bytes = Identity.signing_key_to_bytes
let signing_key_from_bytes = Identity.signing_key_from_bytes
let encryption_key_to_bytes = Identity.encryption_key_to_bytes
let encryption_key_from_bytes = Identity.encryption_key_from_bytes
let fingerprint_to_string = Identity.fingerprint_to_string
let fingerprint_from_string = Identity.fingerprint_from_string
let begin_local_login = Begin_login.begin_local_login
let complete_local_login = Complete_login.complete_local_login
let begin_act_as = Act_as.begin_act_as
let complete_act_as = Act_as.complete_act_as
let refresh_act_as_grant = Act_as.refresh_act_as_grant
let present_act_as = Act_as.present

(* [check_expirations(identity, now) -> ExpirationStatus] (design doc,
   "SDK API Shape" / "Expiration Helper"). Thin wrapper taking the
   identity's descriptor [expires_at] directly. The SDK reports facts; the
   app decides whether to warn admins, warn users, block login, renew, or
   ignore. *)
type expiration_level = Local_rp.expiration_level =
  | Level_ok
  | Level_notice
  | Level_warning
  | Level_critical
  | Level_expired

type expiration_status = Local_rp.expiration_status = { level : expiration_level; expires_at : float; now : float }

let check_expirations (identity : Identity.key_material) (now : float) : (expiration_status, Error.t) result =
  Error.capture (fun () ->
      let descriptor =
        try Types.Local_rp_descriptor.of_cbor identity.descriptor.descriptor
        with Cbor.Decode_error msg -> Error.raise_ (Error.Decode_failed msg)
      in
      Local_rp.check_expirations descriptor.expires_at now)
