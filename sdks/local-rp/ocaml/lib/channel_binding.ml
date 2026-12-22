(* TCP channel binding: the pure part (liblinkkeys [channel_binding.rs]).

   The TLS certificate on the LinkKeys TCP port is a throwaway: no party
   pins it. After the TLS 1.3 handshake, the server proves its domain: it
   signs 32 bytes of TLS exporter output (label [EXPORTER-linkkeys-binding],
   no context) with one of the domain's DNS-pinned signing keys. A man in the
   middle has two TLS sessions with two different exporter values, so it
   cannot relay a proof.

   This module does no I/O. [Tls_client] reads the exporter and [Rpc] sends
   the bind frame. *)

(* Domain-separation tag of a binding signature. *)
let tag = "linkkeys-tls-binding-v1alpha"

(* TLS exporter label (RFC 8446 section 7.5). The context is absent. *)
let exporter_label = "EXPORTER-linkkeys-binding"

let exporter_len = 32

(* The service and operation of the first frame. *)
let bind_service = "Handshake"
let bind_op = "bind"

let role_server = "server"
let role_client = "client"

(* The bytes a binding signature covers: the deterministic CBOR array
   [(tag, domain, role number, bstr exporter)]. *)
let binding_payload ~(domain : string) ~(role : string) (exporter : string) : string =
  let role_number = Cbor.enum_number Types.channel_binding_role role in
  Cbor.encode (Cbor.Array [ Cbor.Text tag; Cbor.Text domain; Cbor.Int role_number; Cbor.Bytes exporter ])

type failure =
  | Wrong_role
  | Wrong_domain
  | Key_not_pinned
  | Unsupported_algorithm of string
  | Bad_signature
  | Bad_exporter

let failure_to_string = function
  | Wrong_role -> "channel binding proof has the wrong role"
  | Wrong_domain -> "channel binding proof names another domain"
  | Key_not_pinned -> "channel binding key is not DNS-pinned"
  | Unsupported_algorithm a -> Printf.sprintf "channel binding algorithm %s refused" a
  | Bad_signature -> "channel binding signature does not verify"
  | Bad_exporter -> "channel binding exporter value is not 32 bytes"

(* Verify [proof] for [expected_role] over this session's [exporter].

   [pinned_fingerprints] is the DNS-pinned fingerprint set of the domain
   the caller wants to reach. The fingerprint is RECOMPUTED from
   [proof.public_key]; the wire carries none. [expected_domain], when
   given, must equal [proof.domain] (ASCII case is ignored). The algorithm
   must be a signing algorithm; Ed25519 verifies only before the classical
   sunset ([Crypto.resolve_and_verify]). Returns the proved domain. *)
let verify_proof ~(now : float) ?expected_domain ~(expected_role : string) ~(exporter : string)
    ~(pinned_fingerprints : string list) (proof : Types.Channel_binding_proof.t) : (string, failure) result =
  if String.length exporter <> exporter_len then Error Bad_exporter
  else if proof.role <> expected_role then Error Wrong_role
  else if
    match expected_domain with
    | Some d -> String.lowercase_ascii d <> String.lowercase_ascii proof.domain
    | None -> false
  then Error Wrong_domain
  else
    let fingerprint = Crypto.fingerprint proof.public_key in
    if not (List.exists (fun f -> String.lowercase_ascii f = fingerprint) pinned_fingerprints) then Error Key_not_pinned
    else
      match Crypto.SigningAlgorithm.parse_str proof.algorithm with
      | None -> Error (Unsupported_algorithm proof.algorithm)
      | Some algorithm -> (
        let payload = binding_payload ~domain:proof.domain ~role:proof.role exporter in
        match Crypto.resolve_and_verify ~now algorithm payload proof.signature proof.public_key with
        | () -> Ok proof.domain
        | exception Crypto.Unsupported_algorithm a -> Error (Unsupported_algorithm a)
        | exception Crypto.Verification_failed _ -> Error Bad_signature)

(* Make a proof of [domain] for [role] over [exporter] with an ML-DSA-65
   signing seed. The SDK never proves a domain on the wire (it sends no
   client proof); this function exists so this package's own tests can act
   as a fake LinkKeys server. *)
let make_proof ~(domain : string) ~(role : string) ~(exporter : string) ~(public_key : string) (private_key : string) :
    Types.Channel_binding_proof.t =
  let algorithm = Crypto.SigningAlgorithm.ml_dsa_65 in
  let signature = Crypto.sign_with_algorithm algorithm (binding_payload ~domain ~role exporter) private_key in
  { domain; role; algorithm; public_key; signature }
