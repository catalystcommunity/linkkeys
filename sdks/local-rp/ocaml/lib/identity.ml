(* [generate_local_rp_identity] and the raw-byte storage helpers (design
   doc: "SDK API Shape", "Byte Storage Helpers").

   A local RP identity is exactly one ML-DSA-65 signing keypair, one X-Wing
   encryption keypair, and a self-signed [SignedLocalRpDescriptor] binding
   them together. Each private key is a 32-byte seed. There is no
   continuity story across rotation -- generating a new identity means a
   new fingerprint, full stop.

   Re-key on upgrade (docs/post-quantum-migration.md, D14): an identity
   bundle from an SDK before the post-quantum release holds Ed25519 +
   X25519 keys. [load_local_rp_identity] reads such a bundle, makes a new
   post-quantum identity, and returns it with the old fingerprint. The app
   saves the new bundle first, and only then deletes the old one.

   Security note (design doc, "Byte Storage Helpers"): the private key
   fields in [key_material] do not directly identify a user, but they
   control this app's entire local RP identity -- anyone holding them can
   sign login requests and redeem claim tickets as this app. Store them
   with ordinary application-secret care (the same care as a database
   credential or API key), not merely as configuration. *)

(* Default local RP key lifetime: 10 years (design doc, "One Signing Key
   and One Encryption Key"). *)
let default_lifetime = 3650.0 *. 86400.0

type config = {
  app_name : string;
  now : float;
  local_domain_hint : string option;
  supported_suites : string list option;
  lifetime : float option;
}

let make_config ~app_name ~now ?local_domain_hint ?supported_suites ?lifetime () : config =
  { app_name; now; local_domain_hint; supported_suites; lifetime }

(* A local RP's full key material: signing keypair, encryption keypair,
   the self-signed descriptor binding them (which also carries app_name,
   local_domain_hint, supported_suites, and the created/expires
   timestamps), and the identity fingerprint.

   Private key fields are raw 32-byte seeds -- see the module docs'
   security note before persisting them. *)
type key_material = {
  signing_private_key : string;
  signing_public_key : string;
  encryption_private_key : string;
  encryption_public_key : string;
  descriptor : Types.Signed_local_rp_descriptor.t;
  fingerprint : string;
}

(* [generate_local_rp_identity(config) -> LocalRpKeyMaterial] (design doc,
   "SDK API Shape"). Generates a fresh ML-DSA-65 signing keypair and a
   SEPARATE X-Wing encryption keypair (never algebraically derived --
   design doc's "Encryption Key Is Separate, Not Derived"), builds and
   self-signs the [SignedLocalRpDescriptor] binding them, and returns
   everything the app needs to persist. *)
let generate_local_rp_identity_exn (config : config) : key_material =
  if String.trim config.app_name = "" then Error.raise_ (Error.Invalid_config "app_name must not be empty");
  let signing_public_key, signing_private_key = Crypto.generate_signing_keypair () in
  let encryption_public_key, encryption_private_key = Crypto.generate_kem_keypair () in
  let suites = match config.supported_suites with Some s -> s | None -> Crypto.AeadSuite.all_supported_str in
  if suites = [] then Error.raise_ (Error.Invalid_config "supported_suites must not be empty");
  (* Each suite becomes a CSIL number on the wire, so it must be a registry id. *)
  List.iter
    (fun suite ->
      if Crypto.AeadSuite.parse_str suite = None then
        Error.raise_ (Error.Invalid_config (Printf.sprintf "unknown AEAD suite: %S" suite)))
    suites;
  let lifetime = match config.lifetime with Some l -> l | None -> default_lifetime in
  let created_at = Timeutil.to_rfc3339 config.now in
  let expires_at = Timeutil.to_rfc3339 (config.now +. lifetime) in
  let descriptor =
    Local_rp.build_local_rp_descriptor ~app_name:config.app_name ~local_domain_hint:config.local_domain_hint
      ~signing_public_key ~encryption_public_key ~supported_suites:suites ~created_at ~expires_at
  in
  let fingerprint = descriptor.fingerprint in
  let signed_descriptor = Local_rp.sign_local_rp_descriptor descriptor signing_private_key in
  { signing_private_key; signing_public_key; encryption_private_key; encryption_public_key; descriptor = signed_descriptor; fingerprint }

let generate_local_rp_identity (config : config) : (key_material, Error.t) result = Error.capture (fun () -> generate_local_rp_identity_exn config)

(* ------------------------------------------------------------------ *)
(* Byte storage helpers (design doc: "Byte Storage Helpers")           *)
(* ------------------------------------------------------------------ *)

(* Every private key of a local RP identity is a 32-byte seed: ML-DSA-65
   (xi) for signing, X-Wing for encryption. *)
let signing_key_to_bytes (key : string) : string = key

let signing_key_from_bytes (data : string) : (string, Error.t) result =
  if String.length data <> 32 then Error (Error.Invalid_key_length (Printf.sprintf "signing key must be a 32-byte seed, got %d bytes" (String.length data)))
  else Ok data

let encryption_key_to_bytes (key : string) : string = key

let encryption_key_from_bytes (data : string) : (string, Error.t) result =
  if String.length data <> 32 then
    Error (Error.Invalid_key_length (Printf.sprintf "encryption key must be a 32-byte seed, got %d bytes" (String.length data)))
  else Ok data

(* The canonical fingerprint string form -- a pass-through, since in this
   SDK the fingerprint IS a hex string already. *)
let fingerprint_to_string (fp : string) : string = fp

(* Parse/validate a fingerprint string: exactly 64 lowercase-normalized
   hex characters (a SHA-256 digest). Rejects anything else so a
   malformed value can never silently pass as a pin or an identity. *)
let fingerprint_from_string (str : string) : (string, Error.t) result =
  if Dns.valid_fingerprint str then Ok (String.lowercase_ascii str)
  else Error (Error.Invalid_config (Printf.sprintf "not a valid fingerprint (want 64 hex chars): %S" str))

(* Magic prefixes for the identity-bundle byte format below. This is an
   SDK-local storage convenience, NOT a protocol wire format -- nothing in
   the design doc's Wire Precision governs it, and no conformance vector
   covers it. [LKI2] holds ML-DSA-65 + X-Wing seeds. [LKI1] is the classical
   bundle (Ed25519 + X25519 seeds, same layout) of an SDK before the
   post-quantum release; this SDK only reads it to re-key. *)
let identity_bundle_magic = "LKI2"
let classical_identity_bundle_magic = "LKI1"
let header_len = 4 + 32 + 32 + 4

let be32 (len : int) : string =
  let b = Bytes.create 4 in
  Bytes.set_int32_be b 0 (Int32.of_int len);
  Bytes.to_string b

(* [local_rp_identity_to_bytes(identity) -> bytes] (design doc, "SDK API
   Shape" + "Byte Storage Helpers": "identity bundle"). Packs both private
   keys and the signed descriptor (which already carries both public keys,
   app_name, local_domain_hint, supported_suites, and the created/expires
   timestamps) into one opaque blob an app can store as a single
   secret/config value. Layout: MAGIC(4) || signing_private_key(32) ||
   encryption_private_key(32) || descriptor_len(4, BE) || descriptor_cbor. *)
let local_rp_identity_to_bytes (identity : key_material) : string =
  let descriptor_bytes = Types.Signed_local_rp_descriptor.to_cbor identity.descriptor in
  identity_bundle_magic ^ identity.signing_private_key ^ identity.encryption_private_key
  ^ be32 (String.length descriptor_bytes)
  ^ descriptor_bytes

(* The inverse of [local_rp_identity_to_bytes]. Checks that the descriptor
   names ML-DSA-65 and X-Wing and that both public keys come from the stored
   seeds, so a damaged or mixed-up bundle fails here and not at first use.
   Does no signature/expiry verification (that is [check_expirations]'s and
   the protocol verification chain's job).

   A classical bundle fails with [Error.Classical_identity]. Use
   [load_local_rp_identity] to re-key it. *)
let local_rp_identity_from_bytes_exn (data : string) : key_material =
  if String.length data < header_len then Error.raise_ (Error.Decode_failed "identity bundle too short");
  let magic = String.sub data 0 4 in
  if magic = classical_identity_bundle_magic then Error.raise_ Error.Classical_identity;
  if magic <> identity_bundle_magic then Error.raise_ (Error.Decode_failed "identity bundle has an unrecognized magic prefix");
  let signing_private_key = String.sub data 4 32 in
  let encryption_private_key = String.sub data 36 32 in
  let descriptor_len = Int32.to_int (String.get_int32_be data 68) land 0xffffffff in
  if String.length data - header_len <> descriptor_len then
    Error.raise_ (Error.Decode_failed "identity bundle descriptor length does not match available bytes");
  let descriptor_bytes = String.sub data header_len descriptor_len in
  let signed_descriptor, descriptor =
    try
      let signed = Types.Signed_local_rp_descriptor.of_cbor descriptor_bytes in
      (signed, Types.Local_rp_descriptor.of_cbor signed.descriptor)
    with Cbor.Decode_error msg -> Error.raise_ (Error.Decode_failed (Printf.sprintf "identity bundle descriptor: %s" msg))
  in
  if descriptor.signing_algorithm <> Local_rp.local_rp_signing_algorithm
     || descriptor.encryption_algorithm <> Local_rp.local_rp_encryption_algorithm
  then Error.raise_ Error.Classical_identity;
  let signing_public_key, encryption_public_key =
    try
      ( Crypto.signing_public_key descriptor.signing_algorithm signing_private_key,
        Crypto.kem_public_key descriptor.encryption_algorithm encryption_private_key )
    with Crypto.Error msg -> Error.raise_ (Error.Decode_failed (Printf.sprintf "identity bundle key: %s" msg))
  in
  if signing_public_key <> descriptor.signing_public_key || encryption_public_key <> descriptor.encryption_public_key then
    Error.raise_ (Error.Decode_failed "identity bundle private keys do not match its descriptor");
  if descriptor.fingerprint <> Crypto.fingerprint signing_public_key then Error.raise_ Error.Fingerprint_mismatch;
  {
    signing_private_key;
    signing_public_key;
    encryption_private_key;
    encryption_public_key;
    descriptor = signed_descriptor;
    fingerprint = descriptor.fingerprint;
  }

let local_rp_identity_from_bytes (data : string) : (key_material, Error.t) result = Error.capture (fun () -> local_rp_identity_from_bytes_exn data)

(* What [load_local_rp_identity] returns. [replaced_fingerprint] is set
   when the stored bundle was classical and the call made a new identity:
   it is the fingerprint of the old identity, so the operator can revoke it
   at the IDP. When it is set, the app must save [identity] (see
   [local_rp_identity_to_bytes]) and only then delete the old bundle. *)
type loaded_identity = { identity : key_material; replaced_fingerprint : string option }

(* The fingerprint of a classical bundle: SHA-256 of the Ed25519 public key
   of its signing seed. [None] when the seed is not usable. *)
let classical_bundle_fingerprint (data : string) : string option =
  if String.length data < 36 then None
  else
    match Mirage_crypto_ec.Ed25519.priv_of_cstruct (Cstruct.of_string (String.sub data 4 32)) with
    | Error _ -> None
    | Ok priv ->
      Some (Crypto.fingerprint (Cstruct.to_string (Mirage_crypto_ec.Ed25519.pub_to_cstruct (Mirage_crypto_ec.Ed25519.pub_of_priv priv))))

(* Load a stored identity bundle, and re-key it when it is classical
   (docs/post-quantum-migration.md, D14). Call it at each start of the app.

   - A post-quantum bundle loads as [local_rp_identity_from_bytes] loads it.
     [config] is not used.
   - A classical bundle (Ed25519 + X25519, from an older SDK) is not
     changed. The function makes a new ML-DSA-65 + X-Wing identity from
     [config] and returns it with the old fingerprint. The app saves the new
     bundle first, then deletes the old one. On the next login, the IDP
     shows the new descriptor, and the operator approves it again.
   - Any other bad bundle is an error. The function never replaces a bundle
     that it cannot read: that can be damage, not an old format. *)
let load_local_rp_identity_exn (data : string) (config : config) : loaded_identity =
  match local_rp_identity_from_bytes_exn data with
  | identity -> { identity; replaced_fingerprint = None }
  | exception Error.Sdk_error Error.Classical_identity ->
    { identity = generate_local_rp_identity_exn config; replaced_fingerprint = classical_bundle_fingerprint data }

let load_local_rp_identity (data : string) (config : config) : (loaded_identity, Error.t) result =
  Error.capture (fun () -> load_local_rp_identity_exn data config)
