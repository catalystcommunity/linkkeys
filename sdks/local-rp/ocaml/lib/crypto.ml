(* Crypto primitives for the local-RP SDK.

   Signing is ML-DSA-65 and encryption is the X-Wing KEM ([Pq]: OpenSSL
   3.5+ libcrypto for ML-DSA-65, ML-KEM-768 and SHA-3, plus the X25519 of
   [mirage-crypto-ec]). The MirageOS packages supply the rest:
   [mirage-crypto] (AES-256-GCM + ChaCha20-Poly1305), [hkdf] (RFC 5869
   HKDF-SHA256), [digestif] (SHA-256 for fingerprints), and
   [mirage-crypto-ec] Ed25519 for the classical migration path, which
   verifies only before [classical_sunset_unix].

   Every function here is pure with respect to protocol state: no network,
   no filesystem, no implicit "current time" reads (see
   [signing_key_validity], which takes [now] explicitly) -- matching
   [liblinkkeys]'s own discipline. The one necessary exception is
   randomness: key generation and nonce/state generation need it, gated
   through [ensure_rng] below. *)

exception Error of string

let cs_of_string = Cstruct.of_string
let string_of_cs = Cstruct.to_string

(* ------------------------------------------------------------------ *)
(* RNG bootstrap                                                       *)
(* ------------------------------------------------------------------ *)

(* Lazily bring the default [Mirage_crypto_rng] generator into a working
   state using the Unix entropy source (getrandom(2)/CPU RNG -- see
   [Mirage_crypto_rng_unix]'s module docs), exactly once per process,
   UNLESS a caller (e.g. a deterministic test) has already installed its
   own default generator via [Mirage_crypto_rng.set_default_generator].
   Probing with a zero-length [generate] is the standard idiom for "is a
   default generator installed" since the library does not expose that as
   a query directly. *)
let ensure_rng () : unit =
  try ignore (Mirage_crypto_rng.generate 0) with
  | Mirage_crypto_rng.Unseeded_generator | Mirage_crypto_rng.No_default_generator ->
    Mirage_crypto_rng_unix.initialize (module Mirage_crypto_rng.Fortuna)

let random_bytes (n : int) : string =
  ensure_rng ();
  string_of_cs (Mirage_crypto_rng.generate n)

(* ------------------------------------------------------------------ *)
(* Signing algorithm registry (mirrors liblinkkeys's [SigningAlgorithm]) *)
(* ------------------------------------------------------------------ *)

(* End of the classical migration window, 2027-01-21T00:00:00Z
   (docs/post-quantum-migration.md, decision D13). From this instant no
   verifier accepts an Ed25519 signature. *)
let classical_sunset_unix = 1_800_489_600.0

let classical_accepted_at (now : float) : bool = now < classical_sunset_unix

module SigningAlgorithm = struct
  let ml_dsa_65 = "ml_dsa_65"
  let ed25519 = "ed25519"

  (* The algorithm of every new key. *)
  let current = ml_dsa_65
  let parse_str s = if s = ml_dsa_65 then Some ml_dsa_65 else if s = ed25519 then Some ed25519 else None

  (* The key algorithms this SDK verifies at [now], in preference order. *)
  let all_supported_at (now : float) = if classical_accepted_at now then [ ml_dsa_65; ed25519 ] else [ ml_dsa_65 ]
end

(* KEM algorithm labels ([KeyAlgorithm] text ids). [x_wing] is the only KEM
   this SDK seals and opens with; the label is bound into KDF contexts, so it
   is an exact string. *)
module KemAlgorithm = struct
  let x_wing = "x_wing"
  let x25519 = "x25519"
end

(* ------------------------------------------------------------------ *)
(* AEAD suite registry (Wire Precision: "AEAD suite registry")         *)
(* ------------------------------------------------------------------ *)

module AeadSuite = struct
  type t =
    | Aes256Gcm
    | Chacha20Poly1305

  let aes_256_gcm_str = "aes-256-gcm"
  let chacha20_poly1305_str = "chacha20-poly1305"

  let to_str = function
    | Aes256Gcm -> aes_256_gcm_str
    | Chacha20Poly1305 -> chacha20_poly1305_str

  let parse_str = function
    | s when s = aes_256_gcm_str -> Some Aes256Gcm
    | s when s = chacha20_poly1305_str -> Some Chacha20Poly1305
    | _ -> None

  let all_supported = [ Aes256Gcm; Chacha20Poly1305 ]
  let all_supported_str = List.map to_str all_supported

  (* Pick the first suite in [advertised] (preference order) this
     implementation supports. Used by whichever side chooses among an
     advertised list, so a suite outside the advertised list can never be
     selected. *)
  let select_supported (advertised : string list) : t option =
    List.find_map parse_str advertised
end

(* ------------------------------------------------------------------ *)
(* Ed25519 (classical: verification only before the sunset)            *)
(* ------------------------------------------------------------------ *)

(* Test fixtures and the migration paths use Ed25519 keys. New keys are
   ML-DSA-65 ([generate_signing_keypair]). Returns (public, 32-byte seed). *)
let generate_ed25519_keypair () : string * string =
  ensure_rng ();
  let priv, pub = Mirage_crypto_ec.Ed25519.generate () in
  ( string_of_cs (Mirage_crypto_ec.Ed25519.pub_to_cstruct pub),
    string_of_cs (Mirage_crypto_ec.Ed25519.priv_to_cstruct priv) )

let sign_ed25519 (private_key : string) (message : string) : string =
  if String.length private_key <> 32 then raise (Error "Ed25519 private key must be 32 bytes");
  match Mirage_crypto_ec.Ed25519.priv_of_cstruct (cs_of_string private_key) with
  | Error _ -> raise (Error "invalid Ed25519 private key")
  | Ok priv -> string_of_cs (Mirage_crypto_ec.Ed25519.sign ~key:priv (cs_of_string message))

let verify_ed25519 (public_key : string) (message : string) (signature : string) : bool =
  if String.length public_key <> 32 then false
  else
    match Mirage_crypto_ec.Ed25519.pub_of_cstruct (cs_of_string public_key) with
    | Error _ -> false
    | Ok pub -> (
      try Mirage_crypto_ec.Ed25519.verify ~key:pub (cs_of_string signature) ~msg:(cs_of_string message) with _ -> false)

(* ------------------------------------------------------------------ *)
(* ML-DSA-65 (FIPS 204) -- the signing algorithm of every new key       *)
(* ------------------------------------------------------------------ *)

(* Returns (public_key (1952 bytes), private_key (the 32-byte seed)). *)
let generate_ml_dsa_65_keypair () : string * string =
  let seed = random_bytes Pq.seed_len in
  (Pq.ml_dsa_65_public_key seed, seed)

let generate_signing_keypair = generate_ml_dsa_65_keypair

exception Unsupported_algorithm of string

(* The public key of a signing seed. *)
let signing_public_key (algorithm : string) (private_key : string) : string =
  try
    if algorithm = SigningAlgorithm.ml_dsa_65 then Pq.ml_dsa_65_public_key private_key
    else raise (Unsupported_algorithm algorithm)
  with Pq.Error msg -> raise (Error msg)

(* Sign [message]. ML-DSA-65 signs in hedged (randomized) mode. Ed25519
   signs only for test fixtures of the classical migration path. *)
let sign_with_algorithm (algorithm : string) (message : string) (private_key : string) : string =
  if algorithm = SigningAlgorithm.ml_dsa_65 then (try Pq.ml_dsa_65_sign private_key message with Pq.Error msg -> raise (Error msg))
  else if algorithm = SigningAlgorithm.ed25519 then sign_ed25519 private_key message
  else raise (Unsupported_algorithm algorithm)

exception Verification_failed of string

(* Verify a signature at the explicit instant [now]. Refuses a key
   algorithm that cannot sign, and an Ed25519 signature at or after the
   classical sunset ([Unsupported_algorithm]). Raises [Verification_failed]
   for a bad signature or a malformed key. *)
let resolve_and_verify ~(now : float) (algorithm : string) (message : string) (signature : string) (public_key : string) : unit =
  let ok =
    if algorithm = SigningAlgorithm.ml_dsa_65 then Pq.ml_dsa_65_verify public_key message signature
    else if algorithm = SigningAlgorithm.ed25519 then begin
      if not (classical_accepted_at now) then raise (Unsupported_algorithm "ed25519 (classical sunset passed)");
      verify_ed25519 public_key message signature
    end
    else raise (Unsupported_algorithm algorithm)
  in
  if not ok then raise (Verification_failed "signature verification failed")

(* ------------------------------------------------------------------ *)
(* X-Wing KEM -- the encryption algorithm of every new key             *)
(* ------------------------------------------------------------------ *)

(* Returns (public_key (1216 bytes), private_key (the 32-byte seed)). A
   dedicated encryption key, never derived from a signing key. *)
let generate_kem_keypair () : string * string =
  let seed = random_bytes Pq.seed_len in
  (Pq.x_wing_public_key seed, seed)

let kem_public_key (algorithm : string) (private_key : string) : string =
  if algorithm <> KemAlgorithm.x_wing then raise (Unsupported_algorithm algorithm);
  try Pq.x_wing_public_key private_key with Pq.Error msg -> raise (Error msg)

(* Encapsulate to [recipient_public]. [?randomness] (64 bytes) is a
   deterministic-test hook; production callers leave it out. Returns
   (kem_ciphertext, shared_secret). *)
let kem_encapsulate ?randomness (algorithm : string) (recipient_public : string) : string * string =
  if algorithm <> KemAlgorithm.x_wing then raise (Unsupported_algorithm algorithm);
  let eseed = match randomness with Some r -> r | None -> random_bytes 64 in
  try Pq.x_wing_encapsulate_derand recipient_public eseed with Pq.Error msg -> raise (Error msg)

(* Decapsulate. Returns (shared_secret, recipient_public_key). Refuses a
   non-contributory X25519 part. *)
let kem_decapsulate (algorithm : string) (kem_ciphertext : string) (recipient_private : string) : string * string =
  if algorithm <> KemAlgorithm.x_wing then raise (Unsupported_algorithm algorithm);
  try Pq.x_wing_decapsulate recipient_private kem_ciphertext with Pq.Error msg -> raise (Error msg)

(* ------------------------------------------------------------------ *)
(* Fingerprint                                                         *)
(* ------------------------------------------------------------------ *)

(* sha256(public_key_bytes) lowercase hex -- the canonical LinkKeys
   fingerprint format used everywhere (DNS fp=, channel binding keys, local RP
   identity). Uses [digestif] directly on OCaml strings (rather than
   [Mirage_crypto.Hash.SHA256] via a Cstruct round-trip) since this is the
   hottest, most-called primitive in the SDK and digestif's string-native
   API plus built-in [to_hex] avoids both a Cstruct conversion and a
   hand-rolled hex encode at every call site. *)
let fingerprint (public_key : string) : string =
  Digestif.SHA256.to_hex (Digestif.SHA256.digest_string public_key)

(* ------------------------------------------------------------------ *)
(* Signing key validity (revocation/expiry gate)                       *)
(* ------------------------------------------------------------------ *)

type key_validity =
  | Valid
  | Revoked
  | Expired
  | Bad_expiry

(* [now] is an explicit epoch-seconds float (never read from the system
   clock in this module, mirroring liblinkkeys's WASM-viable discipline). *)
let signing_key_validity (expires_at : string) (revoked_at : string option) (now : float) : key_validity =
  match revoked_at with
  | Some _ -> Revoked
  | None -> (
    match Timeutil.parse_rfc3339 expires_at with
    | exception Timeutil.Bad_timestamp _ -> Bad_expiry
    | expires -> if now > expires then Expired else Valid)

(* ------------------------------------------------------------------ *)
(* HKDF-SHA256 (RFC 5869)                                               *)
(* ------------------------------------------------------------------ *)

module Hkdf_sha256 = Hkdf.Make (Mirage_crypto.Hash.SHA256)

(* Full extract-then-expand, no salt. RFC 5869: an absent salt is treated
   as a string of HashLen zero bytes; passing an explicit zero-length
   Cstruct as the salt reaches the same HMAC computation either way (HMAC
   zero-pads any key shorter than the block size up to the block size, so
   an empty-string salt and a 32-byte all-zero salt both reduce to the
   same 64-byte all-zero HMAC key) -- this was verified directly against
   sdks/local-rp/conformance/callback_box.json's positive cases for BOTH
   suites during the crypto probe before this module was written out in
   full. *)
let hkdf_sha256_expand (shared_secret : string) (info : string) (length : int) : string =
  let prk = Hkdf_sha256.extract ~salt:(Cstruct.create 0) (cs_of_string shared_secret) in
  string_of_cs (Hkdf_sha256.expand ~prk ~info:(cs_of_string info) length)

(* ------------------------------------------------------------------ *)
(* AEAD                                                                 *)
(* ------------------------------------------------------------------ *)

let cipher_name_for = AeadSuite.to_str

let aead_encrypt (suite : AeadSuite.t) (key : string) (nonce : string) (aad : string) (plaintext : string) : string =
  let key_cs = cs_of_string key and nonce_cs = cs_of_string nonce and aad_cs = cs_of_string aad in
  let pt_cs = cs_of_string plaintext in
  try
    match suite with
    | AeadSuite.Aes256Gcm ->
      let k = Mirage_crypto.Cipher_block.AES.GCM.of_secret key_cs in
      string_of_cs (Mirage_crypto.Cipher_block.AES.GCM.authenticate_encrypt ~key:k ~nonce:nonce_cs ~adata:aad_cs pt_cs)
    | AeadSuite.Chacha20Poly1305 ->
      let k = Mirage_crypto.Chacha20.of_secret key_cs in
      string_of_cs (Mirage_crypto.Chacha20.authenticate_encrypt ~key:k ~nonce:nonce_cs ~adata:aad_cs pt_cs)
  with Invalid_argument msg -> raise (Error (Printf.sprintf "AEAD encryption failed (%s): %s" (cipher_name_for suite) msg))

let aead_decrypt (suite : AeadSuite.t) (key : string) (nonce : string) (aad : string) (ciphertext : string) : string
    =
  if String.length ciphertext < 16 then raise (Error "ciphertext too short to contain an AEAD tag");
  let key_cs = cs_of_string key and nonce_cs = cs_of_string nonce and aad_cs = cs_of_string aad in
  let ct_cs = cs_of_string ciphertext in
  let result =
    try
      match suite with
      | AeadSuite.Aes256Gcm ->
        let k = Mirage_crypto.Cipher_block.AES.GCM.of_secret key_cs in
        Mirage_crypto.Cipher_block.AES.GCM.authenticate_decrypt ~key:k ~nonce:nonce_cs ~adata:aad_cs ct_cs
      | AeadSuite.Chacha20Poly1305 ->
        let k = Mirage_crypto.Chacha20.of_secret key_cs in
        Mirage_crypto.Chacha20.authenticate_decrypt ~key:k ~nonce:nonce_cs ~adata:aad_cs ct_cs
    with Invalid_argument msg ->
      raise (Error (Printf.sprintf "AEAD decryption failed (%s): %s" (cipher_name_for suite) msg))
  in
  match result with
  | Some pt -> string_of_cs pt
  | None -> raise (Error "AEAD authentication failed")
