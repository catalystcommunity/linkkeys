(* Post-quantum primitives: ML-DSA-65 and the X-Wing KEM.

   ML-DSA-65, ML-KEM-768, SHA3-256 and SHAKE256 come from OpenSSL 3.5+
   libcrypto through [pq_stubs.c]: mirage-crypto 0.11 has none of them. X25519
   comes from mirage-crypto-ec. X-Wing is assembled here, exactly per
   draft-connolly-cfrg-xwing-kem-06 (byte-identical to -11), and is checked
   against the draft's test vectors in
   crates/liblinkkeys/tests/data/pq_known_answers.json by this package's
   tests.

   Every private key is a 32-byte seed. ML-DSA-65 derives its key pair from
   the seed xi (FIPS 204 ML-DSA.KeyGen_internal). X-Wing expands its seed with
   SHAKE256 into the ML-KEM-768 seed (d || z) and the X25519 private key. *)

external mldsa65_public_of_seed : string -> string = "lk_mldsa65_public_of_seed"
external mldsa65_sign_raw : string -> string -> bool -> string = "lk_mldsa65_sign"
external mldsa65_verify : string -> string -> string -> string -> bool = "lk_mldsa65_verify"
external mlkem768_public_of_seed : string -> string = "lk_mlkem768_public_of_seed"
external mlkem768_encapsulate : string -> string -> string * string = "lk_mlkem768_encapsulate"
external mlkem768_decapsulate : string -> string -> string = "lk_mlkem768_decapsulate"
external sha3_256 : string -> string = "lk_sha3_256"
external shake256 : string -> int -> string = "lk_shake256"

let ml_dsa_65_public_key_len = 1952
let ml_dsa_65_signature_len = 3309
let x_wing_public_key_len = 1216
let x_wing_ciphertext_len = 1120
let seed_len = 32

exception Error of string

let wrap f = try f () with Failure msg | Invalid_argument msg -> raise (Error msg)

(* ------------------------------------------------------------------ *)
(* ML-DSA-65 (FIPS 204, pure, empty context)                           *)
(* ------------------------------------------------------------------ *)

let ml_dsa_65_public_key (seed : string) : string =
  if String.length seed <> seed_len then raise (Error "ML-DSA-65 private key must be a 32-byte seed");
  wrap (fun () -> mldsa65_public_of_seed seed)

(* Hedged (randomized) signing, the production mode. *)
let ml_dsa_65_sign (seed : string) (message : string) : string =
  if String.length seed <> seed_len then raise (Error "ML-DSA-65 private key must be a 32-byte seed");
  wrap (fun () -> mldsa65_sign_raw seed message false)

(* The FIPS 204 deterministic variant (rnd = 32 zero bytes). Only tests use
   it, to compare with the conformance vectors byte for byte. *)
let ml_dsa_65_sign_deterministic (seed : string) (message : string) : string =
  if String.length seed <> seed_len then raise (Error "ML-DSA-65 private key must be a 32-byte seed");
  wrap (fun () -> mldsa65_sign_raw seed message true)

(* False for a wrong length, a malformed key or a bad signature. *)
let ml_dsa_65_verify_with_context ~(context : string) (public_key : string) (message : string) (signature : string) : bool =
  try mldsa65_verify public_key message signature context with Failure _ | Invalid_argument _ -> false

(* LinkKeys verification: the empty context. *)
let ml_dsa_65_verify (public_key : string) (message : string) (signature : string) : bool =
  ml_dsa_65_verify_with_context ~context:"" public_key message signature

(* ------------------------------------------------------------------ *)
(* X-Wing (draft-connolly-cfrg-xwing-kem-06)                           *)
(* ------------------------------------------------------------------ *)

(* The label is the six ASCII bytes backslash . / / ^ backslash. *)
let x_wing_label = "\x5c\x2e\x2f\x2f\x5e\x5c"
let ml_kem_768_public_key_len = 1184
let ml_kem_768_ciphertext_len = 1088

let x25519_public (secret : string) : string =
  match Mirage_crypto_ec.X25519.secret_of_cs (Cstruct.of_string secret) with
  | Ok (_, pub) -> Cstruct.to_string pub
  | Error _ -> raise (Error "invalid X25519 private key")

(* X25519(secret, peer). [Error] for a low-order (non-contributory) peer
   key: the all-zero output. *)
let x25519 (secret : string) (peer : string) : string =
  match Mirage_crypto_ec.X25519.secret_of_cs (Cstruct.of_string secret) with
  | Error _ -> raise (Error "invalid X25519 private key")
  | Ok (s, _) -> (
    match Mirage_crypto_ec.X25519.key_exchange s (Cstruct.of_string peer) with
    | Ok shared -> Cstruct.to_string shared
    | Error `Low_order -> raise (Error "non-contributory X25519 key in the X-Wing ciphertext")
    | Error _ -> raise (Error "X25519 key exchange failed"))

(* expandDecapsulationKey: (ml_kem_seed (d || z), x25519 secret, public key). *)
let x_wing_expand (seed : string) : string * string * string =
  if String.length seed <> seed_len then raise (Error "X-Wing private key must be a 32-byte seed");
  let expanded = wrap (fun () -> shake256 seed 96) in
  let ml_kem_seed = String.sub expanded 0 64 in
  let sk_x = String.sub expanded 64 32 in
  let pk_m = wrap (fun () -> mlkem768_public_of_seed ml_kem_seed) in
  let pk_x = x25519_public sk_x in
  (ml_kem_seed, sk_x, pk_m ^ pk_x)

let x_wing_public_key (seed : string) : string =
  let _, _, pk = x_wing_expand seed in
  pk

let combiner ~ss_m ~ss_x ~ct_x ~pk_x = sha3_256 (ss_m ^ ss_x ^ ct_x ^ pk_x ^ x_wing_label)

(* EncapsulateDerand with the 64-byte [eseed]. Returns (ciphertext,
   shared_secret). *)
let x_wing_encapsulate_derand (public_key : string) (eseed : string) : string * string =
  if String.length public_key <> x_wing_public_key_len then raise (Error "X-Wing public key must be 1216 bytes");
  if String.length eseed <> 64 then raise (Error "X-Wing encapsulation seed must be 64 bytes");
  let pk_m = String.sub public_key 0 ml_kem_768_public_key_len in
  let pk_x = String.sub public_key ml_kem_768_public_key_len 32 in
  let ek_x = String.sub eseed 32 32 in
  let ct_x = x25519_public ek_x in
  let ss_x = x25519 ek_x pk_x in
  let ct_m, ss_m = wrap (fun () -> mlkem768_encapsulate pk_m (String.sub eseed 0 32)) in
  (ct_m ^ ct_x, combiner ~ss_m ~ss_x ~ct_x ~pk_x)

(* Decapsulate. Refuses a non-contributory X25519 part, like liblinkkeys
   ([DecapsulationKeyRejectNonContrib]). Returns (shared_secret,
   recipient_public_key). *)
let x_wing_decapsulate (seed : string) (ciphertext : string) : string * string =
  if String.length ciphertext <> x_wing_ciphertext_len then raise (Error "X-Wing ciphertext must be 1120 bytes");
  let ml_kem_seed, sk_x, pk = x_wing_expand seed in
  let ct_m = String.sub ciphertext 0 ml_kem_768_ciphertext_len in
  let ct_x = String.sub ciphertext ml_kem_768_ciphertext_len 32 in
  let pk_x = String.sub pk ml_kem_768_public_key_len 32 in
  let ss_m = wrap (fun () -> mlkem768_decapsulate ml_kem_seed ct_m) in
  let ss_x = x25519 sk_x ct_x in
  (combiner ~ss_m ~ss_x ~ct_x ~pk_x, pk)
