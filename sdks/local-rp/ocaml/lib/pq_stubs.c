/* OpenSSL 3.5+ bindings for the post-quantum primitives of this SDK.

   mirage-crypto 0.11 has no ML-DSA, no ML-KEM, no SHA-3 and no SHAKE. This
   file binds the libcrypto implementations (docs/post-quantum-migration.md,
   decision D11). It exposes only small, total functions over byte strings:

   - ML-DSA-65 (FIPS 204, pure, empty context): public key from the 32-byte
     seed xi, sign (hedged or deterministic), verify.
   - ML-KEM-768 (FIPS 203): encapsulation key from the 64-byte seed d || z,
     encapsulate (optional 32-byte message m for known-answer tests),
     decapsulate with the 64-byte seed.
   - SHA3-256 and SHAKE256, for the X-Wing combiner and key expansion.

   X-Wing itself (draft-connolly-cfrg-xwing-kem-06) is assembled in OCaml
   from these parts and the X25519 of mirage-crypto-ec (see pq.ml).

   Every function raises [Failure] on an error. No function keeps state. */

#include <string.h>

#include <caml/alloc.h>
#include <caml/fail.h>
#include <caml/memory.h>
#include <caml/mlvalues.h>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/opensslv.h>
#include <openssl/params.h>

#if OPENSSL_VERSION_NUMBER < 0x30500000L
#error "linkkeys_local_rp needs OpenSSL 3.5 or later (ML-DSA, ML-KEM)"
#endif

#define MLDSA65_PUB_LEN 1952
#define MLDSA65_SIG_LEN 3309
#define MLKEM768_PUB_LEN 1184
#define MLKEM768_CT_LEN 1088
#define MLKEM_SS_LEN 32

static const unsigned char *bytes_of(value s) { return (const unsigned char *)String_val(s); }

static EVP_PKEY *keygen_from_seed(const char *alg, const char *param, const unsigned char *seed, size_t seed_len) {
  EVP_PKEY *pkey = NULL;
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);
  if (ctx == NULL) return NULL;
  OSSL_PARAM params[2];
  params[0] = OSSL_PARAM_construct_octet_string(param, (void *)seed, seed_len);
  params[1] = OSSL_PARAM_construct_end();
  if (EVP_PKEY_keygen_init(ctx) <= 0 || EVP_PKEY_CTX_set_params(ctx, params) <= 0 || EVP_PKEY_generate(ctx, &pkey) <= 0) {
    EVP_PKEY_free(pkey);
    pkey = NULL;
  }
  EVP_PKEY_CTX_free(ctx);
  return pkey;
}

static value raw_public_key(EVP_PKEY *pkey, size_t expected) {
  CAMLparam0();
  CAMLlocal1(out);
  unsigned char buf[MLDSA65_PUB_LEN];
  size_t len = sizeof(buf);
  if (EVP_PKEY_get_raw_public_key(pkey, buf, &len) <= 0 || len != expected) {
    EVP_PKEY_free(pkey);
    caml_failwith("OpenSSL: cannot read the public key");
  }
  EVP_PKEY_free(pkey);
  out = caml_alloc_initialized_string(len, (const char *)buf);
  CAMLreturn(out);
}

/* ------------------------------------------------------------------ */
/* ML-DSA-65                                                           */
/* ------------------------------------------------------------------ */

CAMLprim value lk_mldsa65_public_of_seed(value seed) {
  CAMLparam1(seed);
  if (caml_string_length(seed) != 32) caml_invalid_argument("ML-DSA-65 seed must be 32 bytes");
  EVP_PKEY *pkey = keygen_from_seed("ML-DSA-65", OSSL_PKEY_PARAM_ML_DSA_SEED, bytes_of(seed), 32);
  if (pkey == NULL) caml_failwith("OpenSSL: ML-DSA-65 key generation from seed failed");
  CAMLreturn(raw_public_key(pkey, MLDSA65_PUB_LEN));
}

CAMLprim value lk_mldsa65_sign(value seed, value msg, value deterministic) {
  CAMLparam3(seed, msg, deterministic);
  CAMLlocal1(out);
  if (caml_string_length(seed) != 32) caml_invalid_argument("ML-DSA-65 seed must be 32 bytes");
  EVP_PKEY *pkey = keygen_from_seed("ML-DSA-65", OSSL_PKEY_PARAM_ML_DSA_SEED, bytes_of(seed), 32);
  if (pkey == NULL) caml_failwith("OpenSSL: ML-DSA-65 key generation from seed failed");
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
  EVP_SIGNATURE *alg = EVP_SIGNATURE_fetch(NULL, "ML-DSA-65", NULL);
  int det = Bool_val(deterministic) ? 1 : 0;
  OSSL_PARAM params[2];
  params[0] = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC, &det);
  params[1] = OSSL_PARAM_construct_end();
  unsigned char sig[MLDSA65_SIG_LEN];
  size_t sig_len = sizeof(sig);
  int ok = ctx != NULL && alg != NULL && EVP_PKEY_sign_message_init(ctx, alg, params) > 0 &&
           EVP_PKEY_sign(ctx, sig, &sig_len, bytes_of(msg), caml_string_length(msg)) > 0 && sig_len == MLDSA65_SIG_LEN;
  EVP_SIGNATURE_free(alg);
  EVP_PKEY_CTX_free(ctx);
  EVP_PKEY_free(pkey);
  if (!ok) caml_failwith("OpenSSL: ML-DSA-65 signing failed");
  out = caml_alloc_initialized_string(sig_len, (const char *)sig);
  CAMLreturn(out);
}

/* [context] is the FIPS 204 context string. LinkKeys always passes the
   empty string; the NIST known-answer tests use other values. */
CAMLprim value lk_mldsa65_verify(value pub, value msg, value sig, value context) {
  CAMLparam4(pub, msg, sig, context);
  if (caml_string_length(pub) != MLDSA65_PUB_LEN || caml_string_length(sig) != MLDSA65_SIG_LEN ||
      caml_string_length(context) > 255)
    CAMLreturn(Val_false);
  EVP_PKEY *pkey = EVP_PKEY_new_raw_public_key_ex(NULL, "ML-DSA-65", NULL, bytes_of(pub), MLDSA65_PUB_LEN);
  if (pkey == NULL) CAMLreturn(Val_false);
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
  EVP_SIGNATURE *alg = EVP_SIGNATURE_fetch(NULL, "ML-DSA-65", NULL);
  OSSL_PARAM params[2];
  params[0] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void *)bytes_of(context),
                                                caml_string_length(context));
  params[1] = OSSL_PARAM_construct_end();
  int ok = ctx != NULL && alg != NULL && EVP_PKEY_verify_message_init(ctx, alg, params) > 0 &&
           EVP_PKEY_verify(ctx, bytes_of(sig), MLDSA65_SIG_LEN, bytes_of(msg), caml_string_length(msg)) == 1;
  EVP_SIGNATURE_free(alg);
  EVP_PKEY_CTX_free(ctx);
  EVP_PKEY_free(pkey);
  CAMLreturn(Val_bool(ok));
}

/* ------------------------------------------------------------------ */
/* ML-KEM-768                                                          */
/* ------------------------------------------------------------------ */

CAMLprim value lk_mlkem768_public_of_seed(value seed) {
  CAMLparam1(seed);
  if (caml_string_length(seed) != 64) caml_invalid_argument("ML-KEM-768 seed must be 64 bytes");
  EVP_PKEY *pkey = keygen_from_seed("ML-KEM-768", OSSL_PKEY_PARAM_ML_KEM_SEED, bytes_of(seed), 64);
  if (pkey == NULL) caml_failwith("OpenSSL: ML-KEM-768 key generation from seed failed");
  CAMLreturn(raw_public_key(pkey, MLKEM768_PUB_LEN));
}

/* [m] is the 32-byte encapsulation randomness, or the empty string for
   OS randomness. Returns (ciphertext, shared_secret). */
CAMLprim value lk_mlkem768_encapsulate(value pub, value m) {
  CAMLparam2(pub, m);
  CAMLlocal3(res, ct_v, ss_v);
  size_t m_len = caml_string_length(m);
  if (caml_string_length(pub) != MLKEM768_PUB_LEN) caml_invalid_argument("ML-KEM-768 public key must be 1184 bytes");
  if (m_len != 0 && m_len != 32) caml_invalid_argument("ML-KEM-768 encapsulation randomness must be 32 bytes");
  EVP_PKEY *pkey = EVP_PKEY_new_raw_public_key_ex(NULL, "ML-KEM-768", NULL, bytes_of(pub), MLKEM768_PUB_LEN);
  if (pkey == NULL) caml_failwith("OpenSSL: invalid ML-KEM-768 public key");
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
  unsigned char ikme[32];
  OSSL_PARAM params[2];
  if (m_len == 32) {
    memcpy(ikme, bytes_of(m), 32);
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_KEM_PARAM_IKME, ikme, 32);
    params[1] = OSSL_PARAM_construct_end();
  } else {
    params[0] = OSSL_PARAM_construct_end();
  }
  unsigned char ct[MLKEM768_CT_LEN];
  unsigned char ss[MLKEM_SS_LEN];
  size_t ct_len = sizeof(ct), ss_len = sizeof(ss);
  int ok = ctx != NULL && EVP_PKEY_encapsulate_init(ctx, params) > 0 &&
           EVP_PKEY_encapsulate(ctx, ct, &ct_len, ss, &ss_len) > 0 && ct_len == MLKEM768_CT_LEN && ss_len == MLKEM_SS_LEN;
  OPENSSL_cleanse(ikme, sizeof(ikme));
  EVP_PKEY_CTX_free(ctx);
  EVP_PKEY_free(pkey);
  if (!ok) {
    OPENSSL_cleanse(ss, sizeof(ss));
    caml_failwith("OpenSSL: ML-KEM-768 encapsulation failed");
  }
  ct_v = caml_alloc_initialized_string(ct_len, (const char *)ct);
  ss_v = caml_alloc_initialized_string(ss_len, (const char *)ss);
  OPENSSL_cleanse(ss, sizeof(ss));
  res = caml_alloc_tuple(2);
  Store_field(res, 0, ct_v);
  Store_field(res, 1, ss_v);
  CAMLreturn(res);
}

CAMLprim value lk_mlkem768_decapsulate(value seed, value ct) {
  CAMLparam2(seed, ct);
  CAMLlocal1(out);
  if (caml_string_length(seed) != 64) caml_invalid_argument("ML-KEM-768 seed must be 64 bytes");
  if (caml_string_length(ct) != MLKEM768_CT_LEN) caml_failwith("ML-KEM-768 ciphertext must be 1088 bytes");
  EVP_PKEY *pkey = keygen_from_seed("ML-KEM-768", OSSL_PKEY_PARAM_ML_KEM_SEED, bytes_of(seed), 64);
  if (pkey == NULL) caml_failwith("OpenSSL: ML-KEM-768 key generation from seed failed");
  EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
  unsigned char ss[MLKEM_SS_LEN];
  size_t ss_len = sizeof(ss);
  int ok = ctx != NULL && EVP_PKEY_decapsulate_init(ctx, NULL) > 0 &&
           EVP_PKEY_decapsulate(ctx, ss, &ss_len, bytes_of(ct), MLKEM768_CT_LEN) > 0 && ss_len == MLKEM_SS_LEN;
  EVP_PKEY_CTX_free(ctx);
  EVP_PKEY_free(pkey);
  if (!ok) {
    OPENSSL_cleanse(ss, sizeof(ss));
    caml_failwith("OpenSSL: ML-KEM-768 decapsulation failed");
  }
  out = caml_alloc_initialized_string(ss_len, (const char *)ss);
  OPENSSL_cleanse(ss, sizeof(ss));
  CAMLreturn(out);
}

/* ------------------------------------------------------------------ */
/* SHA3-256 / SHAKE256                                                 */
/* ------------------------------------------------------------------ */

static value digest(const char *name, value data, size_t out_len, int xof) {
  CAMLparam1(data);
  CAMLlocal1(out);
  unsigned char buf[128];
  if (out_len > sizeof(buf)) caml_invalid_argument("digest output too long");
  EVP_MD *md = EVP_MD_fetch(NULL, name, NULL);
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  unsigned int len = (unsigned int)out_len;
  int ok = md != NULL && ctx != NULL && EVP_DigestInit_ex2(ctx, md, NULL) > 0 &&
           EVP_DigestUpdate(ctx, bytes_of(data), caml_string_length(data)) > 0 &&
           (xof ? EVP_DigestFinalXOF(ctx, buf, out_len) > 0 : (EVP_DigestFinal_ex(ctx, buf, &len) > 0 && len == out_len));
  EVP_MD_CTX_free(ctx);
  EVP_MD_free(md);
  if (!ok) {
    OPENSSL_cleanse(buf, sizeof(buf));
    caml_failwith("OpenSSL: digest failed");
  }
  out = caml_alloc_initialized_string(out_len, (const char *)buf);
  OPENSSL_cleanse(buf, sizeof(buf));
  CAMLreturn(out);
}

CAMLprim value lk_sha3_256(value data) { return digest("SHA3-256", data, 32, 0); }

CAMLprim value lk_shake256(value data, value len) { return digest("SHAKE256", data, (size_t)Long_val(len), 1); }
