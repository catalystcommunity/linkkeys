#include <stdlib.h>
#include "crypto.h"

#include <string.h>
#include <time.h>

#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>

#include "error.h"

void lrp_sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    unsigned int outlen = 0;
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_sha256(), NULL);
    EVP_DigestUpdate(ctx, data, len);
    EVP_DigestFinal_ex(ctx, out, &outlen);
    EVP_MD_CTX_free(ctx);
}

static const char HEX_CHARS[] = "0123456789abcdef";

void lrp_fingerprint_hex(const uint8_t *public_key, size_t public_key_len,
                          char out[LRP_FINGERPRINT_HEX_LEN + 1]) {
    uint8_t digest[32];
    lrp_sha256(public_key, public_key_len, digest);
    for (size_t i = 0; i < 32; i++) {
        out[i * 2] = HEX_CHARS[digest[i] >> 4];
        out[i * 2 + 1] = HEX_CHARS[digest[i] & 0x0f];
    }
    out[64] = '\0';
}

int lrp_rand_bytes(uint8_t *out, size_t len, lrp_error *err) {
    if (len == 0) return 0;
    if (RAND_bytes(out, (int)len) != 1) {
        return lrp_fail(err, LRP_ERR_CRYPTO, "RAND_bytes failed");
    }
    return 0;
}

int lrp_bytes_to_hex(const uint8_t *data, size_t len, lrp_str *out, lrp_error *err) {
    char *buf = (char *)malloc(len * 2 + 1);
    if (buf == NULL) return lrp_fail(err, LRP_ERR_OUT_OF_MEMORY, "out of memory");
    for (size_t i = 0; i < len; i++) {
        buf[i * 2] = HEX_CHARS[data[i] >> 4];
        buf[i * 2 + 1] = HEX_CHARS[data[i] & 0x0f];
    }
    buf[len * 2] = '\0';
    out->data = buf;
    return 0;
}

static int hex_nibble(char c, uint8_t *out) {
    if (c >= '0' && c <= '9') { *out = (uint8_t)(c - '0'); return 0; }
    if (c >= 'a' && c <= 'f') { *out = (uint8_t)(c - 'a' + 10); return 0; }
    if (c >= 'A' && c <= 'F') { *out = (uint8_t)(c - 'A' + 10); return 0; }
    return -1;
}

int lrp_hex_to_bytes(const char *hex, lrp_bytes *out, lrp_error *err) {
    size_t len = strlen(hex);
    if (len % 2 != 0) return lrp_fail(err, LRP_ERR_INVALID_INPUT, "hex string has odd length");
    size_t n = len / 2;
    uint8_t *buf = (uint8_t *)malloc(n > 0 ? n : 1);
    if (buf == NULL) return lrp_fail(err, LRP_ERR_OUT_OF_MEMORY, "out of memory");
    for (size_t i = 0; i < n; i++) {
        uint8_t hi, lo;
        if (hex_nibble(hex[i * 2], &hi) != 0 || hex_nibble(hex[i * 2 + 1], &lo) != 0) {
            free(buf);
            return lrp_fail(err, LRP_ERR_INVALID_INPUT, "invalid hex character");
        }
        buf[i] = (uint8_t)((hi << 4) | lo);
    }
    out->data = buf;
    out->len = n;
    return 0;
}

/* --------------------------------------------------------------------- */
/* ML-DSA-65                                                              */
/* --------------------------------------------------------------------- */

static EVP_PKEY *seed_key(const char *alg, const uint8_t *seed, size_t seed_len,
                          const char *seed_param) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);
    EVP_PKEY *pkey = NULL;
    OSSL_PARAM params[2];
    params[0] = OSSL_PARAM_construct_octet_string(seed_param, (void *)seed, seed_len);
    params[1] = OSSL_PARAM_construct_end();
    if (ctx == NULL || EVP_PKEY_fromdata_init(ctx) != 1 ||
        EVP_PKEY_fromdata(ctx, &pkey, EVP_PKEY_KEYPAIR, params) != 1) {
        pkey = NULL;
    }
    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

static int raw_public(EVP_PKEY *pkey, uint8_t *out, size_t want) {
    size_t len = want;
    return EVP_PKEY_get_raw_public_key(pkey, out, &len) == 1 && len == want ? 0 : -1;
}

int lrp_ml_dsa_65_public_from_seed(const uint8_t seed[32],
                                    uint8_t pub_out[LRP_ML_DSA_65_PUBLIC_KEY_LEN],
                                    lrp_error *err) {
    EVP_PKEY *pkey = seed_key("ML-DSA-65", seed, 32, OSSL_PKEY_PARAM_ML_DSA_SEED);
    int rc = pkey != NULL ? raw_public(pkey, pub_out, LRP_ML_DSA_65_PUBLIC_KEY_LEN) : -1;
    EVP_PKEY_free(pkey);
    if (rc != 0) return lrp_fail(err, LRP_ERR_CRYPTO, "ml_dsa_65: key derivation failed");
    return 0;
}

int lrp_ml_dsa_65_generate(uint8_t seed_out[32], uint8_t pub_out[LRP_ML_DSA_65_PUBLIC_KEY_LEN],
                            lrp_error *err) {
    if (lrp_rand_bytes(seed_out, 32, err) != 0) return -1;
    return lrp_ml_dsa_65_public_from_seed(seed_out, pub_out, err);
}

static int ml_dsa_65_sign_impl(const uint8_t seed[32], const uint8_t *msg, size_t msg_len,
                               uint8_t sig_out[LRP_ML_DSA_65_SIGNATURE_LEN], int deterministic,
                               lrp_error *err) {
    EVP_PKEY *pkey = seed_key("ML-DSA-65", seed, 32, OSSL_PKEY_PARAM_ML_DSA_SEED);
    EVP_SIGNATURE *alg = EVP_SIGNATURE_fetch(NULL, "ML-DSA-65", NULL);
    EVP_PKEY_CTX *ctx = pkey != NULL ? EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL) : NULL;
    int det = deterministic;
    OSSL_PARAM params[2];
    params[0] = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC, &det);
    params[1] = OSSL_PARAM_construct_end();
    int rc = -1;
    size_t sig_len = LRP_ML_DSA_65_SIGNATURE_LEN;
    if (ctx != NULL && alg != NULL && EVP_PKEY_sign_message_init(ctx, alg, params) == 1 &&
        EVP_PKEY_sign(ctx, sig_out, &sig_len, msg, msg_len) == 1 &&
        sig_len == LRP_ML_DSA_65_SIGNATURE_LEN) {
        rc = 0;
    }
    EVP_PKEY_CTX_free(ctx);
    EVP_SIGNATURE_free(alg);
    EVP_PKEY_free(pkey);
    if (rc != 0) return lrp_fail(err, LRP_ERR_CRYPTO, "ml_dsa_65: signing failed");
    return 0;
}

static int g_test_deterministic_signing = 0;

void lrp_test_set_deterministic_signing(int on) { g_test_deterministic_signing = on != 0; }

int lrp_ml_dsa_65_sign(const uint8_t seed[32], const uint8_t *msg, size_t msg_len,
                        uint8_t sig_out[LRP_ML_DSA_65_SIGNATURE_LEN], lrp_error *err) {
    return ml_dsa_65_sign_impl(seed, msg, msg_len, sig_out, g_test_deterministic_signing, err);
}

int lrp_ml_dsa_65_sign_deterministic(const uint8_t seed[32], const uint8_t *msg, size_t msg_len,
                                      uint8_t sig_out[LRP_ML_DSA_65_SIGNATURE_LEN],
                                      lrp_error *err) {
    return ml_dsa_65_sign_impl(seed, msg, msg_len, sig_out, 1, err);
}

int lrp_ml_dsa_65_verify(const uint8_t *pub, size_t pub_len, const uint8_t *msg, size_t msg_len,
                          const uint8_t *sig, size_t sig_len, const uint8_t *context,
                          size_t context_len, lrp_error *err) {
    if (pub_len != LRP_ML_DSA_65_PUBLIC_KEY_LEN) {
        return lrp_fail(err, LRP_ERR_VERIFICATION, "ml_dsa_65: public key must be 1952 bytes");
    }
    if (sig_len != LRP_ML_DSA_65_SIGNATURE_LEN) {
        return lrp_fail(err, LRP_ERR_VERIFICATION, "ml_dsa_65: signature must be 3309 bytes");
    }
    EVP_PKEY *pkey = EVP_PKEY_new_raw_public_key_ex(NULL, "ML-DSA-65", NULL, pub, pub_len);
    EVP_SIGNATURE *alg = EVP_SIGNATURE_fetch(NULL, "ML-DSA-65", NULL);
    EVP_PKEY_CTX *ctx = pkey != NULL ? EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL) : NULL;
    OSSL_PARAM params[2];
    static const uint8_t empty = 0;
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                                                  (void *)(context != NULL ? context : &empty),
                                                  context != NULL ? context_len : 0);
    params[1] = OSSL_PARAM_construct_end();
    int rc = -1;
    if (ctx != NULL && alg != NULL && EVP_PKEY_verify_message_init(ctx, alg, params) == 1 &&
        EVP_PKEY_verify(ctx, sig, sig_len, msg, msg_len) == 1) {
        rc = 0;
    }
    EVP_PKEY_CTX_free(ctx);
    EVP_SIGNATURE_free(alg);
    EVP_PKEY_free(pkey);
    ERR_clear_error();
    if (rc != 0) return lrp_fail(err, LRP_ERR_VERIFICATION, "ml_dsa_65: signature verification failed");
    return 0;
}

/* --------------------------------------------------------------------- */
/* Ed25519 (verify only)                                                  */
/* --------------------------------------------------------------------- */

int lrp_ed25519_verify(const uint8_t pub[32], const uint8_t *msg, size_t msg_len,
                        const uint8_t *sig, size_t sig_len, lrp_error *err) {
    if (sig_len != 64) {
        return lrp_fail(err, LRP_ERR_VERIFICATION, "ed25519: signature must be 64 bytes");
    }
    EVP_PKEY *pkey = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, pub, 32);
    if (pkey == NULL) return lrp_fail(err, LRP_ERR_VERIFICATION, "ed25519: invalid public key");
    EVP_MD_CTX *mdctx = EVP_MD_CTX_new();
    int rc = -1;
    if (mdctx != NULL && EVP_DigestVerifyInit(mdctx, NULL, NULL, NULL, pkey) == 1 &&
        EVP_DigestVerify(mdctx, sig, sig_len, msg, msg_len) == 1) {
        rc = 0;
    }
    if (rc != 0) lrp_fail(err, LRP_ERR_VERIFICATION, "ed25519: signature verification failed");
    if (mdctx != NULL) EVP_MD_CTX_free(mdctx);
    EVP_PKEY_free(pkey);
    return rc;
}

int lrp_resolve_and_verify_at(const char *algorithm, const uint8_t *msg, size_t msg_len,
                               const uint8_t *sig, size_t sig_len, const uint8_t *pubkey,
                               size_t pubkey_len, int64_t now_unix, lrp_error *err) {
    if (algorithm != NULL && strcmp(algorithm, "ml_dsa_65") == 0) {
        return lrp_ml_dsa_65_verify(pubkey, pubkey_len, msg, msg_len, sig, sig_len, NULL, 0, err);
    }
    if (algorithm != NULL && strcmp(algorithm, "ed25519") == 0) {
        if (now_unix >= LRP_CLASSICAL_SUNSET_UNIX) {
            return lrp_fail(err, LRP_ERR_VERIFICATION,
                             "unsupported signing algorithm: ed25519 (classical sunset passed)");
        }
        if (pubkey_len != 32) {
            return lrp_fail(err, LRP_ERR_VERIFICATION, "ed25519: public key must be 32 bytes");
        }
        return lrp_ed25519_verify(pubkey, msg, msg_len, sig, sig_len, err);
    }
    return lrp_fail(err, LRP_ERR_VERIFICATION, "unsupported signing algorithm: %s",
                     algorithm != NULL ? algorithm : "(null)");
}

int lrp_resolve_and_verify(const char *algorithm, const uint8_t *msg, size_t msg_len,
                            const uint8_t *sig, size_t sig_len, const uint8_t *pubkey,
                            size_t pubkey_len, lrp_error *err) {
    return lrp_resolve_and_verify_at(algorithm, msg, msg_len, sig, sig_len, pubkey, pubkey_len,
                                     (int64_t)time(NULL), err);
}

/* --------------------------------------------------------------------- */
/* X-Wing (draft-connolly-cfrg-xwing-kem-06)                              */
/* --------------------------------------------------------------------- */

#define ML_KEM_768_PUBLIC_LEN 1184
#define ML_KEM_768_CIPHERTEXT_LEN 1088

/* XWingLabel = "\.//^\" */
static const uint8_t XWING_LABEL[6] = {0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c};

/* X25519(scalar, point) — point == NULL means the base point. Fails on an
 * all-zero result (OpenSSL refuses it, too). */
static int x25519(const uint8_t scalar[32], const uint8_t *point, uint8_t out[32]) {
    EVP_PKEY *priv = EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, NULL, scalar, 32);
    if (priv == NULL) return -1;
    int rc = -1;
    if (point == NULL) {
        rc = raw_public(priv, out, 32);
    } else {
        EVP_PKEY *peer = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, point, 32);
        EVP_PKEY_CTX *ctx = peer != NULL ? EVP_PKEY_CTX_new(priv, NULL) : NULL;
        size_t len = 32;
        if (ctx != NULL && EVP_PKEY_derive_init(ctx) == 1 &&
            EVP_PKEY_derive_set_peer(ctx, peer) == 1 && EVP_PKEY_derive(ctx, out, &len) == 1 &&
            len == 32) {
            static const uint8_t zero32[32] = {0};
            rc = CRYPTO_memcmp(out, zero32, 32) == 0 ? -1 : 0;
        }
        EVP_PKEY_CTX_free(ctx);
        EVP_PKEY_free(peer);
    }
    EVP_PKEY_free(priv);
    ERR_clear_error();
    return rc;
}

/* expanded = SHAKE256(sk, 96): ML-KEM seed (d || z) = [0:64], sk_X = [64:96]. */
static int x_wing_expand(const uint8_t seed[32], uint8_t expanded[96]) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    int ok = ctx != NULL && EVP_DigestInit_ex(ctx, EVP_shake256(), NULL) == 1 &&
             EVP_DigestUpdate(ctx, seed, 32) == 1 && EVP_DigestFinalXOF(ctx, expanded, 96) == 1;
    EVP_MD_CTX_free(ctx);
    return ok ? 0 : -1;
}

static int x_wing_combiner(const uint8_t ss_m[32], const uint8_t ss_x[32], const uint8_t ct_x[32],
                           const uint8_t pk_x[32], uint8_t out[32]) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    unsigned int len = 0;
    int ok = ctx != NULL && EVP_DigestInit_ex(ctx, EVP_sha3_256(), NULL) == 1 &&
             EVP_DigestUpdate(ctx, ss_m, 32) == 1 && EVP_DigestUpdate(ctx, ss_x, 32) == 1 &&
             EVP_DigestUpdate(ctx, ct_x, 32) == 1 && EVP_DigestUpdate(ctx, pk_x, 32) == 1 &&
             EVP_DigestUpdate(ctx, XWING_LABEL, sizeof(XWING_LABEL)) == 1 &&
             EVP_DigestFinal_ex(ctx, out, &len) == 1 && len == 32;
    EVP_MD_CTX_free(ctx);
    return ok ? 0 : -1;
}

/* The ML-KEM key, X25519 secret and full public key of an X-Wing seed. */
static int x_wing_expand_keys(const uint8_t seed[32], EVP_PKEY **ml_kem, uint8_t sk_x[32],
                              uint8_t pub_out[LRP_X_WING_PUBLIC_KEY_LEN]) {
    uint8_t expanded[96];
    int rc = -1;
    *ml_kem = NULL;
    if (x_wing_expand(seed, expanded) != 0) goto done;
    *ml_kem = seed_key("ML-KEM-768", expanded, 64, OSSL_PKEY_PARAM_ML_KEM_SEED);
    if (*ml_kem == NULL) goto done;
    if (raw_public(*ml_kem, pub_out, ML_KEM_768_PUBLIC_LEN) != 0) goto done;
    memcpy(sk_x, expanded + 64, 32);
    if (x25519(sk_x, NULL, pub_out + ML_KEM_768_PUBLIC_LEN) != 0) goto done;
    rc = 0;
done:
    OPENSSL_cleanse(expanded, sizeof(expanded));
    if (rc != 0) {
        EVP_PKEY_free(*ml_kem);
        *ml_kem = NULL;
    }
    return rc;
}

int lrp_x_wing_public_from_seed(const uint8_t seed[32],
                                 uint8_t pub_out[LRP_X_WING_PUBLIC_KEY_LEN], lrp_error *err) {
    EVP_PKEY *ml_kem = NULL;
    uint8_t sk_x[32];
    int rc = x_wing_expand_keys(seed, &ml_kem, sk_x, pub_out);
    OPENSSL_cleanse(sk_x, sizeof(sk_x));
    EVP_PKEY_free(ml_kem);
    if (rc != 0) return lrp_fail(err, LRP_ERR_CRYPTO, "x_wing: key derivation failed");
    return 0;
}

int lrp_x_wing_generate(uint8_t seed_out[32], uint8_t pub_out[LRP_X_WING_PUBLIC_KEY_LEN],
                         lrp_error *err) {
    if (lrp_rand_bytes(seed_out, 32, err) != 0) return -1;
    return lrp_x_wing_public_from_seed(seed_out, pub_out, err);
}

int lrp_x_wing_encapsulate(const uint8_t *pub, size_t pub_len,
                            const uint8_t eseed[LRP_X_WING_ENCAPSULATION_RANDOMNESS_LEN],
                            uint8_t ct_out[LRP_X_WING_CIPHERTEXT_LEN],
                            uint8_t ss_out[LRP_X_WING_SHARED_SECRET_LEN], lrp_error *err) {
    if (pub_len != LRP_X_WING_PUBLIC_KEY_LEN) {
        return lrp_fail(err, LRP_ERR_CRYPTO, "x_wing: public key must be 1216 bytes");
    }
    const uint8_t *pk_x = pub + ML_KEM_768_PUBLIC_LEN;
    uint8_t ss_m[32], ss_x[32];
    int rc = -1;
    EVP_PKEY *ml_kem =
        EVP_PKEY_new_raw_public_key_ex(NULL, "ML-KEM-768", NULL, pub, ML_KEM_768_PUBLIC_LEN);
    EVP_PKEY_CTX *ctx = ml_kem != NULL ? EVP_PKEY_CTX_new_from_pkey(NULL, ml_kem, NULL) : NULL;
    OSSL_PARAM params[2];
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_KEM_PARAM_IKME, (void *)eseed, 32);
    params[1] = OSSL_PARAM_construct_end();
    size_t ct_len = ML_KEM_768_CIPHERTEXT_LEN, ss_len = 32;
    if (ctx == NULL || EVP_PKEY_encapsulate_init(ctx, params) != 1 ||
        EVP_PKEY_encapsulate(ctx, ct_out, &ct_len, ss_m, &ss_len) != 1 ||
        ct_len != ML_KEM_768_CIPHERTEXT_LEN || ss_len != 32) {
        goto done;
    }
    const uint8_t *ek_x = eseed + 32;
    uint8_t *ct_x = ct_out + ML_KEM_768_CIPHERTEXT_LEN;
    if (x25519(ek_x, NULL, ct_x) != 0) goto done;
    if (x25519(ek_x, pk_x, ss_x) != 0) goto done;
    if (x_wing_combiner(ss_m, ss_x, ct_x, pk_x, ss_out) != 0) goto done;
    rc = 0;
done:
    OPENSSL_cleanse(ss_m, sizeof(ss_m));
    OPENSSL_cleanse(ss_x, sizeof(ss_x));
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(ml_kem);
    ERR_clear_error();
    if (rc != 0) return lrp_fail(err, LRP_ERR_CRYPTO, "x_wing: encapsulation failed");
    return 0;
}

int lrp_x_wing_decapsulate(const uint8_t seed[32], const uint8_t *ct, size_t ct_len,
                            uint8_t ss_out[LRP_X_WING_SHARED_SECRET_LEN], uint8_t *pub_out,
                            lrp_error *err) {
    if (ct_len != LRP_X_WING_CIPHERTEXT_LEN) {
        return lrp_fail(err, LRP_ERR_CRYPTO, "x_wing: invalid KEM ciphertext length");
    }
    uint8_t pub[LRP_X_WING_PUBLIC_KEY_LEN];
    uint8_t sk_x[32], ss_m[32], ss_x[32];
    EVP_PKEY *ml_kem = NULL;
    EVP_PKEY_CTX *ctx = NULL;
    int rc = -1;
    const char *why = "x_wing: decapsulation failed";
    if (x_wing_expand_keys(seed, &ml_kem, sk_x, pub) != 0) goto done;
    ctx = EVP_PKEY_CTX_new_from_pkey(NULL, ml_kem, NULL);
    size_t ss_len = 32;
    if (ctx == NULL || EVP_PKEY_decapsulate_init(ctx, NULL) != 1 ||
        EVP_PKEY_decapsulate(ctx, ss_m, &ss_len, ct, ML_KEM_768_CIPHERTEXT_LEN) != 1 ||
        ss_len != 32) {
        goto done;
    }
    const uint8_t *ct_x = ct + ML_KEM_768_CIPHERTEXT_LEN;
    if (x25519(sk_x, ct_x, ss_x) != 0) {
        why = "x_wing: non-contributory KEM ciphertext";
        goto done;
    }
    if (x_wing_combiner(ss_m, ss_x, ct_x, pub + ML_KEM_768_PUBLIC_LEN, ss_out) != 0) goto done;
    if (pub_out != NULL) memcpy(pub_out, pub, sizeof(pub));
    rc = 0;
done:
    OPENSSL_cleanse(sk_x, sizeof(sk_x));
    OPENSSL_cleanse(ss_m, sizeof(ss_m));
    OPENSSL_cleanse(ss_x, sizeof(ss_x));
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(ml_kem);
    ERR_clear_error();
    if (rc != 0) return lrp_fail(err, LRP_ERR_CRYPTO, "%s", why);
    return 0;
}

/* --------------------------------------------------------------------- */
/* HKDF-SHA256                                                            */
/* --------------------------------------------------------------------- */

int lrp_hkdf_sha256(const uint8_t *ikm, size_t ikm_len, const uint8_t *info, size_t info_len,
                     uint8_t out32[32], lrp_error *err) {
    static const uint8_t empty = 0;
    const uint8_t *salt_ptr = &empty;
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
    int rc = -1;
    if (pctx != NULL && EVP_PKEY_derive_init(pctx) == 1 &&
        EVP_PKEY_CTX_set_hkdf_md(pctx, EVP_sha256()) == 1 &&
        EVP_PKEY_CTX_set1_hkdf_salt(pctx, salt_ptr, 0) == 1 &&
        EVP_PKEY_CTX_set1_hkdf_key(pctx, ikm, (int)ikm_len) == 1 &&
        EVP_PKEY_CTX_add1_hkdf_info(pctx, info, (int)info_len) == 1) {
        size_t outlen = 32;
        if (EVP_PKEY_derive(pctx, out32, &outlen) == 1 && outlen == 32) {
            rc = 0;
        }
    }
    if (rc != 0) lrp_fail(err, LRP_ERR_CRYPTO, "HKDF-SHA256 derivation failed");
    if (pctx != NULL) EVP_PKEY_CTX_free(pctx);
    return rc;
}

/* --------------------------------------------------------------------- */
/* AEAD suite registry + dispatch                                        */
/* --------------------------------------------------------------------- */

const char *lrp_aead_suite_str(lrp_aead_suite s) {
    switch (s) {
        case LRP_SUITE_AES_256_GCM: return "aes-256-gcm";
        case LRP_SUITE_CHACHA20_POLY1305: return "chacha20-poly1305";
        default: return "";
    }
}

int lrp_aead_suite_parse(const char *s, lrp_aead_suite *out) {
    if (s == NULL) return -1;
    if (strcmp(s, "aes-256-gcm") == 0) { *out = LRP_SUITE_AES_256_GCM; return 0; }
    if (strcmp(s, "chacha20-poly1305") == 0) { *out = LRP_SUITE_CHACHA20_POLY1305; return 0; }
    return -1;
}

static const EVP_CIPHER *cipher_for(lrp_aead_suite suite) {
    return suite == LRP_SUITE_AES_256_GCM ? EVP_aes_256_gcm() : EVP_chacha20_poly1305();
}

#define LRP_AEAD_TAG_LEN 16

int lrp_aead_encrypt(lrp_aead_suite suite, const uint8_t key[32], const uint8_t nonce[12],
                      const uint8_t *aad, size_t aad_len, const uint8_t *plaintext,
                      size_t plaintext_len, lrp_bytes *out_ciphertext, lrp_error *err) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    uint8_t *ct = (uint8_t *)malloc(plaintext_len > 0 ? plaintext_len : 1);
    int rc = -1;
    int len = 0, ct_len = 0;
    if (ctx == NULL || ct == NULL) goto done;
    if (EVP_EncryptInit_ex(ctx, cipher_for(suite), NULL, NULL, NULL) != 1) goto done;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) != 1) goto done;
    if (EVP_EncryptInit_ex(ctx, NULL, NULL, key, nonce) != 1) goto done;
    if (EVP_EncryptUpdate(ctx, NULL, &len, aad, (int)aad_len) != 1) goto done;
    if (plaintext_len > 0) {
        if (EVP_EncryptUpdate(ctx, ct, &len, plaintext, (int)plaintext_len) != 1) goto done;
        ct_len = len;
    }
    if (EVP_EncryptFinal_ex(ctx, ct + ct_len, &len) != 1) goto done;
    ct_len += len;
    {
        uint8_t tag[LRP_AEAD_TAG_LEN];
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, LRP_AEAD_TAG_LEN, tag) != 1) goto done;
        uint8_t *full = (uint8_t *)malloc((size_t)ct_len + LRP_AEAD_TAG_LEN);
        if (full == NULL) goto done;
        memcpy(full, ct, (size_t)ct_len);
        memcpy(full + ct_len, tag, LRP_AEAD_TAG_LEN);
        out_ciphertext->data = full;
        out_ciphertext->len = (size_t)ct_len + LRP_AEAD_TAG_LEN;
    }
    rc = 0;
done:
    if (rc != 0) lrp_fail(err, LRP_ERR_CRYPTO, "AEAD encryption failed");
    free(ct);
    if (ctx != NULL) EVP_CIPHER_CTX_free(ctx);
    return rc;
}

int lrp_aead_decrypt(lrp_aead_suite suite, const uint8_t key[32], const uint8_t nonce[12],
                      const uint8_t *aad, size_t aad_len, const uint8_t *ciphertext,
                      size_t ciphertext_len, lrp_bytes *out_plaintext, lrp_error *err) {
    if (ciphertext_len < LRP_AEAD_TAG_LEN) {
        return lrp_fail(err, LRP_ERR_CRYPTO, "AEAD ciphertext shorter than tag length");
    }
    size_t body_len = ciphertext_len - LRP_AEAD_TAG_LEN;
    const uint8_t *tag = ciphertext + body_len;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    uint8_t *pt = (uint8_t *)malloc(body_len > 0 ? body_len : 1);
    int rc = -1;
    int len = 0, pt_len = 0;
    if (ctx == NULL || pt == NULL) goto done;
    if (EVP_DecryptInit_ex(ctx, cipher_for(suite), NULL, NULL, NULL) != 1) goto done;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 12, NULL) != 1) goto done;
    if (EVP_DecryptInit_ex(ctx, NULL, NULL, key, nonce) != 1) goto done;
    if (EVP_DecryptUpdate(ctx, NULL, &len, aad, (int)aad_len) != 1) goto done;
    if (body_len > 0) {
        if (EVP_DecryptUpdate(ctx, pt, &len, ciphertext, (int)body_len) != 1) goto done;
        pt_len = len;
    }
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, LRP_AEAD_TAG_LEN, (void *)tag) != 1) {
        goto done;
    }
    if (EVP_DecryptFinal_ex(ctx, pt + pt_len, &len) != 1) goto done; /* auth failure surfaces here */
    pt_len += len;
    rc = 0;
done:
    if (rc == 0) {
        out_plaintext->data = pt;
        out_plaintext->len = (size_t)pt_len;
    } else {
        lrp_fail(err, LRP_ERR_CRYPTO, "AEAD decryption/authentication failed");
        free(pt);
    }
    if (ctx != NULL) EVP_CIPHER_CTX_free(ctx);
    return rc;
}
