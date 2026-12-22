/* Crypto primitives via OpenSSL libcrypto (EVP). OpenSSL 3.5 or later is
 * required: it is the first release with ML-DSA-65 (FIPS 204) and
 * ML-KEM-768 (FIPS 203) in the default provider.
 *
 * API choices:
 * - ML-DSA-65: key from the 32-byte FIPS 204 seed (xi) through
 *   EVP_PKEY_fromdata + OSSL_PKEY_PARAM_ML_DSA_SEED; sign/verify through
 *   EVP_PKEY_sign_message_init / EVP_PKEY_verify_message_init (pure mode,
 *   empty context, the OpenSSL defaults). Production signs in hedged mode
 *   (OpenSSL default: fresh randomness). The deterministic variant
 *   (OSSL_SIGNATURE_PARAM_DETERMINISTIC, rnd = 32 zero bytes) exists only so
 *   tests can reproduce the conformance vectors byte for byte.
 * - X-Wing (draft-connolly-cfrg-xwing-kem-06): OpenSSL has no X-Wing, so it
 *   is built here from ML-KEM-768 (seed import via OSSL_PKEY_PARAM_ML_KEM_SEED,
 *   derandomized encapsulation via OSSL_KEM_PARAM_IKME), X25519 and SHA3-256,
 *   exactly per the draft. The draft's own test vectors prove it
 *   (crates/liblinkkeys/tests/data/pq_known_answers.json, tests).
 * - Ed25519: verify only, and only before LRP_CLASSICAL_SUNSET_UNIX (the
 *   classical migration window; liblinkkeys::crypto::CLASSICAL_SUNSET_UNIX).
 * - HKDF-SHA256: EVP_PKEY_HKDF, empty salt (== Hkdf::<Sha256>::new(None, ..)).
 * - AES-256-GCM / ChaCha20-Poly1305: one `cipher_for(suite)` dispatch;
 *   ciphertext output is `ciphertext || 16-byte tag`.
 */
#ifndef LRP_INTERNAL_CRYPTO_H
#define LRP_INTERNAL_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#include "linkkeys_local_rp.h"

/* End of the classical migration window, 2027-01-21T00:00:00Z. From this
 * instant no Ed25519 signature verifies. */
#define LRP_CLASSICAL_SUNSET_UNIX 1800489600LL

#define LRP_ML_DSA_65_SIGNATURE_LEN 3309
#define LRP_X_WING_CIPHERTEXT_LEN 1120
#define LRP_X_WING_SHARED_SECRET_LEN 32
#define LRP_X_WING_ENCAPSULATION_RANDOMNESS_LEN 64

/* --------------------------------------------------------------------- */
/* Hashing / fingerprint / randomness                                    */
/* --------------------------------------------------------------------- */

void lrp_sha256(const uint8_t *data, size_t len, uint8_t out[32]);

/* sha256(public_key_bytes) lowercase hex, NUL-terminated (65 bytes) — the
 * canonical LinkKeys fingerprint format. */
void lrp_fingerprint_hex(const uint8_t *public_key, size_t public_key_len,
                          char out[LRP_FINGERPRINT_HEX_LEN + 1]);

int lrp_rand_bytes(uint8_t *out, size_t len, lrp_error *err);

/* --------------------------------------------------------------------- */
/* ML-DSA-65 (signing)                                                    */
/* --------------------------------------------------------------------- */

/* Derive the 1952-byte public key of a 32-byte seed. */
int lrp_ml_dsa_65_public_from_seed(const uint8_t seed[32],
                                    uint8_t pub_out[LRP_ML_DSA_65_PUBLIC_KEY_LEN],
                                    lrp_error *err);
/* New random seed and its public key. */
int lrp_ml_dsa_65_generate(uint8_t seed_out[32], uint8_t pub_out[LRP_ML_DSA_65_PUBLIC_KEY_LEN],
                            lrp_error *err);
/* Hedged (randomized) signature, pure mode, empty context. */
int lrp_ml_dsa_65_sign(const uint8_t seed[32], const uint8_t *msg, size_t msg_len,
                        uint8_t sig_out[LRP_ML_DSA_65_SIGNATURE_LEN], lrp_error *err);
/* Tests only, never in an app: make lrp_ml_dsa_65_sign use the deterministic
 * variant, so tests can compare signed structures byte for byte with
 * conformance vectors (the vector generators sign deterministically). Not
 * in the public header. Off by default. */
void lrp_test_set_deterministic_signing(int on);
/* FIPS 204 deterministic variant (rnd = 32 zero bytes). Tests only. */
int lrp_ml_dsa_65_sign_deterministic(const uint8_t seed[32], const uint8_t *msg, size_t msg_len,
                                      uint8_t sig_out[LRP_ML_DSA_65_SIGNATURE_LEN],
                                      lrp_error *err);
/* Returns 0 if the signature verifies, -1 (with *err set) otherwise —
 * including a malformed public key or signature length. `context` may be
 * NULL (empty context, the protocol's only use); tests pass a context to
 * run the NIST ACVP sigVer vectors. */
int lrp_ml_dsa_65_verify(const uint8_t *pub, size_t pub_len, const uint8_t *msg, size_t msg_len,
                          const uint8_t *sig, size_t sig_len, const uint8_t *context,
                          size_t context_len, lrp_error *err);

/* --------------------------------------------------------------------- */
/* Ed25519 (verify only, before the classical sunset)                     */
/* --------------------------------------------------------------------- */

int lrp_ed25519_verify(const uint8_t pub[32], const uint8_t *msg, size_t msg_len,
                        const uint8_t *sig, size_t sig_len, lrp_error *err);

/* Resolve a wire KeyAlgorithm label and verify at wall-clock now (like
 * liblinkkeys::crypto::resolve_and_verify): "ml_dsa_65" always; "ed25519"
 * only before LRP_CLASSICAL_SUNSET_UNIX; a KEM algorithm never. */
int lrp_resolve_and_verify(const char *algorithm, const uint8_t *msg, size_t msg_len,
                            const uint8_t *sig, size_t sig_len, const uint8_t *pubkey,
                            size_t pubkey_len, lrp_error *err);
/* Same, at an explicit instant `now_unix` (sunset tests). */
int lrp_resolve_and_verify_at(const char *algorithm, const uint8_t *msg, size_t msg_len,
                               const uint8_t *sig, size_t sig_len, const uint8_t *pubkey,
                               size_t pubkey_len, int64_t now_unix, lrp_error *err);

/* --------------------------------------------------------------------- */
/* X-Wing KEM (encryption)                                                */
/* --------------------------------------------------------------------- */

/* Derive the 1216-byte encapsulation (public) key of a 32-byte seed. */
int lrp_x_wing_public_from_seed(const uint8_t seed[32],
                                 uint8_t pub_out[LRP_X_WING_PUBLIC_KEY_LEN], lrp_error *err);
int lrp_x_wing_generate(uint8_t seed_out[32], uint8_t pub_out[LRP_X_WING_PUBLIC_KEY_LEN],
                         lrp_error *err);
/* Encapsulate with caller-supplied 64-byte randomness (the draft's eseed).
 * The SDK itself only decapsulates; tests use this to seal callbacks. */
int lrp_x_wing_encapsulate(const uint8_t *pub, size_t pub_len,
                            const uint8_t eseed[LRP_X_WING_ENCAPSULATION_RANDOMNESS_LEN],
                            uint8_t ct_out[LRP_X_WING_CIPHERTEXT_LEN],
                            uint8_t ss_out[LRP_X_WING_SHARED_SECRET_LEN], lrp_error *err);
/* Decapsulate. Rejects a ciphertext that is not 1120 bytes and a
 * non-contributory X25519 part (an all-zero X25519 shared secret). Also
 * returns the recipient public key of `seed` (bound into box KDFs);
 * `pub_out` may be NULL. */
int lrp_x_wing_decapsulate(const uint8_t seed[32], const uint8_t *ct, size_t ct_len,
                            uint8_t ss_out[LRP_X_WING_SHARED_SECRET_LEN],
                            uint8_t *pub_out /* LRP_X_WING_PUBLIC_KEY_LEN or NULL */,
                            lrp_error *err);

/* --------------------------------------------------------------------- */
/* HKDF-SHA256                                                            */
/* --------------------------------------------------------------------- */

int lrp_hkdf_sha256(const uint8_t *ikm, size_t ikm_len, const uint8_t *info, size_t info_len,
                     uint8_t out32[32], lrp_error *err);

/* --------------------------------------------------------------------- */
/* AEAD suite registry                                                   */
/* --------------------------------------------------------------------- */

typedef enum lrp_aead_suite {
    LRP_SUITE_AES_256_GCM = 0,
    LRP_SUITE_CHACHA20_POLY1305,
} lrp_aead_suite;

const char *lrp_aead_suite_str(lrp_aead_suite s);
/* Returns 0 and sets *out for a registered id, -1 (no error set — this is
 * an ordinary "not found", not a failure) for anything else. Exact,
 * case-sensitive strings only — never "close enough". */
int lrp_aead_suite_parse(const char *s, lrp_aead_suite *out);

/* Ciphertext is `ciphertext || 16-byte tag`. */
int lrp_aead_encrypt(lrp_aead_suite suite, const uint8_t key[32], const uint8_t nonce[12],
                      const uint8_t *aad, size_t aad_len, const uint8_t *plaintext,
                      size_t plaintext_len, lrp_bytes *out_ciphertext, lrp_error *err);
int lrp_aead_decrypt(lrp_aead_suite suite, const uint8_t key[32], const uint8_t nonce[12],
                      const uint8_t *aad, size_t aad_len, const uint8_t *ciphertext,
                      size_t ciphertext_len, lrp_bytes *out_plaintext, lrp_error *err);

#endif
