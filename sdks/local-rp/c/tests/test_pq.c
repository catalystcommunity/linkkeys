/* Post-quantum primitives and their protocol uses:
 * - NIST ACVP ML-DSA-65 keyGen + sigVer and the X-Wing draft's own vectors
 *   (crates/liblinkkeys/tests/data/pq_known_answers.json);
 * - our deterministic ML-DSA-65 signature reproduces envelopes.json, and
 *   keys.json's public keys come from their seeds;
 * - the Ed25519 classical sunset;
 * - channel_binding.json (good proof, relayed exporter, wrong role, key not
 *   pinned);
 * - the identity bundle (LKI2) round trip and the re-key of a classical
 *   (LKI1) bundle. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/evp.h>

#include "channel_binding.h"
#include "crypto.h"
#include "error.h"
#include "json.h"
#include "local_rp.h"
#include "test_util.h"

static json_value *load_path(const char *path) {
    json_value *v = json_parse_file(path);
    if (v == NULL) {
        fprintf(stderr, "could not load fixture: %s\n", path);
        exit(2);
    }
    return v;
}

/* ---------------------------------------------------------------------- */
/* Known answers                                                           */
/* ---------------------------------------------------------------------- */

static void test_known_answers(void) {
    json_value *doc = load_path("../../../crates/liblinkkeys/tests/data/pq_known_answers.json");
    lrp_error err = {0};

    const json_value *keygen = json_get(json_get(doc, "ml_dsa_65_keygen"), "cases");
    T_CHECK(json_len(keygen) > 0, "kat: ML-DSA-65 keyGen cases present");
    for (size_t i = 0; i < json_len(keygen); i++) {
        const json_value *c = json_at(keygen, i);
        uint8_t seed[32];
        t_hex_field_fixed(c, "seed", seed, 32);
        lrp_bytes pk = t_hex_field(c, "pk");
        uint8_t derived[LRP_ML_DSA_65_PUBLIC_KEY_LEN];
        T_CHECK(pk.len == sizeof(derived) && lrp_ml_dsa_65_public_from_seed(seed, derived, &err) == 0 &&
                    memcmp(derived, pk.data, sizeof(derived)) == 0,
                "kat: ML-DSA-65 keyGen public key matches NIST ACVP");
        lrp_bytes_free(&pk);
    }

    const json_value *sigver = json_get(json_get(doc, "ml_dsa_65_sigver"), "cases");
    T_CHECK(json_len(sigver) > 0, "kat: ML-DSA-65 sigVer cases present");
    for (size_t i = 0; i < json_len(sigver); i++) {
        const json_value *c = json_at(sigver, i);
        lrp_bytes pk = t_hex_field(c, "pk");
        lrp_bytes msg = t_hex_field(c, "message");
        lrp_bytes ctx = t_hex_field(c, "context");
        lrp_bytes sig = t_hex_field(c, "signature");
        int expected = json_bool(json_get(c, "testPassed"));
        lrp_error verr = {0};
        int ok = lrp_ml_dsa_65_verify(pk.data, pk.len, msg.data, msg.len, sig.data, sig.len,
                                      ctx.len > 0 ? ctx.data : NULL, ctx.len, &verr) == 0;
        T_CHECK(ok == expected, "kat: ML-DSA-65 sigVer outcome matches NIST ACVP testPassed");
        lrp_bytes_free(&pk);
        lrp_bytes_free(&msg);
        lrp_bytes_free(&ctx);
        lrp_bytes_free(&sig);
    }

    const json_value *xwing = json_get(json_get(doc, "x_wing"), "cases");
    T_CHECK(json_len(xwing) > 0, "kat: X-Wing cases present");
    for (size_t i = 0; i < json_len(xwing); i++) {
        const json_value *c = json_at(xwing, i);
        uint8_t seed[32], eseed[64], ss[32];
        uint8_t pk[LRP_X_WING_PUBLIC_KEY_LEN], ct[LRP_X_WING_CIPHERTEXT_LEN];
        t_hex_field_fixed(c, "seed", seed, 32);
        t_hex_field_fixed(c, "pk", pk, sizeof(pk));
        t_hex_field_fixed(c, "eseed", eseed, 64);
        t_hex_field_fixed(c, "ct", ct, sizeof(ct));
        t_hex_field_fixed(c, "ss", ss, 32);
        uint8_t got_pk[LRP_X_WING_PUBLIC_KEY_LEN], got_ct[LRP_X_WING_CIPHERTEXT_LEN], got_ss[32],
            dec_ss[32], dec_pk[LRP_X_WING_PUBLIC_KEY_LEN];
        T_CHECK(lrp_x_wing_public_from_seed(seed, got_pk, &err) == 0 &&
                    memcmp(got_pk, pk, sizeof(pk)) == 0,
                "kat: X-Wing public key from seed matches the draft vector");
        T_CHECK(lrp_x_wing_encapsulate(pk, sizeof(pk), eseed, got_ct, got_ss, &err) == 0 &&
                    memcmp(got_ct, ct, sizeof(ct)) == 0 && memcmp(got_ss, ss, 32) == 0,
                "kat: X-Wing encapsulation matches the draft vector");
        T_CHECK(lrp_x_wing_decapsulate(seed, ct, sizeof(ct), dec_ss, dec_pk, &err) == 0 &&
                    memcmp(dec_ss, ss, 32) == 0 && memcmp(dec_pk, pk, sizeof(pk)) == 0,
                "kat: X-Wing decapsulation matches the draft vector");
    }
    json_free(doc);
}

/* A KEM ciphertext whose X25519 part is the all-zero point is
 * non-contributory and must be refused. */
static void test_x_wing_rejects_non_contributory(void) {
    uint8_t seed[32], pub[LRP_X_WING_PUBLIC_KEY_LEN], eseed[64], ct[LRP_X_WING_CIPHERTEXT_LEN],
        ss[32];
    memset(seed, 9, sizeof(seed));
    memset(eseed, 3, sizeof(eseed));
    lrp_error err = {0};
    T_CHECK(lrp_x_wing_public_from_seed(seed, pub, &err) == 0 &&
                lrp_x_wing_encapsulate(pub, sizeof(pub), eseed, ct, ss, &err) == 0,
            "x_wing: encapsulation to a fresh key succeeds");
    memset(ct + LRP_X_WING_CIPHERTEXT_LEN - 32, 0, 32);
    lrp_error derr = {0};
    T_CHECK(lrp_x_wing_decapsulate(seed, ct, sizeof(ct), ss, NULL, &derr) != 0,
            "x_wing: an all-zero X25519 ciphertext part is refused");
    lrp_error lerr = {0};
    T_CHECK(lrp_x_wing_decapsulate(seed, ct, sizeof(ct) - 1, ss, NULL, &lerr) != 0,
            "x_wing: a short KEM ciphertext is refused");
}

/* ---------------------------------------------------------------------- */
/* Vectors: deterministic signatures and keys                              */
/* ---------------------------------------------------------------------- */

static void test_vector_keys_and_deterministic_signatures(void) {
    json_value *keys = load_path("../conformance/keys.json");
    json_value *env = load_path("../conformance/envelopes.json");
    lrp_error err = {0};

    const json_value *lrp = json_get(keys, "local_rp");
    uint8_t sign_seed[32], enc_seed[32];
    t_hex_field_fixed(json_get(lrp, "signing"), "seed_hex", sign_seed, 32);
    t_hex_field_fixed(json_get(lrp, "encryption"), "private_key_hex", enc_seed, 32);
    lrp_bytes sign_pub = t_hex_field(json_get(lrp, "signing"), "public_key_hex");
    lrp_bytes enc_pub = t_hex_field(json_get(lrp, "encryption"), "public_key_hex");
    uint8_t d_sign[LRP_ML_DSA_65_PUBLIC_KEY_LEN], d_enc[LRP_X_WING_PUBLIC_KEY_LEN];
    T_CHECK(lrp_ml_dsa_65_public_from_seed(sign_seed, d_sign, &err) == 0 &&
                sign_pub.len == sizeof(d_sign) && memcmp(d_sign, sign_pub.data, sizeof(d_sign)) == 0,
            "keys: local_rp.signing public key comes from its seed");
    T_CHECK(lrp_x_wing_public_from_seed(enc_seed, d_enc, &err) == 0 && enc_pub.len == sizeof(d_enc) &&
                memcmp(d_enc, enc_pub.data, sizeof(d_enc)) == 0,
            "keys: local_rp.encryption public key comes from its seed");

    uint8_t domain_seed[32];
    t_hex_field_fixed(json_get(keys, "domain_signing_key"), "seed_hex", domain_seed, 32);

    const json_value *cases = json_get(env, "cases");
    for (size_t i = 0; i < json_len(cases); i++) {
        const json_value *c = json_at(cases, i);
        const char *structure = json_str(json_get(c, "structure"));
        const uint8_t *seed = strcmp(structure, "callback_payload") == 0 ? domain_seed : sign_seed;
        lrp_bytes input = t_hex_field(c, "signature_input_cbor_hex");
        lrp_bytes expected = t_hex_field(c, "signature_hex");
        uint8_t sig[LRP_ML_DSA_65_SIGNATURE_LEN];
        T_CHECK(lrp_ml_dsa_65_sign_deterministic(seed, input.data, input.len, sig, &err) == 0 &&
                    expected.len == sizeof(sig) && memcmp(sig, expected.data, sizeof(sig)) == 0,
                "envelopes: deterministic ML-DSA-65 signature reproduces signature_hex");
        /* Production signing is hedged: a fresh signature differs, and
         * still verifies. */
        uint8_t hedged[LRP_ML_DSA_65_SIGNATURE_LEN];
        lrp_bytes vk = t_hex_field(c, "verify_key_hex");
        T_CHECK(lrp_ml_dsa_65_sign(seed, input.data, input.len, hedged, &err) == 0 &&
                    memcmp(hedged, sig, sizeof(sig)) != 0 &&
                    lrp_ml_dsa_65_verify(vk.data, vk.len, input.data, input.len, hedged,
                                         sizeof(hedged), NULL, 0, &err) == 0,
                "envelopes: hedged signature differs from the deterministic one and verifies");
        lrp_bytes_free(&vk);
        lrp_bytes_free(&input);
        lrp_bytes_free(&expected);
    }
    lrp_bytes_free(&sign_pub);
    lrp_bytes_free(&enc_pub);
    json_free(keys);
    json_free(env);
}

/* ---------------------------------------------------------------------- */
/* Algorithm resolution and the classical sunset                           */
/* ---------------------------------------------------------------------- */

static void test_resolve_and_sunset(void) {
    EVP_PKEY_CTX *kctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
    EVP_PKEY *pkey = NULL;
    EVP_PKEY_keygen_init(kctx);
    EVP_PKEY_generate(kctx, &pkey);
    uint8_t pub[32];
    size_t pub_len = sizeof(pub);
    EVP_PKEY_get_raw_public_key(pkey, pub, &pub_len);
    static const uint8_t msg[] = "sunset";
    uint8_t sig[64];
    size_t sig_len = sizeof(sig);
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    EVP_DigestSignInit(md, NULL, NULL, NULL, pkey);
    EVP_DigestSign(md, sig, &sig_len, msg, sizeof(msg));
    EVP_MD_CTX_free(md);
    EVP_PKEY_free(pkey);
    EVP_PKEY_CTX_free(kctx);

    lrp_error err = {0};
    T_CHECK(lrp_resolve_and_verify_at("ed25519", msg, sizeof(msg), sig, sig_len, pub, 32,
                                      LRP_CLASSICAL_SUNSET_UNIX - 1, &err) == 0,
            "sunset: an Ed25519 signature verifies before the classical sunset");
    lrp_error err2 = {0};
    T_CHECK(lrp_resolve_and_verify_at("ed25519", msg, sizeof(msg), sig, sig_len, pub, 32,
                                      LRP_CLASSICAL_SUNSET_UNIX, &err2) != 0,
            "sunset: an Ed25519 signature is refused at the classical sunset");
    lrp_error err3 = {0};
    T_CHECK(lrp_resolve_and_verify_at("x_wing", msg, sizeof(msg), sig, sig_len, pub, 32, 0,
                                      &err3) != 0,
            "resolve: a KEM algorithm never verifies a signature");
}

/* ---------------------------------------------------------------------- */
/* channel_binding.json                                                    */
/* ---------------------------------------------------------------------- */

static void test_channel_binding_vectors(void) {
    json_value *doc = load_path("../conformance/channel_binding.json");
    lrp_error err = {0};
    const char *domain = json_str(json_get(doc, "domain"));
    const char *server_fp = json_str(json_get(doc, "server_fingerprint"));
    uint8_t exporter[32], other[32];
    t_hex_field_fixed(doc, "exporter_hex", exporter, 32);
    t_hex_field_fixed(json_get(doc, "negative"), "other_exporter_hex", other, 32);
    T_CHECK(strcmp(json_str(json_get(doc, "tag")), LRP_CHANNEL_BINDING_TAG) == 0,
            "channel_binding: tag matches");
    const json_value *label = json_get(doc, "exporter_label");
    char label_str[64] = {0};
    for (size_t i = 0; i < json_len(label) && i < sizeof(label_str) - 1; i++) {
        label_str[i] = (char)json_at(label, i)->num_val;
    }
    T_CHECK(strcmp(label_str, LRP_EXPORTER_LABEL) == 0, "channel_binding: exporter label matches");
    T_CHECK(json_is_null_or_absent(json_get(doc, "exporter_context")),
            "channel_binding: the exporter has no context");

    lrp_bytes expected_req = t_hex_field(doc, "bind_request_cbor_hex");
    lrp_bytes req = {0};
    T_CHECK(lrp_encode_bind_request(&req, &err) == 0 && req.len == expected_req.len &&
                memcmp(req.data, expected_req.data, req.len) == 0,
            "channel_binding: bind request bytes match");

    lrp_bytes server_payload = t_hex_field(doc, "server_payload_hex");
    lrp_bytes client_payload = t_hex_field(doc, "client_payload_hex");
    lrp_bytes p = {0}, cp = {0};
    T_CHECK(lrp_binding_payload(domain, LRP_BINDING_ROLE_SERVER, exporter, &p, &err) == 0 &&
                p.len == server_payload.len && memcmp(p.data, server_payload.data, p.len) == 0,
            "channel_binding: server binding payload matches");
    T_CHECK(lrp_binding_payload(domain, LRP_BINDING_ROLE_CLIENT, exporter, &cp, &err) == 0 &&
                cp.len == client_payload.len && memcmp(cp.data, client_payload.data, cp.len) == 0,
            "channel_binding: client binding payload matches");

    lrp_bytes resp_bytes = t_hex_field(doc, "bind_response_cbor_hex");
    lrp_w_bind_response resp = {0};
    T_CHECK(lrp_decode_bind_response(resp_bytes.data, resp_bytes.len, &resp, &err) == 0,
            "channel_binding: bind response decodes");
    lrp_bytes server_pk = t_hex_field(doc, "server_public_key_hex");
    lrp_bytes server_sig = t_hex_field(doc, "server_signature_hex");
    T_CHECK(resp.server_proof.public_key.len == server_pk.len &&
                memcmp(resp.server_proof.public_key.data, server_pk.data, server_pk.len) == 0 &&
                resp.server_proof.signature.len == server_sig.len &&
                strcmp(resp.server_proof.domain.data, domain) == 0 &&
                strcmp(resp.server_proof.algorithm.data, "ml_dsa_65") == 0,
            "channel_binding: decoded proof carries the vector key, signature and domain");

    const char *pinned[] = {server_fp};
    lrp_error pe = {0}, pe2 = {0};
    T_CHECK(lrp_verify_channel_bind_response(resp_bytes.data, resp_bytes.len, exporter, pinned, 1,
                                             &pe) == 0,
            "channel_binding: public lrp_verify_channel_bind_response accepts the vector");
    T_CHECK(lrp_verify_channel_bind_response(resp_bytes.data, resp_bytes.len, other, pinned, 1,
                                             &pe2) != 0 &&
                pe2.code == LRP_ERR_TLS,
            "channel_binding: public verifier refuses a relayed exporter");
    T_CHECK(LRP_CHANNEL_BIND_REQUEST_CBOR_LEN == expected_req.len &&
                memcmp(LRP_CHANNEL_BIND_REQUEST_CBOR, expected_req.data, expected_req.len) == 0,
            "channel_binding: public bind request constant matches the vector");
    const char *other_fp[] = {"0000000000000000000000000000000000000000000000000000000000000000"};
    lrp_error e1 = {0}, e2 = {0}, e3 = {0}, e4 = {0};
    T_CHECK(lrp_verify_bind_response(&resp, exporter, pinned, 1, &e1) == 0,
            "channel_binding: the server proof verifies over its own exporter");
    T_CHECK(lrp_verify_bind_response(&resp, other, pinned, 1, &e2) != 0,
            "channel_binding: a relayed session (other exporter) is refused");
    T_CHECK(lrp_verify_bind_response(&resp, exporter, other_fp, 1, &e3) != 0,
            "channel_binding: a key not in the fp= set is refused");
    resp.server_proof.role = LRP_BINDING_ROLE_CLIENT;
    T_CHECK(lrp_verify_bind_response(&resp, exporter, pinned, 1, &e4) != 0,
            "channel_binding: a proof with the wrong role is refused");
    resp.server_proof.role = LRP_BINDING_ROLE_SERVER;
    /* The signature must not verify over the client-role payload either. */
    lrp_error e5 = {0};
    T_CHECK(lrp_ml_dsa_65_verify(server_pk.data, server_pk.len, cp.data, cp.len, server_sig.data,
                                 server_sig.len, NULL, 0, &e5) != 0,
            "channel_binding: the server signature does not verify over the client payload");
    resp.client_domain.data = strdup("someone.example");
    lrp_error e6 = {0};
    T_CHECK(lrp_verify_bind_response(&resp, exporter, pinned, 1, &e6) != 0,
            "channel_binding: a client_domain for an anonymous client is refused");

    lrp_w_bind_response_free(&resp);
    lrp_bytes_free(&expected_req);
    lrp_bytes_free(&req);
    lrp_bytes_free(&server_payload);
    lrp_bytes_free(&client_payload);
    lrp_bytes_free(&p);
    lrp_bytes_free(&cp);
    lrp_bytes_free(&resp_bytes);
    lrp_bytes_free(&server_pk);
    lrp_bytes_free(&server_sig);
    json_free(doc);
}

/* ---------------------------------------------------------------------- */
/* Identity bundle and re-key (D14)                                        */
/* ---------------------------------------------------------------------- */

static void test_identity_bundle_and_rekey(void) {
    lrp_error err = {0};
    lrp_generate_identity_config cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.app_name = "Rekey Test App";
    cfg.now_unix = 1767225600;

    lrp_identity id = {0};
    T_CHECK(lrp_generate_local_rp_identity(&cfg, &id, &err) == 0, "identity: generate succeeds");
    char fp[LRP_FINGERPRINT_HEX_LEN + 1];
    lrp_fingerprint_hex(id.signing_public_key, sizeof(id.signing_public_key), fp);
    T_CHECK(strcmp(fp, id.fingerprint) == 0, "identity: fingerprint is sha256 of the ML-DSA-65 key");
    T_CHECK(id.descriptor_signature.len == LRP_ML_DSA_65_SIGNATURE_LEN,
            "identity: descriptor signature is ML-DSA-65");

    lrp_bytes stored = {0};
    T_CHECK(lrp_local_rp_identity_to_bytes(&id, &stored, &err) == 0 && stored.len > 4 &&
                memcmp(stored.data, "LKI2", 4) == 0,
            "identity: bundle is written with magic LKI2");
    lrp_identity back = {0};
    T_CHECK(lrp_local_rp_identity_from_bytes(stored.data, stored.len, &back, &err) == 0 &&
                memcmp(back.signing_public_key, id.signing_public_key,
                       sizeof(id.signing_public_key)) == 0 &&
                memcmp(back.encryption_public_key, id.encryption_public_key,
                       sizeof(id.encryption_public_key)) == 0 &&
                strcmp(back.fingerprint, id.fingerprint) == 0,
            "identity: LKI2 bundle round-trips");
    lrp_identity_free(&back);

    /* A post-quantum bundle loads unchanged. */
    lrp_loaded_identity loaded = {0};
    T_CHECK(lrp_load_local_rp_identity(stored.data, stored.len, &cfg, &loaded, &err) == 0 &&
                !loaded.replaced && strcmp(loaded.identity.fingerprint, id.fingerprint) == 0,
            "load: a post-quantum bundle loads without re-key");
    lrp_loaded_identity_free(&loaded);

    /* A bundle whose seed does not match its descriptor is damage: refused,
     * never replaced. */
    stored.data[4] ^= 0x01;
    lrp_error merr = {0};
    T_CHECK(lrp_local_rp_identity_from_bytes(stored.data, stored.len, &back, &merr) != 0 &&
                merr.code == LRP_ERR_INVALID_INPUT,
            "identity: a seed that does not match the descriptor is refused");
    lrp_error lerr = {0};
    T_CHECK(lrp_load_local_rp_identity(stored.data, stored.len, &cfg, &loaded, &lerr) != 0,
            "load: a damaged post-quantum bundle is an error, not a re-key");
    stored.data[4] ^= 0x01;

    /* A classical bundle (LKI1 = Ed25519 + X25519 seeds, same layout). */
    uint8_t classical[4 + 32 + 32 + 4 + 4];
    memcpy(classical, "LKI1", 4);
    memset(classical + 4, 0x11, 32);
    memset(classical + 36, 0x22, 32);
    memset(classical + 68, 0, 8);
    lrp_error cerr = {0};
    T_CHECK(lrp_local_rp_identity_from_bytes(classical, sizeof(classical), &back, &cerr) != 0 &&
                cerr.code == LRP_ERR_CLASSICAL_IDENTITY,
            "identity: a classical LKI1 bundle reports LRP_ERR_CLASSICAL_IDENTITY");

    /* Expected old fingerprint: sha256 of the Ed25519 public key of the seed. */
    EVP_PKEY *old = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, NULL, classical + 4, 32);
    uint8_t old_pub[32];
    size_t old_pub_len = sizeof(old_pub);
    EVP_PKEY_get_raw_public_key(old, old_pub, &old_pub_len);
    EVP_PKEY_free(old);
    char old_fp[LRP_FINGERPRINT_HEX_LEN + 1];
    lrp_fingerprint_hex(old_pub, 32, old_fp);

    uint8_t classical_copy[sizeof(classical)];
    memcpy(classical_copy, classical, sizeof(classical));
    lrp_loaded_identity rekeyed = {0};
    T_CHECK(lrp_load_local_rp_identity(classical, sizeof(classical), &cfg, &rekeyed, &err) == 0,
            "load: a classical bundle is re-keyed");
    T_CHECK(rekeyed.replaced && strcmp(rekeyed.replaced_fingerprint, old_fp) == 0,
            "load: re-key reports the old Ed25519 fingerprint");
    T_CHECK(memcmp(classical, classical_copy, sizeof(classical)) == 0,
            "load: the old classical bundle is not changed");
    T_CHECK(strcmp(rekeyed.identity.fingerprint, old_fp) != 0 &&
                rekeyed.identity.descriptor_signature.len == LRP_ML_DSA_65_SIGNATURE_LEN,
            "load: the new identity is a fresh ML-DSA-65 identity");
    lrp_bytes new_stored = {0};
    lrp_identity reloaded = {0};
    T_CHECK(lrp_local_rp_identity_to_bytes(&rekeyed.identity, &new_stored, &err) == 0 &&
                lrp_local_rp_identity_from_bytes(new_stored.data, new_stored.len, &reloaded,
                                                 &err) == 0 &&
                strcmp(reloaded.fingerprint, rekeyed.identity.fingerprint) == 0,
            "load: the new identity saves and loads as LKI2");
    lrp_identity_free(&reloaded);
    lrp_bytes_free_sensitive(&new_stored);
    lrp_loaded_identity_free(&rekeyed);

    lrp_bytes_free_sensitive(&stored);
    lrp_identity_free(&id);
}

int run_pq_tests(void) {
    test_known_answers();
    test_x_wing_rejects_non_contributory();
    test_vector_keys_and_deterministic_signatures();
    test_resolve_and_sunset();
    test_channel_binding_vectors();
    test_identity_bundle_and_rekey();
    return 0;
}
