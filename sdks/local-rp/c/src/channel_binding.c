#include "channel_binding.h"

#include <stdlib.h>
#include <string.h>
#include <strings.h> /* strcasecmp */

#include "cbor.h"
#include "crypto.h"
#include "error.h"

void lrp_w_bind_response_free(lrp_w_bind_response *r) {
    if (r == NULL) return;
    lrp_str_free(&r->server_proof.domain);
    lrp_str_free(&r->server_proof.algorithm);
    lrp_bytes_free(&r->server_proof.public_key);
    lrp_bytes_free(&r->server_proof.signature);
    lrp_str_free(&r->client_domain);
    memset(r, 0, sizeof(*r));
}

int lrp_encode_bind_request(lrp_bytes *out, lrp_error *err) {
    cbor_buf b;
    cbor_buf_init(&b);
    if (cbor_write_map_header(&b, 0) != 0) {
        cbor_buf_free(&b);
        return lrp_fail(err, LRP_ERR_OUT_OF_MEMORY, "encode bind request: out of memory");
    }
    *out = cbor_buf_release(&b);
    return 0;
}

int lrp_decode_bind_response(const uint8_t *data, size_t len, lrp_w_bind_response *out,
                             lrp_error *err) {
    memset(out, 0, sizeof(*out));
    cbor_value *root = NULL;
    if (cbor_decode(data, len, &root, err) != 0) return -1;
    int rc = -1;
    const cbor_value *proof = cbor_map_get(root, "server_proof");
    if (proof == NULL || proof->type != CBOR_T_MAP) {
        lrp_fail(err, LRP_ERR_DECODE, "bind response: missing server_proof");
        goto done;
    }
    if (cbor_get_text(proof, "domain", &out->server_proof.domain, err) != 0) goto done;
    if (cbor_get_uint(proof, "role", &out->server_proof.role, err) != 0) goto done;
    if (cbor_get_enum(proof, "algorithm", &CBOR_ENUM_KEY_ALGORITHM, &out->server_proof.algorithm,
                      err) != 0) {
        goto done;
    }
    if (cbor_get_bytes(proof, "public_key", &out->server_proof.public_key, err) != 0) goto done;
    if (cbor_get_bytes(proof, "signature", &out->server_proof.signature, err) != 0) goto done;
    const cbor_value *cd = cbor_map_get(root, "client_domain");
    if (cd != NULL && cbor_as_text(cd, &out->client_domain, err) != 0) goto done;
    rc = 0;
done:
    cbor_value_free(root);
    free(root);
    if (rc != 0) lrp_w_bind_response_free(out);
    return rc;
}

int lrp_binding_payload(const char *domain, uint64_t role, const uint8_t exporter[LRP_EXPORTER_LEN],
                        lrp_bytes *out, lrp_error *err) {
    cbor_buf b;
    cbor_buf_init(&b);
    int rc = 0;
    rc |= cbor_write_array_header(&b, 4);
    rc |= cbor_write_text_cstr(&b, LRP_CHANNEL_BINDING_TAG);
    rc |= cbor_write_text_cstr(&b, domain);
    rc |= cbor_write_uint(&b, role);
    rc |= cbor_write_bytes(&b, exporter, LRP_EXPORTER_LEN);
    if (rc != 0) {
        cbor_buf_free(&b);
        return lrp_fail(err, LRP_ERR_OUT_OF_MEMORY, "binding payload: out of memory");
    }
    *out = cbor_buf_release(&b);
    return 0;
}

int lrp_verify_bind_response(const lrp_w_bind_response *resp,
                             const uint8_t exporter[LRP_EXPORTER_LEN], const char *const *pinned,
                             size_t pinned_count, lrp_error *err) {
    const lrp_w_binding_proof *proof = &resp->server_proof;
    if (proof->role != LRP_BINDING_ROLE_SERVER) {
        return lrp_fail(err, LRP_ERR_TLS, "server proof refused: wrong role");
    }
    if (resp->client_domain.data != NULL) {
        return lrp_fail(err, LRP_ERR_TLS,
                        "server confirmed a client domain that this client did not prove");
    }
    char fp[LRP_FINGERPRINT_HEX_LEN + 1];
    lrp_fingerprint_hex(proof->public_key.data, proof->public_key.len, fp);
    int matched = 0;
    for (size_t i = 0; i < pinned_count; i++) {
        if (strcasecmp(fp, pinned[i]) == 0) {
            matched = 1;
            break;
        }
    }
    if (!matched) {
        return lrp_fail(err, LRP_ERR_TLS, "server proof refused: key is not DNS-pinned");
    }
    lrp_bytes payload = {0};
    if (lrp_binding_payload(proof->domain.data, LRP_BINDING_ROLE_SERVER, exporter, &payload, err) !=
        0) {
        return -1;
    }
    lrp_error verr = {0};
    int vrc = lrp_resolve_and_verify(proof->algorithm.data, payload.data, payload.len,
                                     proof->signature.data, proof->signature.len,
                                     proof->public_key.data, proof->public_key.len, &verr);
    lrp_bytes_free(&payload);
    if (vrc != 0) {
        return lrp_fail(err, LRP_ERR_TLS, "server proof refused: %s", verr.message);
    }
    return 0;
}

int lrp_verify_channel_bind_response(const uint8_t *response_cbor, size_t response_cbor_len,
                                     const uint8_t exporter[LRP_CHANNEL_BINDING_EXPORTER_LEN],
                                     const char *const *pinned_fingerprints, size_t pinned_count,
                                     lrp_error *err) {
    lrp_w_bind_response resp = {0};
    if (lrp_decode_bind_response(response_cbor, response_cbor_len, &resp, err) != 0) {
        if (err != NULL) err->code = LRP_ERR_TLS;
        return -1;
    }
    int rc = lrp_verify_bind_response(&resp, exporter, pinned_fingerprints, pinned_count, err);
    lrp_w_bind_response_free(&resp);
    return rc;
}
