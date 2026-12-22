/* TCP channel binding (spec trust-and-anchors §5; liblinkkeys
 * channel_binding.rs, linkkeys-rpc-client binding.rs). After the TLS 1.3
 * handshake, the client exports 32 bytes of keying material (label
 * "EXPORTER-linkkeys-binding", no context) and sends Handshake/bind as the
 * first frame. The server proves its domain with a DNS-pinned signing key
 * over CBOR(["linkkeys-tls-binding-v1alpha", domain, role, bstr(exporter)]).
 * The TLS certificate carries no trust. This SDK is an anonymous client: it
 * sends no client proof. Pure functions only; rpc.c does the I/O. */
#ifndef LRP_INTERNAL_CHANNEL_BINDING_H
#define LRP_INTERNAL_CHANNEL_BINDING_H

#include "linkkeys_local_rp.h"

#define LRP_CHANNEL_BINDING_TAG "linkkeys-tls-binding-v1alpha"
#define LRP_EXPORTER_LABEL LRP_CHANNEL_BINDING_EXPORTER_LABEL
#define LRP_EXPORTER_LEN LRP_CHANNEL_BINDING_EXPORTER_LEN
#define LRP_BINDING_ROLE_SERVER 1
#define LRP_BINDING_ROLE_CLIENT 2

typedef struct lrp_w_binding_proof {
    lrp_str domain;
    uint64_t role;
    lrp_str algorithm; /* KeyAlgorithm label */
    lrp_bytes public_key;
    lrp_bytes signature;
} lrp_w_binding_proof;

typedef struct lrp_w_bind_response {
    lrp_w_binding_proof server_proof;
    lrp_str client_domain; /* .data NULL when absent */
} lrp_w_bind_response;

void lrp_w_bind_response_free(lrp_w_bind_response *r);

/* CBOR of ChannelBindRequest with no client proof: the empty map. */
int lrp_encode_bind_request(lrp_bytes *out, lrp_error *err);
int lrp_decode_bind_response(const uint8_t *data, size_t len, lrp_w_bind_response *out,
                             lrp_error *err);

/* binding_payload(domain, role, exporter). */
int lrp_binding_payload(const char *domain, uint64_t role, const uint8_t exporter[LRP_EXPORTER_LEN],
                        lrp_bytes *out, lrp_error *err);

/* Verify the server's answer for an anonymous client: server_proof.role is
 * server, sha256-hex(public_key) is in `pinned` (case-insensitive), the
 * algorithm is a signing algorithm, the signature verifies over
 * binding_payload(server_proof.domain, server, exporter), and client_domain
 * is absent. Fails with LRP_ERR_TLS. */
int lrp_verify_bind_response(const lrp_w_bind_response *resp,
                             const uint8_t exporter[LRP_EXPORTER_LEN], const char *const *pinned,
                             size_t pinned_count, lrp_error *err);

#endif
