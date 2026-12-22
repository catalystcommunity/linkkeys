/* linkkeys_local_rp.h
 *
 * Public C API for LinkKeys' DNS-less local RP identity SDK
 * (`dns-less-local-rp-design.md` at the repo root — read it first; this
 * header implements its "SDK API Shape" section, C-idiomatically adapted:
 * big-config input structs, explicit out-parameters, explicit ownership).
 *
 * This mode lets a locally-installed app (a LAN jukebox, a desktop tool, a
 * self-hosted service with no public DNS) use LinkKeys for login without
 * running its own DNS-pinned relying party. The app's identity is the
 * fingerprint of a locally-generated ML-DSA-65 signing key (SSH-host-key
 * style), not a domain. Callbacks are sealed to a separate X-Wing (ML-KEM-768
 * + X25519) encryption key. Requires OpenSSL 3.5 or later.
 *
 * ## Ownership rules (read this before calling anything)
 *
 * - Every `lrp_*_free` function releases exactly what the matching
 *   allocating call returned. Passing a partially-initialized or
 *   already-freed struct to a `_free` function is undefined behavior aside
 *   from the explicit "safe to call on a zeroed struct" guarantee below.
 * - Every struct in this header is safe to `_free` when it has been
 *   zero-initialized (e.g. `lrp_identity id = {0};`) and never populated —
 *   every `_free` function checks its heap-owned fields for NULL first.
 * - Structs containing private key material (`lrp_identity`) are zeroized
 *   with `OPENSSL_cleanse` before their backing memory is released.
 * - Output parameters of allocating functions are only written on success
 *   (return value `LRP_OK`); on failure they are left zeroed and owe the
 *   caller nothing.
 * - This library performs no logging. Callers that log `lrp_error` must
 *   heed AGENTS.md: never log key material, nonces, tokens, tickets, or
 *   claim values; `lrp_error.message` is written to avoid including any of
 *   those (see error.c).
 *
 * ## Quickstart
 *
 * ```c
 * lrp_error err = {0};
 * lrp_identity id = {0};
 * lrp_generate_identity_config gen_cfg = {
 *     .app_name = "My LAN Jukebox",
 *     .now_unix = time(NULL),
 * };
 * // At each start: load the stored bundle. A classical (pre-post-quantum)
 * // bundle is re-keyed: save the new bundle, then delete the old one.
 * lrp_loaded_identity loaded = {0};
 * if (lrp_load_local_rp_identity(stored_data, stored_len, &gen_cfg, &loaded, &err) != LRP_OK) { ... }
 * // ... or, on first start: lrp_generate_local_rp_identity(&gen_cfg, &id, &err);
 *
 * lrp_bytes stored = {0};
 * lrp_local_rp_identity_to_bytes(&id, &stored, &err);
 * // ... persist stored.data/stored.len with application-secret care ...
 * lrp_bytes_free(&stored);
 *
 * lrp_login_redirect redirect = {0};
 * lrp_pending_login pending = {0};
 * lrp_begin_login_config begin_cfg = {
 *     .identity = &id,
 *     .callback_url = "http://jukebox.lan:8080/auth/callback",
 *     .user_domain = "example.com",
 *     .now_unix = time(NULL),
 * };
 * lrp_begin_local_login(&begin_cfg, &redirect, &pending, &err);
 * // ... app: persist `pending`, send the browser to the IDP: redirect to
 * // redirect.redirect_url (GET), or serve redirect.form_page (an auto-submit
 * // POST form, for requests that are too large for a URL) ...
 * // begin discovers the browser host from `_linkkeys_apis.<domain>` (its
 * // https= endpoint) and falls back to https://<domain>; set
 * // begin_cfg.dns to inject a resolver (NULL = system resolver).
 *
 * lrp_verified_login verified = {0};
 * lrp_complete_login_config complete_cfg = {
 *     .identity = &id,
 *     .pending = &pending,
 *     // The IDP POSTs the browser to callback_url with the form field
 *     // encrypted_token. lrp_callback_token_from_form reads it.
 *     .encrypted_token = encrypted_token_from_form_body,
 *     .arrived_url = callback_url_without_query,
 *     .now_unix = time(NULL),
 * };
 * lrp_complete_local_login(&complete_cfg, &verified, &err);
 * // verified carries user id/domain, claims, domain keys used, fingerprint,
 * // and expirations. Session creation, local user records, and
 * // authorization are entirely the app's responsibility.
 * ```
 *
 * See README.md for build/link instructions and further security notes.
 */

#ifndef LINKKEYS_LOCAL_RP_H
#define LINKKEYS_LOCAL_RP_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* --------------------------------------------------------------------- */
/* Errors                                                                 */
/* --------------------------------------------------------------------- */

typedef enum lrp_error_code {
    LRP_OK = 0,
    LRP_ERR_INVALID_INPUT,
    LRP_ERR_DECODE,
    LRP_ERR_DNS,
    LRP_ERR_TRANSPORT,
    LRP_ERR_TLS,
    LRP_ERR_PROTOCOL,
    LRP_ERR_SERVER,
    LRP_ERR_VERIFICATION,
    LRP_ERR_CLAIM,
    LRP_ERR_NO_TRUSTED_KEYS,
    LRP_ERR_REVOCATION,
    LRP_ERR_CRYPTO,
    LRP_ERR_OUT_OF_MEMORY,
    /* The stored identity uses classical keys (Ed25519 / X25519). Use
     * lrp_load_local_rp_identity to re-key it. */
    LRP_ERR_CLASSICAL_IDENTITY,
} lrp_error_code;

#define LRP_ERROR_MESSAGE_LEN 256

/* Caller-allocated (typically on the stack, zero-initialized). Every
 * fallible function in this header takes `lrp_error *err` and, on failure,
 * fills it in and returns a non-LRP_OK code (mirroring the return value).
 * `err` may be NULL if the caller only cares about the return code. */
typedef struct lrp_error {
    lrp_error_code code;
    char message[LRP_ERROR_MESSAGE_LEN];
} lrp_error;

/* Human-readable name of an error code (static string, do not free). */
const char *lrp_error_code_name(lrp_error_code code);

/* --------------------------------------------------------------------- */
/* Byte buffers                                                          */
/* --------------------------------------------------------------------- */

/* An owned, heap-allocated byte buffer. `data` is NULL and `len` is 0 for
 * an empty/unset buffer. Free with `lrp_bytes_free`. */
typedef struct lrp_bytes {
    uint8_t *data;
    size_t len;
} lrp_bytes;

void lrp_bytes_free(lrp_bytes *b);
/* Like lrp_bytes_free, but zeroizes the buffer (OPENSSL_cleanse) before
 * releasing it. Use for anything that held key material. */
void lrp_bytes_free_sensitive(lrp_bytes *b);

/* A NUL-terminated, heap-allocated C string. Free with lrp_str_free. */
typedef struct lrp_str {
    char *data; /* NULL for unset */
} lrp_str;

void lrp_str_free(lrp_str *s);

/* --------------------------------------------------------------------- */
/* Hex helpers (Byte Storage Helpers)                                    */
/* --------------------------------------------------------------------- */

/* Lowercase hex, no separators, no "0x" prefix. `out` is NUL-terminated. */
int lrp_bytes_to_hex(const uint8_t *data, size_t len, lrp_str *out, lrp_error *err);
int lrp_hex_to_bytes(const char *hex, lrp_bytes *out, lrp_error *err);

/* --------------------------------------------------------------------- */
/* Local RP identity                                                     */
/* --------------------------------------------------------------------- */

#define LRP_FINGERPRINT_HEX_LEN 64
#define LRP_ML_DSA_65_PUBLIC_KEY_LEN 1952
#define LRP_X_WING_PUBLIC_KEY_LEN 1216

/* A local RP's full key material: an ML-DSA-65 signing keypair, a
 * *separate* X-Wing encryption keypair (never derived from the signing
 * key), and the self-signed descriptor envelope binding them together
 * (design doc: "Encryption Key Is Separate, Not Derived"). Each private key
 * is a 32-byte seed; the full key is derived from it.
 *
 * Security note: `signing_private_key`/`encryption_private_key` control
 * this app's entire local RP identity. Store the bytes from
 * `lrp_local_rp_identity_to_bytes` with ordinary application-secret care
 * (same tier as a database credential or API key), not merely as
 * configuration. `lrp_identity_free` zeroizes both private keys before
 * releasing this struct. */
typedef struct lrp_identity {
    uint8_t signing_private_key[32];    /* ML-DSA-65 seed (FIPS 204 xi) */
    uint8_t signing_public_key[LRP_ML_DSA_65_PUBLIC_KEY_LEN];
    uint8_t encryption_private_key[32]; /* X-Wing seed */
    uint8_t encryption_public_key[LRP_X_WING_PUBLIC_KEY_LEN];
    /* Exact CBOR bytes of the LocalRpDescriptor payload, and its envelope
     * signature (context "linkkeys-local-rp-descriptor-v1alpha"). Reused as-is in
     * every begin_local_login call (no per-login descriptor churn). */
    lrp_bytes descriptor_cbor;
    lrp_bytes descriptor_signature;
    /* sha256(signing_public_key) hex, NUL-terminated, 64 hex chars + NUL. */
    char fingerprint[LRP_FINGERPRINT_HEX_LEN + 1];
} lrp_identity;

void lrp_identity_free(lrp_identity *id);

typedef struct lrp_generate_identity_config {
    const char *app_name;               /* required, non-empty */
    const char *local_domain_hint;      /* optional, may be NULL */
    /* AEAD suites this app can decrypt callbacks with, preference order.
     * NULL/count 0 => default: both registry suites, aes-256-gcm first. */
    const char *const *supported_suites;
    size_t supported_suites_count;
    /* Key/descriptor lifetime in seconds from now_unix. 0 => default 10y. */
    int64_t lifetime_seconds;
    int64_t now_unix;
} lrp_generate_identity_config;

/* generate_local_rp_identity(config) -> LocalRpKeyMaterial */
int lrp_generate_local_rp_identity(const lrp_generate_identity_config *config,
                                    lrp_identity *out, lrp_error *err);

/* Byte Storage Helpers: local_rp_identity_to_bytes / _from_bytes. The
 * packed format is an SDK-local storage convenience (magic "LKI2"), not a
 * protocol wire format. _from_bytes checks that the descriptor names
 * ml_dsa_65 and x_wing and that both public keys come from the stored
 * seeds. A classical bundle (magic "LKI1", from an SDK before the
 * post-quantum release) fails with LRP_ERR_CLASSICAL_IDENTITY. */
int lrp_local_rp_identity_to_bytes(const lrp_identity *id, lrp_bytes *out, lrp_error *err);
int lrp_local_rp_identity_from_bytes(const uint8_t *data, size_t len,
                                      lrp_identity *out, lrp_error *err);

/* What lrp_load_local_rp_identity returns. */
typedef struct lrp_loaded_identity {
    lrp_identity identity;
    /* Non-zero when the stored bundle was classical and this call made a
     * new identity. Then the app must save `identity` first
     * (lrp_local_rp_identity_to_bytes) and only then delete the old bundle.
     * The operator approves the new descriptor again at the IDP. */
    int replaced;
    /* When `replaced`: the fingerprint of the old identity (so the operator
     * can revoke it), or "" if the old bundle was too short to hold a seed. */
    char replaced_fingerprint[LRP_FINGERPRINT_HEX_LEN + 1];
} lrp_loaded_identity;

void lrp_loaded_identity_free(lrp_loaded_identity *l);

/* Load a stored identity bundle at each start of the app, and re-key it when
 * it is classical (docs/post-quantum-migration.md, D14):
 * - A post-quantum bundle loads like lrp_local_rp_identity_from_bytes;
 *   `config` is not used.
 * - A classical bundle is not changed. A new ML-DSA-65 + X-Wing identity is
 *   made from `config` and returned with `replaced` set.
 * - Any other bad bundle is an error: a bundle that cannot be read is never
 *   replaced (it can be damage, not an old format). */
int lrp_load_local_rp_identity(const uint8_t *data, size_t len,
                               const lrp_generate_identity_config *config,
                               lrp_loaded_identity *out, lrp_error *err);

/* --------------------------------------------------------------------- */
/* Expiration helper                                                     */
/* --------------------------------------------------------------------- */

typedef enum lrp_expiration_level {
    LRP_EXPIRATION_OK = 0,
    LRP_EXPIRATION_NOTICE,
    LRP_EXPIRATION_WARNING,
    LRP_EXPIRATION_CRITICAL,
    LRP_EXPIRATION_EXPIRED,
} lrp_expiration_level;

const char *lrp_expiration_level_name(lrp_expiration_level level);

typedef struct lrp_expiration_status {
    lrp_expiration_level level;
    int64_t expires_at_unix;
    int64_t now_unix;
} lrp_expiration_status;

/* check_expirations(identity, now) -> ExpirationStatus. Thresholds:
 * notice <= 180 days remaining, warning <= 90, critical <= 30,
 * expired when now >= expires_at (boundaries inclusive). */
int lrp_check_expirations(const lrp_identity *id, int64_t now_unix,
                           lrp_expiration_status *out, lrp_error *err);

/* --------------------------------------------------------------------- */
/* begin_local_login                                                     */
/* --------------------------------------------------------------------- */

/* A browser form POST to the IDP (D8): the app sends the browser with
 * `POST <action>`, `application/x-www-form-urlencoded`, fields
 * `signed_request` and, when present, `username`. A post-quantum signed
 * request is about 13 KB of base64url, which is too large for some URL
 * limits, so prefer the form to the GET redirect URL.
 * lrp_browser_form_html renders an auto-submit page for it. */
typedef struct lrp_browser_form {
    lrp_str action;         /* https://<browser base><route>, no query */
    lrp_str signed_request; /* value of the signed_request field */
    lrp_str username;       /* value of the username field; .data NULL if absent */
} lrp_browser_form;

void lrp_browser_form_free(lrp_browser_form *f);

/* Render a complete HTML page that POSTs `form` at load. The page has a
 * small inline script that submits the form, and a Continue button for a
 * browser with no JavaScript. All values are HTML-escaped. If the app sends
 * a Content-Security-Policy, it must allow this inline script (or the user
 * clicks Continue). Free with lrp_str_free. */
int lrp_browser_form_html(const lrp_browser_form *form, lrp_str *out, lrp_error *err);

/* Read the `encrypted_token` field from the IDP's callback POST body
 * (`application/x-www-form-urlencoded`). The field must occur exactly once;
 * the value is form-decoded ('+' is a space, %XX escapes). The IDP sends the
 * browser with POST to callback_url exactly as signed, so the callback
 * handler passes that URL (with no encrypted_token query) as
 * lrp_complete_login_config.arrived_url. The POST is a cross-site top-level
 * navigation: SameSite=Lax/Strict cookies are NOT sent with it. Keep the
 * pending-login cookie `SameSite=None; Secure`, or do not tie the pending
 * state to a cookie. Free with lrp_str_free. */
int lrp_callback_token_from_form(const char *form_body, lrp_str *out, lrp_error *err);

typedef struct lrp_login_redirect {
    /* GET form of the request: <action>?signed_request=...[&username=...].
     * It still works for small requests. */
    lrp_str redirect_url;
    /* POST form of the same request (preferred). */
    lrp_browser_form form;
} lrp_login_redirect;

void lrp_login_redirect_free(lrp_login_redirect *r);

/* The state begin_local_login returns for the app to persist (e.g. in a
 * server-side session tied to the browser) and pass unchanged to
 * complete_local_login. Single-use: the app must discard it after one
 * completion attempt; this library owns no storage and cannot enforce
 * that itself. */
typedef struct lrp_pending_login {
    lrp_bytes nonce;
    lrp_bytes state;
    lrp_str user_domain;
    lrp_str callback_url;
    /* The claim types this login required (SEC fix: identity binding —
     * complete_local_login re-checks this set against the redemption's
     * VERIFIED claims; a claim type that never survives signature
     * verification can never satisfy a requirement). Must round-trip
     * through whatever storage the app persists lrp_pending_login in — a
     * login that began requiring e.g. "handle" can't complete without it
     * just because the requirement was forgotten between begin and
     * complete. NULL/0 for a login that required no claims. */
    char **required_claims;
    size_t required_claims_count;
} lrp_pending_login;

void lrp_pending_login_free(lrp_pending_login *p);

/* Serialize/deserialize a pending login for app-side session storage.
 * Format is an SDK-local convenience (magic "LKP1"), not a protocol wire
 * format. */
int lrp_pending_login_to_bytes(const lrp_pending_login *p, lrp_bytes *out, lrp_error *err);
int lrp_pending_login_from_bytes(const uint8_t *data, size_t len,
                                  lrp_pending_login *out, lrp_error *err);

typedef struct lrp_begin_login_config {
    const lrp_identity *identity;  /* required */
    const char *callback_url;      /* required, http:// or https:// */
    /* Required login or domain. A full login adds a username hint. A bare
     * domain selects only the IDP. */
    const char *user_domain;
    /* Optional claim lists. NULL/count 0 => defaults (display_name, email,
     * handle requested; handle required). */
    const char *const *requested_claims;
    size_t requested_claims_count;
    const char *const *required_claims;
    size_t required_claims_count;
    /* Login-request lifetime in seconds. 0 => default 300 (5 minutes). */
    int64_t request_lifetime_seconds;
    int64_t now_unix;
    /* DNS TXT lookup seam for browser endpoint discovery
     * (`_linkkeys_apis.<user_domain>`, its https= endpoint). NULL => the
     * library default (system resolver via libresolv), same seam as
     * lrp_complete_login_config.dns. Inject a fake in tests (no live DNS)
     * or a hardened resolver in production. */
    struct lrp_dns_resolver *dns;
} lrp_begin_login_config;

int lrp_begin_local_login(const lrp_begin_login_config *config,
                           lrp_login_redirect *out_redirect,
                           lrp_pending_login *out_pending,
                           lrp_error *err);

/* --------------------------------------------------------------------- */
/* Network seams: Transport (TCP dial) + DnsResolver (TXT lookup)        */
/* --------------------------------------------------------------------- */

/* A dialed connection. Implementations are function-pointer vtables so
 * tests can inject fakes without a real socket. */
typedef struct lrp_conn {
    void *ctx;
    /* Returns bytes read (>0), 0 at EOF, or -1 on error. */
    long (*read)(struct lrp_conn *self, uint8_t *buf, size_t len);
    /* Returns bytes written (>0) or -1 on error. */
    long (*write)(struct lrp_conn *self, const uint8_t *buf, size_t len);
    void (*close)(struct lrp_conn *self);
} lrp_conn;

typedef enum lrp_address_policy {
    LRP_ADDRESS_PERMISSIVE = 0, /* default: dial anything the OS resolves */
    LRP_ADDRESS_PUBLIC_ONLY,    /* refuse loopback/private/link-local/etc */
} lrp_address_policy;

/* Transport dials host:port and returns a byte stream. Deliberately narrow
 * (connects a byte stream only); TLS and channel binding (the server's
 * ML-DSA-65 proof over the TLS exporter, its key in the DNS fp= set) are
 * layered on top in rpc.c. */
typedef struct lrp_transport {
    void *ctx;
    int (*dial)(struct lrp_transport *self, const char *host_port,
                lrp_conn *out_conn, lrp_error *err);
} lrp_transport;

/* Default Transport: a plain blocking TCP dialer. Wire Precision is
 * explicit that SDKs must default to permissive addressing (a LAN/loopback
 * local RP talking to its LinkKeys domain's published endpoint is
 * routinely a private address) — PublicOnly is opt-in. */
lrp_transport lrp_default_transport(lrp_address_policy policy);

/* DnsResolver: TXT lookup seam. Each returned string is one TXT record's
 * full content (concatenation of its character-strings). */
typedef struct lrp_txt_records {
    char **entries;
    size_t count;
} lrp_txt_records;

void lrp_txt_records_free(lrp_txt_records *r);

typedef struct lrp_dns_resolver {
    void *ctx;
    int (*txt_lookup)(struct lrp_dns_resolver *self, const char *name,
                       lrp_txt_records *out, lrp_error *err);
} lrp_dns_resolver;

/* Default DnsResolver: libresolv res_query, mirroring the design doc's
 * "Decided" section (system resolver default; LAN spoofing is an accepted,
 * documented tradeoff for this mode). */
lrp_dns_resolver lrp_default_dns_resolver(void);

/* --------------------------------------------------------------------- */
/* Browser endpoint discovery                                            */
/* --------------------------------------------------------------------- */

/* The identity domain (the domain the user selected) is a trust and
 * discovery domain. It is not necessarily the host that serves the browser
 * login routes: the https= endpoint of `_linkkeys_apis.<identity-domain>`
 * is (docs/spec/trust-and-anchors.md). lrp_begin_local_login composes the
 * two helpers below with route LRP_BROWSER_ROUTE_LOCAL_RP; regular-RP glue
 * can use them with LRP_BROWSER_ROUTE_AUTHORIZE. */

/* Browser route for the DNS-less local-RP login flow. */
#define LRP_BROWSER_ROUTE_LOCAL_RP "/auth/local-rp"
/* Browser route for the regular (domain-keyed) RP login flow. */
#define LRP_BROWSER_ROUTE_AUTHORIZE "/auth/authorize"

/* Resolve identity_domain's browser-facing HTTPS base URL (e.g.
 * "https://linkkeys.example.com" or "https://login.example.com/linkkeys")
 * from its `_linkkeys_apis.<identity_domain>` TXT record: the first
 * LinkKeys v1 record whose https= endpoint is a valid base (https only, a
 * host, an optional path prefix, no userinfo/query/fragment). Invalid
 * records and records without https= are skipped. Fails (LRP_ERR_DNS)
 * when the lookup fails or no record yields a valid base; the caller
 * decides the fallback. The result is a service location only — never
 * bind trust decisions to it. Free with lrp_str_free. */
int lrp_resolve_browser_base(lrp_dns_resolver *dns, const char *identity_domain, lrp_str *out,
                             lrp_error *err);

/* Build the full browser URL for `route` (e.g. LRP_BROWSER_ROUTE_LOCAL_RP)
 * under browser_base, carrying signed_request as the `signed_request`
 * query parameter. A path prefix in the base is preserved:
 * "https://login.example.com/linkkeys" + "/auth/local-rp" =>
 * "https://login.example.com/linkkeys/auth/local-rp?signed_request=...".
 * The value is percent-encoded with the unreserved set; base64url (the
 * signed_request encoding) passes through byte-identically. Fails on a
 * non-https or otherwise invalid base, or a route without a leading '/'.
 * Free with lrp_str_free. */
int lrp_build_browser_endpoint(const char *browser_base, const char *route,
                               const char *signed_request, lrp_str *out, lrp_error *err);

/* --------------------------------------------------------------------- */
/* TCP channel binding (exported for other glue)                         */
/* --------------------------------------------------------------------- */

/* Every TCP CSIL-RPC connection to a LinkKeys server is channel-bound
 * (docs/spec/trust-and-anchors.md §5). This SDK does it internally for its
 * own calls. Other glue on its own TLS 1.3 connection (for example a
 * regular RP that calls its RP server) does this:
 * 1. Export LRP_CHANNEL_BINDING_EXPORTER_LEN bytes with label
 *    LRP_CHANNEL_BINDING_EXPORTER_LABEL and NO context (OpenSSL:
 *    SSL_export_keying_material(..., NULL, 0, 0)).
 * 2. Send the first frame: service "Handshake", op "bind", payload
 *    LRP_CHANNEL_BIND_REQUEST_CBOR (an empty ChannelBindRequest).
 * 3. On status 0, pass the reply payload to lrp_verify_channel_bind_response
 *    with the server domain's DNS fp= set.
 * 4. Send other requests on the same connection only after that succeeds;
 *    on any failure close the connection. */
#define LRP_CHANNEL_BINDING_EXPORTER_LABEL "EXPORTER-linkkeys-binding"
#define LRP_CHANNEL_BINDING_EXPORTER_LEN 32
#define LRP_CHANNEL_BIND_SERVICE "Handshake"
#define LRP_CHANNEL_BIND_OP "bind"
/* CBOR of ChannelBindRequest with no client proof: the empty map (1 byte). */
#define LRP_CHANNEL_BIND_REQUEST_CBOR ((const uint8_t *)"\xa0")
#define LRP_CHANNEL_BIND_REQUEST_CBOR_LEN 1

/* Verify a ChannelBindResponse (CBOR) for an anonymous client: the server
 * proof has the server role, its key's SHA-256 fingerprint is in
 * `pinned_fingerprints` (case-insensitive hex), its algorithm is a signing
 * algorithm, its signature verifies over
 * CBOR(["linkkeys-tls-binding-v1alpha", domain, 1, bstr(exporter)]), and
 * the reply names no client domain. LRP_ERR_TLS on any failure. */
int lrp_verify_channel_bind_response(const uint8_t *response_cbor, size_t response_cbor_len,
                                     const uint8_t exporter[LRP_CHANNEL_BINDING_EXPORTER_LEN],
                                     const char *const *pinned_fingerprints, size_t pinned_count,
                                     lrp_error *err);

/* --------------------------------------------------------------------- */
/* complete_local_login                                                  */
/* --------------------------------------------------------------------- */

typedef struct lrp_claim_signature {
    lrp_str domain;
    lrp_str signed_by_key_id;
    lrp_bytes signature;
} lrp_claim_signature;

typedef struct lrp_claim {
    lrp_str claim_id;
    lrp_str user_id;
    lrp_str claim_type;
    lrp_bytes claim_value;
    lrp_claim_signature *signatures;
    size_t signatures_count;
    lrp_str attested_at;
    lrp_str created_at;
    lrp_str expires_at;   /* .data == NULL if absent */
    lrp_str revoked_at;   /* .data == NULL if absent */
} lrp_claim;

typedef struct lrp_domain_public_key {
    lrp_str key_id;
    lrp_bytes public_key;
    lrp_str fingerprint;
    lrp_str algorithm;
    lrp_str key_usage;
    lrp_str created_at;
    lrp_str expires_at;
    lrp_str revoked_at;       /* .data == NULL if absent */
    lrp_str signed_by_key_id; /* .data == NULL if absent */
    lrp_bytes key_signature;  /* .len == 0 if absent */
} lrp_domain_public_key;

typedef struct lrp_verified_login {
    lrp_str user_id;
    lrp_str user_domain;
    lrp_claim *claims;
    size_t claims_count;
    lrp_domain_public_key *domain_public_keys;
    size_t domain_public_keys_count;
    char local_rp_fingerprint[LRP_FINGERPRINT_HEX_LEN + 1];
    int64_t issued_at_unix;
    int64_t expires_at_unix;
    int64_t ticket_expires_at_unix;
} lrp_verified_login;

void lrp_verified_login_free(lrp_verified_login *v);

typedef struct lrp_complete_login_config {
    const lrp_identity *identity;      /* required, same as begin used */
    const lrp_pending_login *pending;  /* required, from begin */
    /* Required: the encrypted_token form field of the callback POST (see
     * lrp_callback_token_from_form). The GET query value is also accepted
     * for one release. */
    const char *encrypted_token;
    /* Required: the URL the callback arrived at. For the POST callback this
     * is callback_url exactly as signed. A GET callback URL that ends with
     * an encrypted_token query parameter is also accepted; that parameter
     * is removed before the comparison. */
    const char *arrived_url;
    int64_t now_unix;
    /* Clock-skew tolerance in seconds. 0 => default 300. */
    int64_t clock_skew_seconds;
    /* Network seams. NULL => library defaults (real TCP + system resolver). */
    lrp_transport *transport;
    lrp_dns_resolver *dns;
} lrp_complete_login_config;

int lrp_complete_local_login(const lrp_complete_login_config *config,
                              lrp_verified_login *out, lrp_error *err);

/* --------------------------------------------------------------------- */
/* Act-as grants (grantee side only)                                     */
/* --------------------------------------------------------------------- */

/* docs/spec/reserved/act-as-grants.md (Reserved). A user lets this local
 * RP (the grantee) act as the user at an enrolled application (the
 * audience). A local RP can be a grantee only after its home domain
 * approved it. A local RP can never be an audience: a peer cannot resolve
 * its keys through DNS. Every grantee signature is made with the
 * identity's descriptor signing key over CBOR([tag, payload_bytes]). */

/* Browser route for the act-as consent flow. */
#define LRP_BROWSER_ROUTE_ACT_AS "/auth/act-as"
/* Default and largest grant-request window, in seconds. */
#define LRP_ACT_AS_DEFAULT_REQUEST_WINDOW_SECONDS 300
#define LRP_ACT_AS_MAX_REQUEST_WINDOW_SECONDS 900
/* Window of a refresh request, in seconds. */
#define LRP_ACT_AS_REFRESH_WINDOW_SECONDS 300

/* An enrolled application, as an application-key attestation binds it.
 * Borrowed strings; all three are required. */
typedef struct lrp_application_ref {
    const char *subject_user_id;
    const char *subject_domain;
    const char *application_id;
} lrp_application_ref;

typedef struct lrp_act_as_redirect {
    lrp_str redirect_url;  /* GET form (small requests only) */
    lrp_browser_form form; /* POST form to /auth/act-as (preferred) */
} lrp_act_as_redirect;

void lrp_act_as_redirect_free(lrp_act_as_redirect *r);

/* State lrp_begin_act_as returns. The app persists it and passes it to
 * lrp_complete_act_as_callback. Single-use: discard it after one callback.
 * `nonce` is the base64url text nonce the request carried; `user_domain`
 * is the identity domain (use it for lrp_refresh_act_as_grant). */
typedef struct lrp_pending_act_as {
    lrp_str nonce;
    lrp_str user_domain;
    lrp_str callback_url;
} lrp_pending_act_as;

void lrp_pending_act_as_free(lrp_pending_act_as *p);

typedef struct lrp_begin_act_as_config {
    const lrp_identity *identity; /* required */
    /* Required: "user@domain" or "domain", parsed like begin_local_login. */
    const char *user_domain;
    /* Required: CBOR of the SignedActAsScopeSet exactly as received from
     * the audience. It is decoded and embedded unchanged. */
    const uint8_t *scope_set_cbor;
    size_t scope_set_cbor_len;
    /* Optional requested lifetime (> 0) and renewal window (>= 0). A field
     * is sent only when its has_ flag is non-zero. */
    int has_requested_lifetime;
    int64_t requested_lifetime_seconds;
    int has_requested_renewal_window;
    int64_t requested_renewal_window_seconds;
    const char *callback_url; /* required, http:// or https:// */
    int64_t now_unix;
    /* DNS seam for browser endpoint discovery. NULL => system resolver. */
    lrp_dns_resolver *dns;
    /* Request window in seconds. 0 => 300. Larger than 900 is refused. */
    int64_t request_window_seconds;
} lrp_begin_act_as_config;

/* Build and sign an ActAsGrantRequest and return the browser redirect
 * (<discovered browser base>/auth/act-as?signed_request=..., and the same
 * request as a POST form) plus the pending state. Discovery and fallback match lrp_begin_local_login. */
int lrp_begin_act_as(const lrp_begin_act_as_config *config, lrp_act_as_redirect *out_redirect,
                     lrp_pending_act_as *out_pending, lrp_error *err);

/* Read act_as_grant_id and nonce from the callback (a full URL or a bare
 * query string). The nonce must equal pending->nonce (constant-time
 * compare). On success *out_grant_id is the grant id (free with
 * lrp_str_free). LRP_ERR_INVALID_INPUT for a missing or repeated
 * parameter, LRP_ERR_VERIFICATION for a nonce mismatch. */
int lrp_complete_act_as_callback(const lrp_pending_act_as *pending, const char *callback,
                                 lrp_str *out_grant_id, lrp_error *err);

/* A SignedActAsGrant as canonical CBOR bytes. */
typedef struct lrp_act_as_grant {
    lrp_bytes signed_grant_cbor;
    /* Non-zero when the home domain made a new signature for this call. */
    int newly_signed;
} lrp_act_as_grant;

void lrp_act_as_grant_free(lrp_act_as_grant *g);

typedef struct lrp_refresh_act_as_config {
    const lrp_identity *identity; /* required */
    const char *user_domain;      /* required: the identity domain (or user@domain) */
    const char *grant_id;         /* required */
    int64_t now_unix;
    /* Network seams. NULL => library defaults (real TCP + system resolver). */
    lrp_transport *transport;
    lrp_dns_resolver *dns;
} lrp_refresh_act_as_config;

/* Fetch or renew the grant: TCP CSIL-RPC ActAs/refresh-grant on the
 * user's home domain, through the same DNS discovery and channel-bound TLS as
 * claim-ticket redemption. The returned grant must name grant_id and this
 * local RP as grantee. The grant is not verified here: the audience
 * verifies it. */
int lrp_refresh_act_as_grant(const lrp_refresh_act_as_config *config, lrp_act_as_grant *out,
                             lrp_error *err);

typedef struct lrp_act_as_present_config {
    const lrp_identity *identity; /* required */
    /* Required: CBOR of the SignedActAsGrant (e.g. lrp_act_as_grant). */
    const uint8_t *signed_grant_cbor;
    size_t signed_grant_cbor_len;
    lrp_application_ref audience; /* required */
    /* The audience protocol defines the digest. May be empty. */
    const uint8_t *request_digest;
    size_t request_digest_len;
    /* Required, non-empty. Use fresh random bytes per call. */
    const uint8_t *nonce;
    size_t nonce_len;
    int64_t now_unix;
} lrp_act_as_present_config;

typedef struct lrp_act_as_credential {
    /* CBOR(ActAsCredential): send this to the audience. */
    lrp_bytes credential_cbor;
    /* CBOR(ActAsPresentation): the signed presentation payload. */
    lrp_bytes presentation_cbor;
    /* SHA-256 of SignedActAsGrant.grant. */
    uint8_t grant_hash[32];
} lrp_act_as_credential;

void lrp_act_as_credential_free(lrp_act_as_credential *c);

/* Sign one presentation of the grant to the audience and return the
 * ActAsCredential. presented_at is now_unix as whole-second RFC3339 UTC
 * ending in "Z". */
int lrp_act_as_present(const lrp_act_as_present_config *config, lrp_act_as_credential *out,
                       lrp_error *err);

#ifdef __cplusplus
}
#endif

#endif /* LINKKEYS_LOCAL_RP_H */
