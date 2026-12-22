<?php

declare(strict_types=1);

namespace LinkKeys\LocalRp;

/**
 * The one binding to the system OpenSSL 3.5+ libraries (`libssl` and
 * `libcrypto`), through PHP's `ext-ffi`.
 *
 * Why FFI: PHP's `ext-openssl` (8.1 to 8.5) has no ML-DSA, no ML-KEM and
 * no TLS exporter, and PHP streams cannot export TLS keying material. This
 * SDK needs all three (docs/post-quantum-migration.md, D11). OpenSSL 3.5+
 * has them, so this class calls it directly. It declares only the functions
 * that this SDK uses.
 *
 * Library names: `libssl.so.3` (Linux) or `libssl.3.dylib` (macOS). Set
 * the environment variable `LINKKEYS_LIBSSL` to use a different path.
 * `libcrypto` symbols resolve through `libssl`, because `libssl` links it.
 * Thus all calls use one FFI scope and pointer types are compatible.
 *
 * PHP setting: the CLI allows FFI by default (`ffi.enable=preload`). A web
 * SAPI (php-fpm, mod_php) needs `ffi.enable=true`.
 */
final class OpenSsl
{
    /** The minimum OpenSSL version: 3.5.0 (ML-DSA, ML-KEM, X25519MLKEM768). */
    public const MIN_VERSION_NUMBER = 0x30500000;

    // EVP_PKEY_fromdata selections (openssl/core_dispatch.h, evp.h).
    public const SELECT_PUBLIC_KEY = 0x86;
    public const SELECT_KEYPAIR = 0x87;

    // OSSL_PARAM data types (openssl/core.h).
    private const PARAM_INTEGER = 1;
    private const PARAM_OCTET_STRING = 5;

    private const CDEF = <<<'C'
typedef struct evp_pkey_st EVP_PKEY;
typedef struct evp_pkey_ctx_st EVP_PKEY_CTX;
typedef struct evp_md_ctx_st EVP_MD_CTX;
typedef struct evp_md_st EVP_MD;
typedef struct ossl_lib_ctx_st OSSL_LIB_CTX;
typedef struct ossl_param_st {
    const char *key;
    unsigned int data_type;
    void *data;
    size_t data_size;
    size_t return_size;
} OSSL_PARAM;
typedef struct bio_st BIO;
typedef struct bio_method_st BIO_METHOD;
typedef struct ssl_st SSL;
typedef struct ssl_ctx_st SSL_CTX;
typedef struct ssl_method_st SSL_METHOD;
typedef struct ssl_cipher_st SSL_CIPHER;

unsigned long OpenSSL_version_num(void);
unsigned long ERR_get_error(void);
void ERR_error_string_n(unsigned long e, char *buf, size_t len);
void ERR_clear_error(void);

EVP_PKEY_CTX *EVP_PKEY_CTX_new_from_name(OSSL_LIB_CTX *libctx, const char *name, const char *propquery);
EVP_PKEY_CTX *EVP_PKEY_CTX_new_from_pkey(OSSL_LIB_CTX *libctx, EVP_PKEY *pkey, const char *propquery);
void EVP_PKEY_CTX_free(EVP_PKEY_CTX *ctx);
int EVP_PKEY_fromdata_init(EVP_PKEY_CTX *ctx);
int EVP_PKEY_fromdata(EVP_PKEY_CTX *ctx, EVP_PKEY **ppkey, int selection, OSSL_PARAM *params);
void EVP_PKEY_free(EVP_PKEY *pkey);
int EVP_PKEY_get_octet_string_param(const EVP_PKEY *pkey, const char *key_name, unsigned char *buf, size_t max_buf_sz, size_t *out_sz);

EVP_MD_CTX *EVP_MD_CTX_new(void);
void EVP_MD_CTX_free(EVP_MD_CTX *ctx);
int EVP_DigestSignInit_ex(EVP_MD_CTX *ctx, EVP_PKEY_CTX **pctx, const char *mdname, OSSL_LIB_CTX *libctx, const char *props, EVP_PKEY *pkey, const OSSL_PARAM *params);
int EVP_DigestSign(EVP_MD_CTX *ctx, unsigned char *sigret, size_t *siglen, const unsigned char *tbs, size_t tbslen);
int EVP_DigestVerifyInit_ex(EVP_MD_CTX *ctx, EVP_PKEY_CTX **pctx, const char *mdname, OSSL_LIB_CTX *libctx, const char *props, EVP_PKEY *pkey, const OSSL_PARAM *params);
int EVP_DigestVerify(EVP_MD_CTX *ctx, const unsigned char *sigret, size_t siglen, const unsigned char *tbs, size_t tbslen);

int EVP_PKEY_encapsulate_init(EVP_PKEY_CTX *ctx, const OSSL_PARAM *params);
int EVP_PKEY_encapsulate(EVP_PKEY_CTX *ctx, unsigned char *wrappedkey, size_t *wrappedkeylen, unsigned char *genkey, size_t *genkeylen);
int EVP_PKEY_decapsulate_init(EVP_PKEY_CTX *ctx, const OSSL_PARAM *params);
int EVP_PKEY_decapsulate(EVP_PKEY_CTX *ctx, unsigned char *unwrapped, size_t *unwrappedlen, const unsigned char *wrapped, size_t wrappedlen);

EVP_MD *EVP_MD_fetch(OSSL_LIB_CTX *ctx, const char *algorithm, const char *properties);
void EVP_MD_free(EVP_MD *md);
int EVP_DigestInit_ex(EVP_MD_CTX *ctx, const EVP_MD *type, void *impl);
int EVP_DigestUpdate(EVP_MD_CTX *ctx, const void *d, size_t cnt);
int EVP_DigestFinalXOF(EVP_MD_CTX *ctx, unsigned char *md, size_t len);

const BIO_METHOD *BIO_s_mem(void);
BIO *BIO_new(const BIO_METHOD *type);
int BIO_free(BIO *a);
int BIO_read(BIO *b, void *data, int dlen);
int BIO_write(BIO *b, const void *data, int dlen);
long BIO_ctrl(BIO *bp, int cmd, long larg, void *parg);

const SSL_METHOD *TLS_client_method(void);
const SSL_METHOD *TLS_server_method(void);
SSL_CTX *SSL_CTX_new(const SSL_METHOD *meth);
void SSL_CTX_free(SSL_CTX *ctx);
long SSL_CTX_ctrl(SSL_CTX *ctx, int cmd, long larg, void *parg);
void SSL_CTX_set_verify(SSL_CTX *ctx, int mode, void *callback);
int SSL_CTX_use_certificate_file(SSL_CTX *ctx, const char *file, int type);
int SSL_CTX_use_PrivateKey_file(SSL_CTX *ctx, const char *file, int type);
SSL *SSL_new(SSL_CTX *ctx);
void SSL_free(SSL *ssl);
long SSL_ctrl(SSL *ssl, int cmd, long larg, void *parg);
void SSL_set_bio(SSL *s, BIO *rbio, BIO *wbio);
void SSL_set_connect_state(SSL *s);
void SSL_set_accept_state(SSL *s);
int SSL_do_handshake(SSL *s);
int SSL_get_error(const SSL *s, int ret_code);
int SSL_read(SSL *ssl, void *buf, int num);
int SSL_write(SSL *ssl, const void *buf, int num);
int SSL_shutdown(SSL *s);
int SSL_version(const SSL *ssl);
const char *SSL_get0_group_name(SSL *s);
const SSL_CIPHER *SSL_get_current_cipher(const SSL *s);
const char *SSL_CIPHER_get_name(const SSL_CIPHER *c);
int SSL_export_keying_material(SSL *s, unsigned char *out, size_t olen, const char *label, size_t llen, const unsigned char *context, size_t contextlen, int use_context);
C;

    private static ?\FFI $ffi = null;

    /** The FFI scope. Loads the library on first use and checks its version. */
    public static function ffi(): \FFI
    {
        if (self::$ffi !== null) {
            return self::$ffi;
        }
        if (!extension_loaded('ffi')) {
            throw new OpenSslUnavailableError('ext-ffi is not loaded; this SDK needs it for ML-DSA, X-Wing and the TLS exporter');
        }
        $lib = getenv('LINKKEYS_LIBSSL');
        $candidates = $lib !== false && $lib !== '' ? [$lib] : ['libssl.so.3', 'libssl.3.dylib', 'libssl.so'];
        $last = null;
        foreach ($candidates as $candidate) {
            try {
                $ffi = \FFI::cdef(self::CDEF, $candidate);
            } catch (\FFI\Exception $e) {
                $last = $e;
                continue;
            }
            $version = $ffi->OpenSSL_version_num();
            if ($version < self::MIN_VERSION_NUMBER) {
                throw new OpenSslUnavailableError(sprintf('%s is OpenSSL 0x%x; this SDK needs OpenSSL 3.5 or later', $candidate, $version));
            }
            self::$ffi = $ffi;
            return $ffi;
        }
        throw new OpenSslUnavailableError('cannot load libssl (set LINKKEYS_LIBSSL): ' . ($last ? $last->getMessage() : 'no candidate'));
    }

    /** A C copy of `$bytes` (owned by PHP). Length 0 gives a 1-byte buffer. */
    public static function buffer(string $bytes): \FFI\CData
    {
        $len = strlen($bytes);
        $buf = self::ffi()->new('unsigned char[' . max(1, $len) . ']');
        if ($len > 0) {
            \FFI::memcpy($buf, $bytes, $len);
        }
        return $buf;
    }

    /** A NUL-terminated C copy of `$s`. */
    public static function cString(string $s): \FFI\CData
    {
        $buf = self::ffi()->new('char[' . (strlen($s) + 1) . ']');
        \FFI::memcpy($buf, $s . "\0", strlen($s) + 1);
        return $buf;
    }

    /** Overwrite a buffer with zeros (for secret material). */
    public static function wipe(\FFI\CData $buf, int $len): void
    {
        if ($len > 0) {
            \FFI::memset($buf, 0, $len);
        }
    }

    /**
     * An `OSSL_PARAM` array. Each entry is `[name, 'octets', bytes]` or
     * `[name, 'int', value]`. Returns `[params, keepalive]`: hold
     * `keepalive` until the call that uses `params` returns.
     *
     * @param array<int, array{0: string, 1: string, 2: string|int}> $entries
     * @return array{0: \FFI\CData, 1: array<int, \FFI\CData>}
     */
    public static function params(array $entries): array
    {
        $ffi = self::ffi();
        $params = $ffi->new('OSSL_PARAM[' . (count($entries) + 1) . ']');
        $keep = [];
        foreach ($entries as $i => [$name, $type, $value]) {
            $key = self::cString($name);
            $keep[] = $key;
            $params[$i]->key = $ffi->cast('char *', \FFI::addr($key[0]));
            if ($type === 'octets') {
                $data = self::buffer((string) $value);
                $params[$i]->data_type = self::PARAM_OCTET_STRING;
                $params[$i]->data_size = strlen((string) $value);
            } else {
                $data = $ffi->new('int');
                $data->cdata = (int) $value;
                $params[$i]->data_type = self::PARAM_INTEGER;
                $params[$i]->data_size = \FFI::sizeof($data);
            }
            $keep[] = $data;
            $params[$i]->data = $ffi->cast('void *', \FFI::addr($data));
            $params[$i]->return_size = 0;
        }
        // The terminator: all fields zero (FFI::new zero-fills).
        return [$params, $keep];
    }

    /** The OpenSSL error queue as one string, and clear it. */
    public static function lastError(): string
    {
        $ffi = self::ffi();
        $messages = [];
        while (($code = $ffi->ERR_get_error()) !== 0) {
            $buf = $ffi->new('char[256]');
            $ffi->ERR_error_string_n($code, $buf, 256);
            $messages[] = \FFI::string($buf);
        }
        return $messages === [] ? 'no OpenSSL error detail' : implode('; ', $messages);
    }

    /** Make an `EVP_PKEY` of `$algorithm` from `OSSL_PARAM` entries. The caller frees it. */
    public static function pkeyFromData(string $algorithm, int $selection, array $entries): \FFI\CData
    {
        $ffi = self::ffi();
        $ctx = $ffi->EVP_PKEY_CTX_new_from_name(null, $algorithm, null);
        if ($ctx === null) {
            throw new OpenSslError("EVP_PKEY_CTX_new_from_name({$algorithm}): " . self::lastError());
        }
        try {
            if ($ffi->EVP_PKEY_fromdata_init($ctx) !== 1) {
                throw new OpenSslError("EVP_PKEY_fromdata_init({$algorithm}): " . self::lastError());
            }
            [$params, $keep] = self::params($entries);
            $pkey = $ffi->new('EVP_PKEY *');
            $ok = $ffi->EVP_PKEY_fromdata($ctx, \FFI::addr($pkey), $selection, $params);
            foreach ($keep as $buf) {
                self::wipe($buf, \FFI::sizeof($buf));
            }
            if ($ok !== 1 || \FFI::isNull($pkey)) {
                throw new OpenSslError("EVP_PKEY_fromdata({$algorithm}): " . self::lastError());
            }
            return $pkey;
        } finally {
            $ffi->EVP_PKEY_CTX_free($ctx);
        }
    }

    /** An octet-string parameter of a key, e.g. `pub`. */
    public static function pkeyOctets(\FFI\CData $pkey, string $name, int $maxLen): string
    {
        $ffi = self::ffi();
        $buf = $ffi->new("unsigned char[{$maxLen}]");
        $len = $ffi->new('size_t');
        if ($ffi->EVP_PKEY_get_octet_string_param($pkey, $name, $buf, $maxLen, \FFI::addr($len)) !== 1) {
            throw new OpenSslError("EVP_PKEY_get_octet_string_param({$name}): " . self::lastError());
        }
        return \FFI::string($buf, $len->cdata);
    }

    /** SHAKE-256 (or another XOF) of `$data`, `$outLen` bytes. */
    public static function xof(string $algorithm, string $data, int $outLen): string
    {
        $ffi = self::ffi();
        $md = $ffi->EVP_MD_fetch(null, $algorithm, null);
        if ($md === null) {
            throw new OpenSslError("EVP_MD_fetch({$algorithm}): " . self::lastError());
        }
        $ctx = $ffi->EVP_MD_CTX_new();
        $in = self::buffer($data);
        $out = $ffi->new("unsigned char[{$outLen}]");
        try {
            if ($ffi->EVP_DigestInit_ex($ctx, $md, null) !== 1
                || $ffi->EVP_DigestUpdate($ctx, $in, strlen($data)) !== 1
                || $ffi->EVP_DigestFinalXOF($ctx, $out, $outLen) !== 1) {
                throw new OpenSslError("{$algorithm}: " . self::lastError());
            }
            return \FFI::string($out, $outLen);
        } finally {
            self::wipe($in, \FFI::sizeof($in));
            self::wipe($out, $outLen);
            $ffi->EVP_MD_CTX_free($ctx);
            $ffi->EVP_MD_free($md);
        }
    }
}

class OpenSslError extends \RuntimeException
{
}

/** ext-ffi is missing, or the system OpenSSL is older than 3.5. */
final class OpenSslUnavailableError extends OpenSslError
{
}
