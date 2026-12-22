<?php

declare(strict_types=1);

namespace LinkKeys\LocalRp;

/**
 * Post-quantum primitives over OpenSSL 3.5+ ({@see OpenSsl}):
 *
 * - **ML-DSA-65** (FIPS 204), pure mode, empty context. The private key is
 *   the 32-byte seed (xi). OpenSSL derives the key pair from the seed.
 *   Signing is hedged (OpenSSL's default: fresh randomness).
 * - **X-Wing** (draft-connolly-cfrg-xwing-kem-06, byte-identical to -11).
 *   OpenSSL has no X-Wing, so this class builds it from OpenSSL's ML-KEM-768,
 *   libsodium's X25519 and SHA3-256, exactly per the draft. The tests prove
 *   it with the draft's test vectors (`tests/fixtures/pq_known_answers.json`).
 *   The private key is the 32-byte X-Wing seed.
 *
 * Mirrors `crates/liblinkkeys/src/crypto.rs`. No I/O.
 */
final class Pq
{
    public const ML_DSA_65_PUBLIC_KEY_LEN = 1952;
    public const ML_DSA_65_SIGNATURE_LEN = 3309;
    public const X_WING_PUBLIC_KEY_LEN = 1216;
    public const X_WING_CIPHERTEXT_LEN = 1120;
    public const SEED_LEN = 32;

    private const ML_KEM_768_PUBLIC_KEY_LEN = 1184;
    private const ML_KEM_768_CIPHERTEXT_LEN = 1088;
    /** The X-Wing combiner label `\.//^\`. */
    private const X_WING_LABEL = "\x5c\x2e\x2f\x2f\x5e\x5c";

    // -------------------------------------------------------------------
    // ML-DSA-65
    // -------------------------------------------------------------------

    /** @return array{0: string, 1: string} [publicKey(1952), seed(32)] */
    public static function mlDsa65Generate(): array
    {
        $seed = random_bytes(self::SEED_LEN);
        return [self::mlDsa65PublicKey($seed), $seed];
    }

    /** The ML-DSA-65 public key of a 32-byte seed. */
    public static function mlDsa65PublicKey(string $seed): string
    {
        $pkey = self::mlDsa65PrivateKey($seed);
        try {
            return OpenSsl::pkeyOctets($pkey, 'pub', self::ML_DSA_65_PUBLIC_KEY_LEN);
        } finally {
            OpenSsl::ffi()->EVP_PKEY_free($pkey);
        }
    }

    /** Hedged ML-DSA-65 signature (3309 bytes) over `$message`. */
    public static function mlDsa65Sign(string $message, string $seed): string
    {
        return self::mlDsa65SignInternal($message, $seed, false);
    }

    /**
     * The FIPS 204 deterministic variant (`rnd` = 32 zero bytes). For tests
     * only: they compare against the conformance vectors, which use it.
     * Production code MUST use {@see self::mlDsa65Sign}.
     *
     * @internal
     */
    public static function mlDsa65SignDeterministic(string $message, string $seed): string
    {
        return self::mlDsa65SignInternal($message, $seed, true);
    }

    /** True when `$signature` is a valid ML-DSA-65 signature. Never throws for bad input. */
    public static function mlDsa65Verify(string $message, string $signature, string $publicKey): bool
    {
        if (strlen($publicKey) !== self::ML_DSA_65_PUBLIC_KEY_LEN || strlen($signature) !== self::ML_DSA_65_SIGNATURE_LEN) {
            return false;
        }
        $ffi = OpenSsl::ffi();
        try {
            $pkey = OpenSsl::pkeyFromData('ML-DSA-65', OpenSsl::SELECT_PUBLIC_KEY, [['pub', 'octets', $publicKey]]);
        } catch (OpenSslError $e) {
            return false;
        }
        $ctx = $ffi->EVP_MD_CTX_new();
        try {
            if ($ffi->EVP_DigestVerifyInit_ex($ctx, null, null, null, null, $pkey, null) !== 1) {
                OpenSsl::lastError();
                return false;
            }
            $sig = OpenSsl::buffer($signature);
            $msg = OpenSsl::buffer($message);
            $ok = $ffi->EVP_DigestVerify($ctx, $sig, strlen($signature), $msg, strlen($message)) === 1;
            if (!$ok) {
                OpenSsl::lastError();
            }
            return $ok;
        } finally {
            $ffi->EVP_MD_CTX_free($ctx);
            $ffi->EVP_PKEY_free($pkey);
        }
    }

    private static function mlDsa65PrivateKey(string $seed): \FFI\CData
    {
        if (strlen($seed) !== self::SEED_LEN) {
            throw new InvalidKeyLengthError('ML-DSA-65 seed must be 32 bytes, got ' . strlen($seed));
        }
        return OpenSsl::pkeyFromData('ML-DSA-65', OpenSsl::SELECT_KEYPAIR, [['seed', 'octets', $seed]]);
    }

    private static function mlDsa65SignInternal(string $message, string $seed, bool $deterministic): string
    {
        $ffi = OpenSsl::ffi();
        $pkey = self::mlDsa65PrivateKey($seed);
        $ctx = $ffi->EVP_MD_CTX_new();
        try {
            [$params, $keep] = $deterministic
                ? OpenSsl::params([['deterministic', 'int', 1]])
                : [null, []];
            if ($ffi->EVP_DigestSignInit_ex($ctx, null, null, null, null, $pkey, $params) !== 1) {
                throw new SigningFailedError('ML-DSA-65 sign init: ' . OpenSsl::lastError());
            }
            unset($keep);
            $msg = OpenSsl::buffer($message);
            $sig = $ffi->new('unsigned char[' . self::ML_DSA_65_SIGNATURE_LEN . ']');
            $len = $ffi->new('size_t');
            $len->cdata = self::ML_DSA_65_SIGNATURE_LEN;
            if ($ffi->EVP_DigestSign($ctx, $sig, \FFI::addr($len), $msg, strlen($message)) !== 1) {
                throw new SigningFailedError('ML-DSA-65 sign: ' . OpenSsl::lastError());
            }
            return \FFI::string($sig, $len->cdata);
        } finally {
            $ffi->EVP_MD_CTX_free($ctx);
            $ffi->EVP_PKEY_free($pkey);
        }
    }

    // -------------------------------------------------------------------
    // X-Wing
    // -------------------------------------------------------------------

    /** @return array{0: string, 1: string} [publicKey(1216), seed(32)] */
    public static function xWingGenerate(): array
    {
        $seed = random_bytes(self::SEED_LEN);
        return [self::xWingPublicKey($seed), $seed];
    }

    /** The X-Wing public key (`pk_M || pk_X`) of a 32-byte seed. */
    public static function xWingPublicKey(string $seed): string
    {
        [$mlKemSeed, $skX] = self::xWingExpand($seed);
        $pkey = OpenSsl::pkeyFromData('ML-KEM-768', OpenSsl::SELECT_KEYPAIR, [['seed', 'octets', $mlKemSeed]]);
        try {
            $pkM = OpenSsl::pkeyOctets($pkey, 'pub', self::ML_KEM_768_PUBLIC_KEY_LEN);
        } finally {
            OpenSsl::ffi()->EVP_PKEY_free($pkey);
        }
        return $pkM . sodium_crypto_scalarmult_base($skX);
    }

    /**
     * X-Wing encapsulation. With `$eseed` (64 bytes) the result is
     * deterministic (the draft's `EncapsulateDerand`, for tests); without
     * it, the randomness is fresh.
     *
     * @return array{0: string, 1: string} [ciphertext(1120), sharedSecret(32)]
     */
    public static function xWingEncapsulate(string $publicKey, ?string $eseed = null): array
    {
        if (strlen($publicKey) !== self::X_WING_PUBLIC_KEY_LEN) {
            throw new InvalidKeyLengthError('X-Wing public key must be 1216 bytes, got ' . strlen($publicKey));
        }
        $eseed ??= random_bytes(64);
        if (strlen($eseed) !== 64) {
            throw new InvalidKeyLengthError('X-Wing encapsulation seed must be 64 bytes');
        }
        $pkM = substr($publicKey, 0, self::ML_KEM_768_PUBLIC_KEY_LEN);
        $pkX = substr($publicKey, self::ML_KEM_768_PUBLIC_KEY_LEN);
        $ekX = substr($eseed, 32, 32);
        $ctX = sodium_crypto_scalarmult_base($ekX);
        try {
            $ssX = sodium_crypto_scalarmult($ekX, $pkX);
        } catch (\SodiumException $e) {
            throw new EncryptionFailedError('non-contributory X25519 public key rejected');
        }

        $ffi = OpenSsl::ffi();
        $pkey = OpenSsl::pkeyFromData('ML-KEM-768', OpenSsl::SELECT_PUBLIC_KEY, [['pub', 'octets', $pkM]]);
        $ctx = $ffi->EVP_PKEY_CTX_new_from_pkey(null, $pkey, null);
        try {
            [$params, $keep] = OpenSsl::params([['ikme', 'octets', substr($eseed, 0, 32)]]);
            if ($ctx === null || $ffi->EVP_PKEY_encapsulate_init($ctx, $params) !== 1) {
                throw new EncryptionFailedError('ML-KEM-768 encapsulate init: ' . OpenSsl::lastError());
            }
            foreach ($keep as $buf) {
                OpenSsl::wipe($buf, \FFI::sizeof($buf));
            }
            $ct = $ffi->new('unsigned char[' . self::ML_KEM_768_CIPHERTEXT_LEN . ']');
            $ctLen = $ffi->new('size_t');
            $ctLen->cdata = self::ML_KEM_768_CIPHERTEXT_LEN;
            $ss = $ffi->new('unsigned char[32]');
            $ssLen = $ffi->new('size_t');
            $ssLen->cdata = 32;
            if ($ffi->EVP_PKEY_encapsulate($ctx, $ct, \FFI::addr($ctLen), $ss, \FFI::addr($ssLen)) !== 1) {
                throw new EncryptionFailedError('ML-KEM-768 encapsulate: ' . OpenSsl::lastError());
            }
            $ctM = \FFI::string($ct, $ctLen->cdata);
            $ssM = \FFI::string($ss, $ssLen->cdata);
            OpenSsl::wipe($ss, 32);
        } finally {
            if ($ctx !== null) {
                $ffi->EVP_PKEY_CTX_free($ctx);
            }
            $ffi->EVP_PKEY_free($pkey);
        }
        return [$ctM . $ctX, self::xWingCombine($ssM, $ssX, $ctX, $pkX)];
    }

    /**
     * X-Wing decapsulation. Returns `[sharedSecret(32), recipientPublicKey(1216)]`.
     * Rejects a ciphertext of the wrong length, and a non-contributory
     * X25519 part (an all-zero X25519 shared secret), like the Rust
     * `DecapsulationKeyRejectNonContrib`. A wrong key gives a different
     * shared secret (ML-KEM implicit rejection), so the AEAD check fails.
     *
     * @return array{0: string, 1: string}
     */
    public static function xWingDecapsulate(string $ciphertext, string $seed): array
    {
        if (strlen($seed) !== self::SEED_LEN) {
            throw new DecryptionFailedError('invalid key length');
        }
        if (strlen($ciphertext) !== self::X_WING_CIPHERTEXT_LEN) {
            throw new DecryptionFailedError('invalid KEM ciphertext length');
        }
        [$mlKemSeed, $skX] = self::xWingExpand($seed);
        $ctM = substr($ciphertext, 0, self::ML_KEM_768_CIPHERTEXT_LEN);
        $ctX = substr($ciphertext, self::ML_KEM_768_CIPHERTEXT_LEN);
        try {
            $ssX = sodium_crypto_scalarmult($skX, $ctX);
        } catch (\SodiumException $e) {
            throw new DecryptionFailedError('non-contributory KEM ciphertext');
        }
        if ($ssX === str_repeat("\x00", 32)) {
            throw new DecryptionFailedError('non-contributory KEM ciphertext');
        }
        $pkX = sodium_crypto_scalarmult_base($skX);

        $ffi = OpenSsl::ffi();
        $pkey = OpenSsl::pkeyFromData('ML-KEM-768', OpenSsl::SELECT_KEYPAIR, [['seed', 'octets', $mlKemSeed]]);
        $ctx = $ffi->EVP_PKEY_CTX_new_from_pkey(null, $pkey, null);
        try {
            if ($ctx === null || $ffi->EVP_PKEY_decapsulate_init($ctx, null) !== 1) {
                throw new DecryptionFailedError('ML-KEM-768 decapsulate init: ' . OpenSsl::lastError());
            }
            $ss = $ffi->new('unsigned char[32]');
            $ssLen = $ffi->new('size_t');
            $ssLen->cdata = 32;
            $ct = OpenSsl::buffer($ctM);
            if ($ffi->EVP_PKEY_decapsulate($ctx, $ss, \FFI::addr($ssLen), $ct, strlen($ctM)) !== 1) {
                throw new DecryptionFailedError('ML-KEM-768 decapsulate: ' . OpenSsl::lastError());
            }
            $ssM = \FFI::string($ss, $ssLen->cdata);
            OpenSsl::wipe($ss, 32);
            $pkM = OpenSsl::pkeyOctets($pkey, 'pub', self::ML_KEM_768_PUBLIC_KEY_LEN);
        } finally {
            if ($ctx !== null) {
                $ffi->EVP_PKEY_CTX_free($ctx);
            }
            $ffi->EVP_PKEY_free($pkey);
        }
        return [self::xWingCombine($ssM, $ssX, $ctX, $pkX), $pkM . $pkX];
    }

    /**
     * The draft's seed expansion: `SHAKE256(seed, 96)` = ML-KEM-768 `d || z`
     * (64 bytes, OpenSSL's ML-KEM seed format) then the X25519 secret.
     *
     * @return array{0: string, 1: string} [mlKemSeed(64), x25519Secret(32)]
     */
    private static function xWingExpand(string $seed): array
    {
        if (strlen($seed) !== self::SEED_LEN) {
            throw new InvalidKeyLengthError('X-Wing seed must be 32 bytes, got ' . strlen($seed));
        }
        $expanded = OpenSsl::xof('SHAKE256', $seed, 96);
        return [substr($expanded, 0, 64), substr($expanded, 64, 32)];
    }

    private static function xWingCombine(string $ssM, string $ssX, string $ctX, string $pkX): string
    {
        return hash('sha3-256', $ssM . $ssX . $ctX . $pkX . self::X_WING_LABEL, true);
    }
}
