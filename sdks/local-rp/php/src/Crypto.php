<?php

declare(strict_types=1);

namespace LinkKeys\LocalRp;

/**
 * Crypto primitives for the local-RP SDK, mirroring
 * `crates/liblinkkeys/src/crypto.rs` for the pieces this SDK needs. Every
 * function here is pure: no I/O, no network, no filesystem.
 *
 * - **Signatures: ML-DSA-65** (FIPS 204, pure mode, empty context) through
 *   {@see Pq} (OpenSSL 3.5+ over ext-ffi). The private key is the 32-byte
 *   seed. Signing is hedged. Ed25519 (`ext/sodium`) is verify-only, and only
 *   before {@see self::CLASSICAL_SUNSET_UNIX} (docs/post-quantum-migration.md,
 *   D13), where liblinkkeys accepts it: a domain key that is still Ed25519
 *   during the migration window.
 * - **Encryption: X-Wing KEM** through {@see Pq}. X25519 sealing is removed.
 * - **AES-256-GCM** uses `ext/openssl` (`openssl_encrypt`/`openssl_decrypt`),
 *   which is portable on every OpenSSL build. sodium's AES-256-GCM needs
 *   AES-NI, so it is not used.
 * - **ChaCha20-Poly1305** uses sodium's IETF variant: 12-byte nonce,
 *   ciphertext with the 16-byte tag appended.
 * - **HKDF-SHA256** uses `hash_hkdf()`.
 */
final class Crypto
{
    public const ALGORITHM_ML_DSA_65 = 'ml_dsa_65';
    public const ALGORITHM_ED25519 = 'ed25519';
    public const KEM_X_WING = 'x_wing';

    /** The signing algorithm of new keys. */
    public const CURRENT_SIGNING_ALGORITHM = self::ALGORITHM_ML_DSA_65;
    /** The KEM of new encryption keys. */
    public const CURRENT_KEM_ALGORITHM = self::KEM_X_WING;

    /**
     * End of the classical migration window, 2027-01-21T00:00:00Z. From this
     * instant no verifier accepts an Ed25519 signature (D13).
     */
    public const CLASSICAL_SUNSET_UNIX = 1800489600;

    public const AEAD_SUITE_AES_256_GCM = 'aes-256-gcm';
    public const AEAD_SUITE_CHACHA20_POLY1305 = 'chacha20-poly1305';

    private const AEAD_TAG_LENGTH = 16;
    private const AEAD_NONCE_LENGTH = 12;

    // -------------------------------------------------------------------
    // Signing algorithm registry
    // -------------------------------------------------------------------

    /** True while Ed25519 signatures are still accepted at `$now`. */
    public static function classicalAcceptedAt(\DateTimeImmutable $now): bool
    {
        return $now->getTimestamp() < self::CLASSICAL_SUNSET_UNIX;
    }

    /** A signing algorithm id, or null for a KEM id or an unknown id. */
    public static function parseSigningAlgorithm(string $s): ?string
    {
        return in_array($s, [self::ALGORITHM_ML_DSA_65, self::ALGORITHM_ED25519], true) ? $s : null;
    }

    /**
     * The signing algorithms this SDK verifies at `$now`, in preference order.
     *
     * @return string[]
     */
    public static function allSupportedSigningAlgorithms(?\DateTimeImmutable $now = null): array
    {
        $now ??= new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
        $out = [self::ALGORITHM_ML_DSA_65];
        if (self::classicalAcceptedAt($now)) {
            $out[] = self::ALGORITHM_ED25519;
        }
        return $out;
    }

    // -------------------------------------------------------------------
    // AEAD suite registry
    // -------------------------------------------------------------------

    public static function parseAeadSuite(string $s): ?string
    {
        return in_array($s, [self::AEAD_SUITE_AES_256_GCM, self::AEAD_SUITE_CHACHA20_POLY1305], true)
            ? $s
            : null;
    }

    /** @return string[] */
    public static function allSupportedAeadSuites(): array
    {
        return [self::AEAD_SUITE_AES_256_GCM, self::AEAD_SUITE_CHACHA20_POLY1305];
    }

    /**
     * First suite in `$advertised` (preference order) this implementation
     * supports. Never picks a suite outside `$advertised`, even if it is a
     * valid registry member.
     *
     * @param string[] $advertised
     */
    public static function selectSupportedAeadSuite(array $advertised): ?string
    {
        foreach ($advertised as $s) {
            $parsed = self::parseAeadSuite($s);
            if ($parsed !== null) {
                return $parsed;
            }
        }
        return null;
    }

    // -------------------------------------------------------------------
    // Signatures
    // -------------------------------------------------------------------

    /** @return array{0: string, 1: string} [publicKey(1952), privateSeed(32)] */
    public static function generateSigningKeypair(): array
    {
        return Pq::mlDsa65Generate();
    }

    /** The public key of a signing seed of `$algorithm`. */
    public static function signingPublicKey(string $algorithm, string $seed): string
    {
        if ($algorithm === self::ALGORITHM_ML_DSA_65) {
            return Pq::mlDsa65PublicKey($seed);
        }
        if ($algorithm === self::ALGORITHM_ED25519) {
            self::requireLen($seed, 32, 'Ed25519 private key seed');
            return sodium_crypto_sign_publickey(sodium_crypto_sign_seed_keypair($seed));
        }
        throw new UnsupportedAlgorithmError($algorithm);
    }

    /**
     * Sign with the 32-byte seed. ML-DSA-65 only: this SDK makes no new
     * classical signatures.
     */
    public static function signWithAlgorithm(string $algorithm, string $message, string $privateKeyBytes): string
    {
        if ($algorithm !== self::ALGORITHM_ML_DSA_65) {
            throw new UnsupportedAlgorithmError($algorithm);
        }
        return Pq::mlDsa65Sign($message, $privateKeyBytes);
    }

    /**
     * Verify a signature at `$now` (default: the current time). Throws
     * {@see VerificationFailedError} for a bad signature or key, and
     * {@see UnsupportedAlgorithmError} for a KEM id, an unknown id, or
     * Ed25519 after the classical sunset.
     */
    public static function verifyWithAlgorithm(string $algorithm, string $message, string $signature, string $publicKeyBytes, ?\DateTimeImmutable $now = null): void
    {
        if ($algorithm === self::ALGORITHM_ML_DSA_65) {
            if (!Pq::mlDsa65Verify($message, $signature, $publicKeyBytes)) {
                throw new VerificationFailedError();
            }
            return;
        }
        if ($algorithm === self::ALGORITHM_ED25519) {
            $now ??= new \DateTimeImmutable('now', new \DateTimeZone('UTC'));
            if (!self::classicalAcceptedAt($now)) {
                throw new UnsupportedAlgorithmError('ed25519 (classical sunset passed)');
            }
            if (!self::verifyEd25519($message, $signature, $publicKeyBytes)) {
                throw new VerificationFailedError();
            }
            return;
        }
        throw new UnsupportedAlgorithmError($algorithm);
    }

    /**
     * Parse a wire-format algorithm string before verifying — the entry
     * point for assertion/claim/revocation verification paths.
     */
    public static function resolveAndVerify(string $algorithm, string $message, string $signature, string $publicKeyBytes, ?\DateTimeImmutable $now = null): void
    {
        if (self::parseSigningAlgorithm($algorithm) === null) {
            throw new UnsupportedAlgorithmError($algorithm);
        }
        self::verifyWithAlgorithm($algorithm, $message, $signature, $publicKeyBytes, $now);
    }

    /** Ed25519 verify. Returns false for any bad input; never throws. */
    private static function verifyEd25519(string $message, string $signature, string $publicKey): bool
    {
        if (strlen($publicKey) !== 32 || strlen($signature) !== 64) {
            return false;
        }
        try {
            return sodium_crypto_sign_verify_detached($signature, $message, $publicKey);
        } catch (\SodiumException $e) {
            return false;
        }
    }

    /** The public key length of a key algorithm. */
    public static function publicKeyLength(string $algorithm): int
    {
        switch ($algorithm) {
            case self::ALGORITHM_ML_DSA_65:
                return Pq::ML_DSA_65_PUBLIC_KEY_LEN;
            case self::KEM_X_WING:
                return Pq::X_WING_PUBLIC_KEY_LEN;
            case self::ALGORITHM_ED25519:
            case 'x25519':
                return 32;
        }
        throw new UnsupportedAlgorithmError($algorithm);
    }

    // -------------------------------------------------------------------
    // KEM (X-Wing)
    // -------------------------------------------------------------------

    /** @return array{0: string, 1: string} [publicKey(1216), privateSeed(32)] */
    public static function generateKemKeypair(): array
    {
        return Pq::xWingGenerate();
    }

    /** The X-Wing public key of a KEM seed. */
    public static function kemPublicKey(string $kem, string $seed): string
    {
        if ($kem !== self::KEM_X_WING) {
            throw new UnsupportedAlgorithmError($kem);
        }
        return Pq::xWingPublicKey($seed);
    }

    /**
     * Encapsulate to `$recipientPublic`. `$randomness` (64 bytes) is for
     * deterministic tests only.
     *
     * @return array{0: string, 1: string} [kemCiphertext, sharedSecret(32)]
     */
    public static function kemEncapsulate(string $kem, string $recipientPublic, ?string $randomness = null): array
    {
        if ($kem !== self::KEM_X_WING) {
            throw new UnsupportedAlgorithmError($kem);
        }
        return Pq::xWingEncapsulate($recipientPublic, $randomness);
    }

    /**
     * Decapsulate. Returns `[sharedSecret(32), recipientPublicKey]`. Rejects
     * a KEM other than X-Wing, a ciphertext of the wrong length, and a
     * non-contributory X25519 part.
     *
     * @return array{0: string, 1: string}
     */
    public static function kemDecapsulate(string $kem, string $kemCiphertext, string $recipientPrivate): array
    {
        if ($kem !== self::KEM_X_WING) {
            throw new UnsupportedAlgorithmError($kem);
        }
        return Pq::xWingDecapsulate($kemCiphertext, $recipientPrivate);
    }

    /**
     * The KDF of the KEM boxes (`crypto::kem_box_kdf`):
     * `context = tag || suite_id || kem_id || kem_ciphertext || recipient_public`,
     * AEAD key = HKDF-SHA256(salt none, ikm = shared secret, info = context).
     *
     * @return array{0: string, 1: string} [aeadKey(32), context]
     */
    public static function kemBoxKdf(string $tag, string $suite, string $kem, string $kemCiphertext, string $recipientPublic, string $sharedSecret): array
    {
        $context = $tag . $suite . $kem . $kemCiphertext . $recipientPublic;
        return [self::hkdfSha256Expand($sharedSecret, $context, 32), $context];
    }

    // -------------------------------------------------------------------
    // HKDF-SHA256
    // -------------------------------------------------------------------

    /**
     * Full HKDF-SHA256 (extract-then-expand), salt absent. PHP's
     * `hash_hkdf()` treats an empty-string salt as a zero-filled block of
     * hash length per RFC 5869, exactly matching the Rust `hkdf` crate's
     * `Hkdf::new(None, ikm)` and Python's `cryptography` HKDF with
     * `salt=None` — so this reproduces
     * `liblinkkeys::crypto::kem_box_kdf`
     * byte-for-byte.
     */
    public static function hkdfSha256Expand(string $sharedSecret, string $info, int $length = 32): string
    {
        return hash_hkdf('sha256', $sharedSecret, $length, $info, '');
    }

    // -------------------------------------------------------------------
    // Fingerprint
    // -------------------------------------------------------------------

    /** `sha256(public_key_bytes)`, lowercase hex — the LinkKeys fingerprint format used everywhere. */
    public static function fingerprint(string $publicKeyBytes): string
    {
        return hash('sha256', $publicKeyBytes);
    }

    // -------------------------------------------------------------------
    // Signing key validity
    // -------------------------------------------------------------------

    public const KEY_VALID = 'valid';
    public const KEY_REVOKED = 'revoked';
    public const KEY_EXPIRED = 'expired';
    public const KEY_BAD_EXPIRY = 'bad_expiry';

    public static function signingKeyValidity(string $expiresAt, ?string $revokedAt, \DateTimeImmutable $now): string
    {
        if ($revokedAt !== null) {
            return self::KEY_REVOKED;
        }
        try {
            $expires = Time::parseRfc3339($expiresAt);
        } catch (\InvalidArgumentException $e) {
            return self::KEY_BAD_EXPIRY;
        }
        return $now > $expires ? self::KEY_EXPIRED : self::KEY_VALID;
    }

    // -------------------------------------------------------------------
    // AEAD dispatch
    // -------------------------------------------------------------------

    /** Encrypt under `suite`. Output is `ciphertext || 16-byte tag` (RustCrypto convention). */
    public static function aeadEncrypt(string $suite, string $key, string $nonce, string $aad, string $plaintext): string
    {
        self::requireLen($key, 32, 'AEAD key');
        self::requireLen($nonce, self::AEAD_NONCE_LENGTH, 'AEAD nonce');

        if ($suite === self::AEAD_SUITE_AES_256_GCM) {
            $tag = '';
            $ciphertext = openssl_encrypt(
                $plaintext,
                'aes-256-gcm',
                $key,
                OPENSSL_RAW_DATA,
                $nonce,
                $tag,
                $aad,
                self::AEAD_TAG_LENGTH
            );
            if ($ciphertext === false) {
                throw new EncryptionFailedError('AES-256-GCM encryption failed');
            }
            return $ciphertext . $tag;
        }
        if ($suite === self::AEAD_SUITE_CHACHA20_POLY1305) {
            return sodium_crypto_aead_chacha20poly1305_ietf_encrypt($plaintext, $aad, $nonce, $key);
        }
        throw new UnsupportedAlgorithmError($suite);
    }

    /** Decrypt `ciphertext || tag` under `suite`. Throws on any authentication failure. */
    public static function aeadDecrypt(string $suite, string $key, string $nonce, string $aad, string $ciphertextWithTag): string
    {
        self::requireLen($key, 32, 'AEAD key');
        self::requireLen($nonce, self::AEAD_NONCE_LENGTH, 'AEAD nonce');
        if (strlen($ciphertextWithTag) < self::AEAD_TAG_LENGTH) {
            throw new DecryptionFailedError('ciphertext shorter than the AEAD tag');
        }

        if ($suite === self::AEAD_SUITE_AES_256_GCM) {
            $tag = substr($ciphertextWithTag, -self::AEAD_TAG_LENGTH);
            $ciphertext = substr($ciphertextWithTag, 0, -self::AEAD_TAG_LENGTH);
            $plaintext = openssl_decrypt(
                $ciphertext,
                'aes-256-gcm',
                $key,
                OPENSSL_RAW_DATA,
                $nonce,
                $tag,
                $aad
            );
            if ($plaintext === false) {
                throw new DecryptionFailedError('AEAD authentication failed');
            }
            return $plaintext;
        }
        if ($suite === self::AEAD_SUITE_CHACHA20_POLY1305) {
            try {
                return sodium_crypto_aead_chacha20poly1305_ietf_decrypt($ciphertextWithTag, $aad, $nonce, $key);
            } catch (\SodiumException $e) {
                throw new DecryptionFailedError('AEAD authentication failed', 0, $e);
            }
        }
        throw new UnsupportedAlgorithmError($suite);
    }

    private static function requireLen(string $bytes, int $len, string $what): void
    {
        if (strlen($bytes) !== $len) {
            throw new InvalidKeyLengthError("{$what} must be {$len} bytes, got " . strlen($bytes));
        }
    }
}

class CryptoError extends \RuntimeException
{
}

final class SigningFailedError extends CryptoError
{
}

final class VerificationFailedError extends CryptoError
{
    public function __construct()
    {
        parent::__construct('signature verification failed');
    }
}

final class UnsupportedAlgorithmError extends CryptoError
{
    public string $algorithm;

    public function __construct(string $algorithm)
    {
        parent::__construct("unsupported algorithm: {$algorithm}");
        $this->algorithm = $algorithm;
    }
}

final class EncryptionFailedError extends CryptoError
{
}

final class DecryptionFailedError extends CryptoError
{
}

final class InvalidKeyLengthError extends CryptoError
{
}
