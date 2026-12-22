<?php

declare(strict_types=1);

namespace LinkKeys\LocalRp;

use Csilgen\Generated\SignedLocalRpDescriptor;

/**
 * `generateLocalRpIdentity` and the raw-byte storage helpers (design doc:
 * "SDK API Shape", "Byte Storage Helpers").
 *
 * A local RP identity is exactly one ML-DSA-65 signing keypair, one X-Wing
 * encryption keypair, and a self-signed `SignedLocalRpDescriptor` binding
 * them together. Each private key is a 32-byte seed. There is no continuity
 * story across rotation — generating a new identity means a new
 * fingerprint, full stop.
 *
 * Re-key on upgrade (docs/post-quantum-migration.md, D14): an identity
 * bundle from an SDK before the post-quantum release holds Ed25519 + X25519
 * keys. {@see self::loadLocalRpIdentity} makes a new identity for it. The
 * app saves the new bundle, and only then deletes the old one.
 *
 * Security note (design doc, "Byte Storage Helpers"): the private key
 * fields in {@see LocalRpKeyMaterial} do not directly identify a user, but
 * they control this app's entire local RP identity — anyone holding them
 * can sign login requests and redeem claim tickets as this app. Store them
 * with ordinary application-secret care (the same care as a database
 * credential or API key), not merely as configuration.
 */
final class Identity
{
    /** Default local RP key lifetime: 10 years. Rotation is a deliberate operator event. */
    public const DEFAULT_LIFETIME_DAYS = 3650;

    /**
     * `generateLocalRpIdentity(config) -> LocalRpKeyMaterial` (design doc,
     * "SDK API Shape"). Generates a fresh ML-DSA-65 signing keypair and a
     * *separate* X-Wing encryption keypair (never algebraically derived),
     * builds and self-signs the descriptor binding them, and returns
     * everything the app needs to persist.
     */
    public static function generateLocalRpIdentity(GenerateLocalRpIdentityConfig $config): LocalRpKeyMaterial
    {
        if (trim($config->appName) === '') {
            throw new \InvalidArgumentException('app_name must not be empty');
        }

        [$signingPublicKey, $signingPrivateKey] = Crypto::generateSigningKeypair();
        [$encryptionPublicKey, $encryptionPrivateKey] = Crypto::generateKemKeypair();

        $suites = $config->supportedSuites ?? Crypto::allSupportedAeadSuites();
        if (empty($suites)) {
            throw new \InvalidArgumentException('supported_suites must not be empty');
        }

        $lifetimeDays = $config->lifetimeDays ?? self::DEFAULT_LIFETIME_DAYS;
        $createdAt = Time::toRfc3339($config->now);
        $expiresAt = Time::toRfc3339($config->now->add(new \DateInterval("P{$lifetimeDays}D")));

        $descriptor = LocalRp::buildLocalRpDescriptor(
            $config->appName,
            $config->localDomainHint,
            $signingPublicKey,
            $encryptionPublicKey,
            $suites,
            $createdAt,
            $expiresAt
        );
        $fingerprint = $descriptor->fingerprint;
        $signedDescriptor = LocalRp::signLocalRpDescriptor($descriptor, $signingPrivateKey);

        return new LocalRpKeyMaterial(
            $signingPrivateKey,
            $signingPublicKey,
            $encryptionPrivateKey,
            $encryptionPublicKey,
            $signedDescriptor,
            $fingerprint
        );
    }

    /**
     * `checkExpirations(identity, now) -> ExpirationStatus` (design doc,
     * "SDK API Shape" / "Expiration Helper"). Thin wrapper over
     * {@see LocalRp::checkExpirations}, taking the identity's descriptor
     * `expires_at` directly. The SDK reports facts; the app decides whether
     * to warn admins, warn users, block login, renew, or ignore.
     */
    public static function checkExpirations(LocalRpKeyMaterial $identity, \DateTimeImmutable $now): ExpirationStatus
    {
        $descriptor = Wire::decodeLocalRpDescriptor($identity->descriptor->descriptor);
        return LocalRp::checkExpirations($descriptor->expiresAt, $now);
    }

    // -------------------------------------------------------------------
    // Byte storage helpers (design doc: "Byte Storage Helpers")
    // -------------------------------------------------------------------

    public static function signingKeyToBytes(string $key): string
    {
        return $key;
    }

    public static function signingKeyFromBytes(string $bytes): string
    {
        if (strlen($bytes) !== 32) {
            throw new \InvalidArgumentException('signing key must be 32 bytes, got ' . strlen($bytes));
        }
        return $bytes;
    }

    public static function encryptionKeyToBytes(string $key): string
    {
        return $key;
    }

    public static function encryptionKeyFromBytes(string $bytes): string
    {
        if (strlen($bytes) !== 32) {
            throw new \InvalidArgumentException('encryption key must be 32 bytes, got ' . strlen($bytes));
        }
        return $bytes;
    }

    /** Pass-through: in this SDK the fingerprint IS a hex string, the canonical form. */
    public static function fingerprintToString(string $fingerprint): string
    {
        return $fingerprint;
    }

    /** Parse/validate a fingerprint string: exactly 64 lowercase-normalized hex characters. */
    public static function fingerprintFromString(string $s): string
    {
        if (!Dns::isValidFingerprint($s)) {
            throw new \InvalidArgumentException("not a valid fingerprint (want 64 hex chars): {$s}");
        }
        return strtolower($s);
    }

    /**
     * Magic prefix for the identity-bundle byte format below. This is an
     * SDK-local storage convenience, NOT a protocol wire format. `LKI2`
     * holds ML-DSA-65 + X-Wing seeds.
     */
    private const IDENTITY_BUNDLE_MAGIC = 'LKI2';

    /**
     * The magic of a bundle from an SDK before the post-quantum release:
     * Ed25519 + X25519 seeds, same layout. {@see self::loadLocalRpIdentity}
     * re-keys it.
     */
    private const CLASSICAL_IDENTITY_BUNDLE_MAGIC = 'LKI1';

    private const BUNDLE_HEADER_LEN = 4 + 32 + 32 + 4;

    /**
     * `localRpIdentityToBytes(identity) -> bytes` (design doc, "Byte
     * Storage Helpers": "identity bundle"). Packs both private keys and the
     * signed descriptor into one opaque blob an app can store as a single
     * secret/config value. Layout: `MAGIC(4) || signing_private_key(32) ||
     * encryption_private_key(32) || descriptor_len(4, BE) || descriptor_cbor`.
     */
    public static function localRpIdentityToBytes(LocalRpKeyMaterial $identity): string
    {
        $descriptorBytes = Wire::encodeSignedLocalRpDescriptor($identity->descriptor);
        return self::IDENTITY_BUNDLE_MAGIC
            . $identity->signingPrivateKey
            . $identity->encryptionPrivateKey
            . pack('N', strlen($descriptorBytes))
            . $descriptorBytes;
    }

    /**
     * `localRpIdentityFromBytes(bytes) -> LocalRpKeyMaterial` — the inverse
     * of {@see self::localRpIdentityToBytes}. Public keys and the
     * fingerprint come from the embedded descriptor. The function checks
     * that the descriptor names ML-DSA-65 and X-Wing and that both public
     * keys come from the stored seeds, so a damaged or mixed-up bundle fails
     * here and not at first use. It does no signature or expiry check.
     *
     * A classical bundle throws {@see ClassicalIdentityError}. Use
     * {@see self::loadLocalRpIdentity} to re-key it.
     */
    public static function localRpIdentityFromBytes(string $bytes): LocalRpKeyMaterial
    {
        if (strlen($bytes) < self::BUNDLE_HEADER_LEN) {
            throw new \InvalidArgumentException('identity bundle too short');
        }
        $magic = substr($bytes, 0, 4);
        if ($magic === self::CLASSICAL_IDENTITY_BUNDLE_MAGIC) {
            throw new ClassicalIdentityError();
        }
        if ($magic !== self::IDENTITY_BUNDLE_MAGIC) {
            throw new \InvalidArgumentException('identity bundle has an unrecognized magic prefix');
        }
        $signingPrivateKey = substr($bytes, 4, 32);
        $encryptionPrivateKey = substr($bytes, 36, 32);
        $descriptorLen = unpack('N', substr($bytes, 68, 4))[1];
        if (strlen($bytes) < self::BUNDLE_HEADER_LEN + $descriptorLen) {
            throw new \InvalidArgumentException('identity bundle descriptor length exceeds available bytes');
        }
        $descriptorBytes = substr($bytes, self::BUNDLE_HEADER_LEN, $descriptorLen);

        $signedDescriptor = Wire::decodeSignedLocalRpDescriptor($descriptorBytes);
        $descriptor = Wire::decodeLocalRpDescriptor($signedDescriptor->descriptor);

        if ($descriptor->signingAlgorithm !== LocalRp::LOCAL_RP_SIGNING_ALGORITHM
            || $descriptor->encryptionAlgorithm !== Crypto::CURRENT_KEM_ALGORITHM) {
            throw new ClassicalIdentityError();
        }
        $signingPublicKey = Crypto::signingPublicKey(LocalRp::LOCAL_RP_SIGNING_ALGORITHM, $signingPrivateKey);
        $encryptionPublicKey = Crypto::kemPublicKey(Crypto::CURRENT_KEM_ALGORITHM, $encryptionPrivateKey);
        if ($signingPublicKey !== $descriptor->signingPublicKey || $encryptionPublicKey !== $descriptor->encryptionPublicKey) {
            throw new \InvalidArgumentException('identity bundle private keys do not match its descriptor');
        }

        return new LocalRpKeyMaterial(
            $signingPrivateKey,
            $signingPublicKey,
            $encryptionPrivateKey,
            $encryptionPublicKey,
            $signedDescriptor,
            $descriptor->fingerprint
        );
    }

    /**
     * Load a stored identity bundle, and re-key it when it is classical
     * (docs/post-quantum-migration.md, D14). Call it at each start of the
     * app.
     *
     * - A post-quantum bundle loads as {@see self::localRpIdentityFromBytes}
     *   loads it. `$config` is not used.
     * - A classical bundle (Ed25519 + X25519, from an older SDK) is not
     *   changed. The function makes a new ML-DSA-65 + X-Wing identity from
     *   `$config` and returns it with the old fingerprint. The app saves the
     *   new bundle first, then deletes the old one. On the next login the
     *   IDP shows the new descriptor, and the operator approves it again.
     * - Any other bad bundle is an error. The function never replaces a
     *   bundle that it cannot read: that can be damage, not an old format.
     */
    public static function loadLocalRpIdentity(string $bytes, GenerateLocalRpIdentityConfig $config): LoadedLocalRpIdentity
    {
        try {
            return new LoadedLocalRpIdentity(self::localRpIdentityFromBytes($bytes), null);
        } catch (ClassicalIdentityError $e) {
            return new LoadedLocalRpIdentity(self::generateLocalRpIdentity($config), self::classicalBundleFingerprint($bytes));
        }
    }

    /** The fingerprint of a classical bundle's Ed25519 signing key, or null. */
    private static function classicalBundleFingerprint(string $bytes): ?string
    {
        if (strlen($bytes) < 36 || substr($bytes, 0, 4) !== self::CLASSICAL_IDENTITY_BUNDLE_MAGIC) {
            return null;
        }
        return Crypto::fingerprint(Crypto::signingPublicKey(Crypto::ALGORITHM_ED25519, substr($bytes, 4, 32)));
    }
}

/** What {@see Identity::loadLocalRpIdentity} returns. */
final class LoadedLocalRpIdentity
{
    /** The identity to use. */
    public LocalRpKeyMaterial $identity;
    /**
     * Not null when the stored bundle was classical and the call made a new
     * identity: the fingerprint of the old identity, so the operator can
     * revoke it at the IDP. When not null, save `identity` first
     * ({@see Identity::localRpIdentityToBytes}), then delete the old bundle.
     */
    public ?string $replacedFingerprint;

    public function __construct(LocalRpKeyMaterial $identity, ?string $replacedFingerprint)
    {
        $this->identity = $identity;
        $this->replacedFingerprint = $replacedFingerprint;
    }
}

/** The stored identity has classical keys (Ed25519 or X25519). Make a new identity. */
final class ClassicalIdentityError extends \RuntimeException
{
    public function __construct()
    {
        parent::__construct('stored local RP identity has classical keys; make a new identity');
    }
}

/** Input to {@see Identity::generateLocalRpIdentity}. Big-config, single struct. */
final class GenerateLocalRpIdentityConfig
{
    public string $appName;
    public ?string $localDomainHint;
    /** @var string[]|null */
    public ?array $supportedSuites;
    public ?int $lifetimeDays;
    public \DateTimeImmutable $now;

    /** @param string[]|null $supportedSuites */
    public function __construct(
        string $appName,
        \DateTimeImmutable $now,
        ?string $localDomainHint = null,
        ?array $supportedSuites = null,
        ?int $lifetimeDays = null
    ) {
        $this->appName = $appName;
        $this->now = $now;
        $this->localDomainHint = $localDomainHint;
        $this->supportedSuites = $supportedSuites;
        $this->lifetimeDays = $lifetimeDays;
    }
}

/**
 * A local RP's full key material: signing keypair, encryption keypair, the
 * self-signed descriptor binding them, and the identity fingerprint.
 *
 * Private key fields are raw 32-byte seeds — see {@see Identity}'s class
 * docs before persisting them.
 */
final class LocalRpKeyMaterial
{
    public string $signingPrivateKey;
    public string $signingPublicKey;
    public string $encryptionPrivateKey;
    public string $encryptionPublicKey;
    public SignedLocalRpDescriptor $descriptor;
    /** `sha256(signing_public_key)` hex — the canonical identity anchor. */
    public string $fingerprint;

    public function __construct(
        string $signingPrivateKey,
        string $signingPublicKey,
        string $encryptionPrivateKey,
        string $encryptionPublicKey,
        SignedLocalRpDescriptor $descriptor,
        string $fingerprint
    ) {
        $this->signingPrivateKey = $signingPrivateKey;
        $this->signingPublicKey = $signingPublicKey;
        $this->encryptionPrivateKey = $encryptionPrivateKey;
        $this->encryptionPublicKey = $encryptionPublicKey;
        $this->descriptor = $descriptor;
        $this->fingerprint = $fingerprint;
    }
}
