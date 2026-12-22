package community.catalyst.linkkeys.localrp.kt

import java.nio.file.Path
import java.time.Duration
import java.time.Instant
import community.catalyst.linkkeys.localrp.Identity as JIdentity
import community.catalyst.linkkeys.localrp.crypto.AeadSuite as JAeadSuite

/**
 * A local RP's full key material: an ML-DSA-65 signing keypair, a *separate*
 * X-Wing encryption keypair (never algebraically derived -- design doc, "Encryption
 * Key Is Separate, Not Derived"), the self-signed descriptor binding them, and
 * the identity fingerprint (`sha256(signing_public_key)`, hex). Each private
 * key is a 32-byte seed. The public keys are 1952 bytes (ML-DSA-65) and 1216
 * bytes (X-Wing).
 *
 * Construct one with [generateLocalRpIdentity]; reload one from storage with
 * [localRpIdentityFromBytes], or use [loadOrCreateIdentityFile]. There is no public constructor: this type's
 * invariant (the four key fields and [fingerprint] must all agree with the
 * embedded, signature-verified descriptor) is only established by those two
 * entry points.
 *
 * **Security note** (design doc, "Byte Storage Helpers"): [signingPrivateKey]
 * and [encryptionPrivateKey] do not directly identify a user, but they
 * control this app's entire local RP identity -- anyone holding them can sign
 * login requests and redeem claim tickets as this app. Persist the bytes from
 * [toBytes] with ordinary application-secret care (the same tier as a
 * database credential or API key), not merely as configuration.
 */
@ConsistentCopyVisibility
data class LocalRpIdentity internal constructor(
    val signingPrivateKey: ByteArray,
    val signingPublicKey: ByteArray,
    val encryptionPrivateKey: ByteArray,
    val encryptionPublicKey: ByteArray,
    val fingerprint: String,
    internal val javaMaterial: JIdentity.LocalRpKeyMaterial,
) {
    override fun equals(other: Any?): Boolean =
        other is LocalRpIdentity && fingerprint == other.fingerprint &&
            signingPrivateKey.contentEquals(other.signingPrivateKey) &&
            signingPublicKey.contentEquals(other.signingPublicKey) &&
            encryptionPrivateKey.contentEquals(other.encryptionPrivateKey) &&
            encryptionPublicKey.contentEquals(other.encryptionPublicKey)

    override fun hashCode(): Int =
        java.util.Objects.hash(
            fingerprint, signingPrivateKey.contentHashCode(), signingPublicKey.contentHashCode(),
            encryptionPrivateKey.contentHashCode(), encryptionPublicKey.contentHashCode(),
        )

    companion object {
        /** Default local RP key lifetime: 10 years (design doc: "Default lifetime: 10 years"). */
        val DEFAULT_LIFETIME: Duration = JIdentity.DEFAULT_LIFETIME
    }
}

private fun wrap(material: JIdentity.LocalRpKeyMaterial): LocalRpIdentity = LocalRpIdentity(
    material.signingPrivateKey(),
    material.signingPublicKey(),
    material.encryptionPrivateKey(),
    material.encryptionPublicKey(),
    material.fingerprint(),
    material,
)

/**
 * `generate_local_rp_identity(config) -> LocalRpKeyMaterial` (design doc,
 * "SDK API Shape"). Generates a fresh ML-DSA-65 signing keypair and a separate
 * X-Wing encryption keypair, builds and self-signs the descriptor binding
 * them.
 *
 * @param now the current time -- never read from the system clock internally;
 *   the caller supplies it, matching every other timestamp-consuming
 *   function in this package.
 * @param supportedSuites AEAD suites this app can decrypt callbacks with, in
 *   preference order. Defaults to every registry suite
 *   (`aes-256-gcm`, `chacha20-poly1305`).
 * @param lifetime key/descriptor lifetime from [now]. Defaults to
 *   [LocalRpIdentity.DEFAULT_LIFETIME].
 * @throws LocalRpException.InvalidInput if [appName] is blank or
 *   [supportedSuites] is empty.
 */
fun generateLocalRpIdentity(
    appName: String,
    now: Instant,
    localDomainHint: String? = null,
    supportedSuites: List<String> = JAeadSuite.allSupported(),
    lifetime: Duration = LocalRpIdentity.DEFAULT_LIFETIME,
): LocalRpIdentity {
    val config = JIdentity.GenerateLocalRpIdentityConfig(appName, now)
    config.localDomainHint = localDomainHint
    config.supportedSuites = supportedSuites
    config.lifetime = lifetime
    return wrap(runCatchingSdk { JIdentity.generateLocalRpIdentity(config) })
}

/** `local_rp_identity_to_bytes(identity) -> bytes` (design doc, "SDK API Shape" / "Byte Storage Helpers"). */
fun LocalRpIdentity.toBytes(): ByteArray = runCatchingSdk { JIdentity.localRpIdentityToBytes(javaMaterial) }

/**
 * `local_rp_identity_from_bytes(bytes) -> LocalRpIdentity` -- the inverse of
 * [LocalRpIdentity.toBytes]. Checks that the seeds give the public keys of the
 * embedded descriptor. Does no signature/expiry verification (that is
 * [checkExpirations]'s and the full `completeLocalLogin` verification chain's job).
 *
 * @throws LocalRpException.InvalidInput for malformed bytes, and for a
 *   classical identity of an older release (see [isClassicalIdentity] and
 *   [loadOrRekeyIdentity]).
 */
fun localRpIdentityFromBytes(bytes: ByteArray): LocalRpIdentity = wrap(runCatchingSdk { JIdentity.localRpIdentityFromBytes(bytes) })

/** `signing_key_to_bytes(key) -> bytes` (design doc, "Byte Storage Helpers"): the canonical 32-byte form, unchanged. */
fun signingKeyToBytes(key: ByteArray): ByteArray = JIdentity.signingKeyToBytes(key)

/** `signing_key_from_bytes(bytes) -> SigningKey` (a 32-byte ML-DSA-65 seed). @throws LocalRpException.InvalidInput if [bytes] is not 32 bytes. */
fun signingKeyFromBytes(bytes: ByteArray): ByteArray = runCatchingSdk { JIdentity.signingKeyFromBytes(bytes) }

/** `encryption_key_to_bytes(key) -> bytes` (design doc, "Byte Storage Helpers"): the canonical 32-byte form, unchanged. */
fun encryptionKeyToBytes(key: ByteArray): ByteArray = JIdentity.encryptionKeyToBytes(key)

/** `encryption_key_from_bytes(bytes) -> EncryptionKey` (a 32-byte X-Wing seed). @throws LocalRpException.InvalidInput if [bytes] is not 32 bytes. */
fun encryptionKeyFromBytes(bytes: ByteArray): ByteArray = runCatchingSdk { JIdentity.encryptionKeyFromBytes(bytes) }

/** `fingerprint_to_string(fingerprint) -> text` -- a pass-through, since the fingerprint IS a hex string already. */
fun fingerprintToString(fingerprint: String): String = JIdentity.fingerprintToString(fingerprint)

/**
 * `fingerprint_from_string(text) -> Fingerprint` -- parse/validate a
 * fingerprint string: exactly 64 lowercase-normalized hex characters (a
 * SHA-256 digest). @throws LocalRpException.InvalidInput otherwise.
 */
fun fingerprintFromString(s: String): String = runCatchingSdk { JIdentity.fingerprintFromString(s) }

// -----------------------------------------------------------------------
// Re-key on upgrade (docs/post-quantum-migration.md, D14)
// -----------------------------------------------------------------------

/**
 * The result of [loadOrRekeyIdentity] and [loadOrCreateIdentityFile].
 *
 * @property rekeyed `true` when the stored identity was classical and
 *   [identity] is a new one. The new identity has a new fingerprint: an
 *   administrator must approve it at each IDP again.
 * @property created `true` when there was no stored identity.
 * @property previousFingerprint the fingerprint of the replaced classical
 *   identity when [rekeyed], else `null`. You can revoke it at the IDP.
 */
data class LoadedIdentity(
    val identity: LocalRpIdentity,
    val rekeyed: Boolean,
    val created: Boolean,
    val previousFingerprint: String?,
)

private fun JIdentity.LoadedIdentity.toKotlin(): LoadedIdentity =
    LoadedIdentity(wrap(identity()), rekeyed(), created(), previousFingerprint())

private fun rekeyConfig(
    appName: String?,
    now: Instant,
    localDomainHint: String?,
    supportedSuites: List<String>?,
    lifetime: Duration?,
): JIdentity.GenerateLocalRpIdentityConfig {
    val config = JIdentity.GenerateLocalRpIdentityConfig(appName, now)
    config.localDomainHint = localDomainHint
    config.supportedSuites = supportedSuites
    config.lifetime = lifetime
    return config
}

/** `true` when [bytes] is a stored identity of an older, classical release (Ed25519 signing, X25519 encryption). */
fun isClassicalIdentity(bytes: ByteArray): Boolean = JIdentity.isClassicalIdentity(bytes)

/**
 * Load a stored identity. When it is classical, make a new PQ identity in
 * its place. Parameters that are `null` take their values from the old
 * descriptor ([appName], [localDomainHint], [supportedSuites]). This
 * function does no I/O: when [LoadedIdentity.rekeyed] is `true`, save the
 * new identity first, and only then remove the old bytes.
 *
 * @throws LocalRpException.InvalidInput for malformed bytes, or when no app
 *   name is in the parameters or the old descriptor.
 */
fun loadOrRekeyIdentity(
    stored: ByteArray,
    now: Instant,
    appName: String? = null,
    localDomainHint: String? = null,
    supportedSuites: List<String>? = null,
    lifetime: Duration? = null,
): LoadedIdentity = runCatchingSdk {
    JIdentity.loadOrRekeyIdentity(stored, rekeyConfig(appName, now, localDomainHint, supportedSuites, lifetime))
}.toKotlin()

/**
 * Load the identity in [path], or make one. With no file, it makes a new
 * identity and saves it ([appName] is then required). When the file holds a
 * classical identity, it makes a new PQ identity, writes it to a temporary
 * file in the same directory, flushes it to disk, and moves it over the old
 * file in one atomic step. Thus the old identity stays on disk until the new
 * one is saved. The file gets owner-only permissions where the file system
 * supports POSIX permissions.
 *
 * @throws LocalRpException.InvalidInput for an I/O failure, malformed bytes,
 *   or a missing app name.
 */
fun loadOrCreateIdentityFile(
    path: Path,
    now: Instant,
    appName: String? = null,
    localDomainHint: String? = null,
    supportedSuites: List<String>? = null,
    lifetime: Duration? = null,
): LoadedIdentity = runCatchingSdk {
    JIdentity.loadOrCreateIdentityFile(path, rekeyConfig(appName, now, localDomainHint, supportedSuites, lifetime))
}.toKotlin()
