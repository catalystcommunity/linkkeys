package community.catalyst.linkkeys.localrp.kt

import java.time.Duration
import java.time.Instant
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.io.TempDir
import java.nio.file.Files
import java.nio.file.Path
import community.catalyst.linkkeys.localrp.crypto.Crypto as JCrypto
import community.catalyst.linkkeys.localrp.kt.protocol.Crypto
import community.catalyst.linkkeys.localrp.wire.Cbor as JCbor
import community.catalyst.linkkeys.localrp.wire.Codec as JCodec

/** Unit tests for [generateLocalRpIdentity] and the byte-storage helpers (mirrors the Java/Rust/Go SDKs' own identity module tests). */
class IdentityTest {

    private fun material(): LocalRpIdentity = generateLocalRpIdentity(appName = "Test App", now = Instant.now())

    @Test
    fun generateIdentityDefaultsBothSuitesAndTenYearLifetime() {
        val identity = material()
        assertEquals(64, identity.fingerprint.length)
        assertEquals(Crypto.fingerprint(identity.signingPublicKey), identity.fingerprint)
        assertEquals(Duration.ofDays(3650), LocalRpIdentity.DEFAULT_LIFETIME)
    }

    @Test
    fun generateIdentityRejectsEmptyAppName() {
        assertThrows(LocalRpException.InvalidInput::class.java) { generateLocalRpIdentity(appName = "", now = Instant.now()) }
    }

    @Test
    fun generateIdentityRejectsEmptySuiteList() {
        assertThrows(LocalRpException.InvalidInput::class.java) {
            generateLocalRpIdentity(appName = "Test App", now = Instant.now(), supportedSuites = emptyList())
        }
    }

    @Test
    fun signingAndEncryptionKeyByteRoundTrips() {
        val key = ByteArray(32) { 7 }
        assertArrayEquals(key, signingKeyFromBytes(signingKeyToBytes(key)))
        assertArrayEquals(key, encryptionKeyFromBytes(encryptionKeyToBytes(key)))
        assertThrows(LocalRpException.InvalidInput::class.java) { signingKeyFromBytes(ByteArray(31)) }
        assertThrows(LocalRpException.InvalidInput::class.java) { encryptionKeyFromBytes(ByteArray(33)) }
    }

    @Test
    fun fingerprintStringRoundTripValidatesHex() {
        val identity = material()
        val s = fingerprintToString(identity.fingerprint)
        assertEquals(identity.fingerprint, fingerprintFromString(s))
        assertThrows(LocalRpException.InvalidInput::class.java) { fingerprintFromString("not-hex") }
        assertThrows(LocalRpException.InvalidInput::class.java) { fingerprintFromString("a".repeat(63)) }
    }

    @Test
    fun identityBundleByteRoundTrip() {
        val identity = material()
        val bytes = identity.toBytes()
        val roundTripped = localRpIdentityFromBytes(bytes)

        assertArrayEquals(identity.signingPrivateKey, roundTripped.signingPrivateKey)
        assertArrayEquals(identity.signingPublicKey, roundTripped.signingPublicKey)
        assertArrayEquals(identity.encryptionPrivateKey, roundTripped.encryptionPrivateKey)
        assertArrayEquals(identity.encryptionPublicKey, roundTripped.encryptionPublicKey)
        assertEquals(identity.fingerprint, roundTripped.fingerprint)
        assertEquals(identity, roundTripped)
    }

    @Test
    fun identityBundleRejectsBadMagicAndTruncation() {
        val identity = material()
        val bytes = identity.toBytes()
        val badMagic = bytes.clone()
        badMagic[0] = (badMagic[0].toInt() xor 0xff).toByte()
        assertThrows(LocalRpException.InvalidInput::class.java) { localRpIdentityFromBytes(badMagic) }

        val truncated = bytes.copyOfRange(0, 10)
        assertThrows(LocalRpException.InvalidInput::class.java) { localRpIdentityFromBytes(truncated) }
    }

    @Test
    fun checkExpirationsWrapsThresholds() {
        val identity = generateLocalRpIdentity(appName = "Test App", now = Instant.now(), lifetime = Duration.ofDays(100))

        val status = checkExpirations(identity, Instant.now())
        assertEquals(ExpirationLevel.NOTICE, status.level)

        val farFuture = Instant.now().plus(Duration.ofDays(200))
        val expired = checkExpirations(identity, farFuture)
        assertEquals(ExpirationLevel.EXPIRED, expired.level)
    }

    // -----------------------------------------------------------------
    // Re-key on upgrade
    // -----------------------------------------------------------------

    private val oldFp = "ab".repeat(32)

    /** A stored identity of an older release, in the classical LKI1 layout. */
    private fun classicalBundle(): ByteArray {
        val signing = JCrypto.generateEd25519KeyPair()
        val encryption = JCrypto.generateX25519KeyPair()
        val descriptor = JCbor.encode(
            JCbor.vmap(
                listOf(
                    JCbor.entry("app_name", JCbor.vtext("Old App")),
                    JCbor.entry("local_domain_hint", JCbor.vtext("old.example")),
                    JCbor.entry("signing_public_key", JCbor.vbytes(signing.publicKey())),
                    JCbor.entry("encryption_public_key", JCbor.vbytes(encryption.publicKey())),
                    JCbor.entry("fingerprint", JCbor.vtext(oldFp)),
                    JCbor.entry("supported_suites", JCbor.varray(listOf(JCbor.AEAD_SUITE.encode("chacha20-poly1305")))),
                ),
            ),
        )
        val signed = JCbor.encode(
            JCbor.vmap(
                listOf(
                    JCbor.entry("descriptor", JCbor.vbytes(descriptor)),
                    JCbor.entry("signature", JCbor.vbytes(JCrypto.signEd25519(descriptor, signing.privateKeySeed()))),
                ),
            ),
        )
        val buf = java.nio.ByteBuffer.allocate(72 + signed.size)
        buf.put("LKI1".toByteArray(Charsets.US_ASCII)).put(signing.privateKeySeed()).put(encryption.privateKey()).putInt(signed.size).put(signed)
        return buf.array()
    }

    @Test
    fun classicalIdentityIsRekeyedWithTheOldMetadata() {
        val old = classicalBundle()
        assertTrue(isClassicalIdentity(old))
        assertThrows(LocalRpException.InvalidInput::class.java) { localRpIdentityFromBytes(old) }

        val loaded = loadOrRekeyIdentity(old, Instant.now())
        assertTrue(loaded.rekeyed)
        assertFalse(loaded.created)
        assertEquals(oldFp, loaded.previousFingerprint)
        assertEquals(1952, loaded.identity.signingPublicKey.size)
        assertEquals(1216, loaded.identity.encryptionPublicKey.size)
        val d = JCodec.decodeLocalRpDescriptor(loaded.identity.javaMaterial.descriptor().descriptor())
        assertEquals("Old App", d.appName())
        assertEquals("old.example", d.localDomainHint())
        assertEquals(listOf("chacha20-poly1305"), d.supportedSuites())
        assertEquals(Crypto.ML_DSA_65, d.signingAlgorithm())
        assertEquals(Crypto.X_WING, d.encryptionAlgorithm())
    }

    @Test
    fun pqIdentityLoadsUnchanged() {
        val identity = material()
        val loaded = loadOrRekeyIdentity(identity.toBytes(), Instant.now())
        assertFalse(loaded.rekeyed)
        assertNull(loaded.previousFingerprint)
        assertEquals(identity, loaded.identity)
    }

    @Test
    fun identityFileIsCreatedThenRekeyedInPlace(@TempDir dir: Path) {
        val file = dir.resolve("identity.bin")
        val created = loadOrCreateIdentityFile(file, Instant.now(), appName = "App")
        assertTrue(created.created)
        assertEquals(created.identity, localRpIdentityFromBytes(Files.readAllBytes(file)))

        Files.write(file, classicalBundle())
        val rekeyed = loadOrCreateIdentityFile(file, Instant.now())
        assertTrue(rekeyed.rekeyed)
        assertEquals(rekeyed.identity, localRpIdentityFromBytes(Files.readAllBytes(file)))
        Files.list(dir).use { assertEquals(listOf(file), it.toList()) }

        val again = loadOrCreateIdentityFile(file, Instant.now())
        assertFalse(again.rekeyed || again.created)
        assertEquals(rekeyed.identity, again.identity)
    }

    @Test
    fun missingAppNameOnFirstStartIsInvalidInput(@TempDir dir: Path) {
        val file = dir.resolve("identity.bin")
        assertThrows(LocalRpException.InvalidInput::class.java) { loadOrCreateIdentityFile(file, Instant.now()) }
        assertFalse(Files.exists(file))
    }
}
