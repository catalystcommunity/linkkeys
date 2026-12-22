package community.catalyst.linkkeys.localrp.kt

import java.nio.charset.StandardCharsets
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import community.catalyst.linkkeys.localrp.kt.protocol.Crypto
import community.catalyst.linkkeys.localrp.kt.testutil.Fixtures

/** Conformance vectors: `keys.json`, exercised through this package's own [Crypto] and [LocalRpIdentity] fingerprint helpers. */
class KeysConformanceTest {

    @Test
    fun fingerprintsRoundTripThroughSdkFingerprintHelpers() {
        val d = Fixtures.load("keys.json")

        for (node in listOf(d.get("local_rp").get("signing"), d.get("domain_signing_key"))) {
            val seed = Fixtures.hex(node.get("seed_hex").asString())
            val expectedPublic = Fixtures.hex(node.get("public_key_hex").asString())
            val expectedFp = node.get("fingerprint_hex").asString()

            // The seed derives the published ML-DSA-65 public key, and a
            // signature by the seed verifies against it.
            assertEquals(Crypto.ML_DSA_65, node.get("algorithm").asString())
            assertArrayEquals(expectedPublic, Crypto.mlDsa65PublicKey(seed))
            val message = "conformance-check".toByteArray(StandardCharsets.UTF_8)
            assertTrue(Crypto.verifyMlDsa65(message, Crypto.signMlDsa65(message, seed), expectedPublic))
            assertTrue(Crypto.verifyMlDsa65(message, Crypto.signMlDsa65Deterministic(message, seed), expectedPublic))

            val computed = Crypto.fingerprint(expectedPublic)
            assertEquals(expectedFp, computed)

            // Round-trip through the SDK's own fingerprint string helpers.
            val s = fingerprintToString(computed)
            assertEquals(expectedFp, fingerprintFromString(s))

            assertEquals(32, seed.size)
        }

        // fingerprintFromString must reject non-fingerprint strings even
        // when they happen to be valid hex of the wrong length.
        assertThrows(LocalRpException.InvalidInput::class.java) { fingerprintFromString("deadbeef") }
    }

    @Test
    fun xWingPublicKeysDeriveFromSeeds() {
        val d = Fixtures.load("keys.json")
        for (node in listOf(d.get("local_rp").get("encryption"), d.get("domain_encryption_recipient"))) {
            val priv = Fixtures.hex(node.get("private_key_hex").asString())
            val expectedPublic = Fixtures.hex(node.get("public_key_hex").asString())
            assertEquals(Crypto.X_WING, node.get("algorithm").asString())
            assertEquals(1216, expectedPublic.size)
            assertArrayEquals(expectedPublic, Crypto.xWingPublicKey(priv))
        }
    }
}
