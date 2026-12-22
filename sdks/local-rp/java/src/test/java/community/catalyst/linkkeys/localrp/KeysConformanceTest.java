package community.catalyst.linkkeys.localrp;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;

import org.junit.jupiter.api.Test;

import community.catalyst.linkkeys.localrp.crypto.Crypto;
import community.catalyst.linkkeys.localrp.testutil.Fixtures;
import community.catalyst.linkkeys.localrp.testutil.MiniJson.JsonValue;

/** Conformance vectors: {@code keys.json}. */
class KeysConformanceTest {

    @Test
    void fingerprintsRoundTripThroughSdkFingerprintHelpers() {
        JsonValue d = Fixtures.load("keys.json");

        for (JsonValue node : new JsonValue[] {d.get("local_rp").get("signing"), d.get("domain_signing_key")}) {
            byte[] seed = Fixtures.hex(node.get("seed_hex").asString());
            byte[] expectedPublic = Fixtures.hex(node.get("public_key_hex").asString());
            String expectedFp = node.get("fingerprint_hex").asString();

            // The seed derives the published ML-DSA-65 public key, and a
            // signature by the seed verifies against it.
            assertEquals("ml_dsa_65", node.get("algorithm").asString());
            assertArrayEquals(expectedPublic, Crypto.mlDsa65PublicKey(seed));
            byte[] message = "conformance-check".getBytes(StandardCharsets.UTF_8);
            assertTrue(Crypto.verifyMlDsa65(message, Crypto.signMlDsa65(message, seed), expectedPublic));
            assertTrue(Crypto.verifyMlDsa65(message, Crypto.signMlDsa65Deterministic(message, seed), expectedPublic));

            String computed = Crypto.fingerprint(expectedPublic);
            assertEquals(expectedFp, computed);

            // Round-trip through the SDK's own fingerprint string helpers.
            String s = Identity.fingerprintToString(computed);
            assertEquals(expectedFp, Identity.fingerprintFromString(s));

            assertEquals(32, seed.length);
        }

        // fingerprintFromString must reject non-fingerprint strings even
        // when they happen to be valid hex of the wrong length.
        assertThrows(SdkException.class, () -> Identity.fingerprintFromString("deadbeef"));
    }

    @Test
    void xWingPublicKeysDeriveFromSeeds() {
        JsonValue d = Fixtures.load("keys.json");
        for (JsonValue node : new JsonValue[] {d.get("local_rp").get("encryption"), d.get("domain_encryption_recipient")}) {
            byte[] priv = Fixtures.hex(node.get("private_key_hex").asString());
            byte[] expectedPublic = Fixtures.hex(node.get("public_key_hex").asString());
            assertEquals("x_wing", node.get("algorithm").asString());
            assertEquals(Crypto.X_WING_PUBLIC_KEY_LEN, expectedPublic.length);
            assertArrayEquals(expectedPublic, Crypto.xWingPublicKey(priv));
        }
    }
}
