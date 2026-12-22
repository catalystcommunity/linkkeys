package community.catalyst.linkkeys.localrp;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.List;

import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithContext;
import org.bouncycastle.crypto.signers.MLDSASigner;
import org.junit.jupiter.api.Test;

import community.catalyst.linkkeys.localrp.crypto.Crypto;
import community.catalyst.linkkeys.localrp.crypto.CryptoException;
import community.catalyst.linkkeys.localrp.testutil.Fixtures;
import community.catalyst.linkkeys.localrp.testutil.MiniJson.JsonValue;

/**
 * Known answers from outside this repository: NIST ACVP ML-DSA-65 keyGen and
 * sigVer cases, and the X-Wing draft test vectors
 * ({@code crates/liblinkkeys/tests/data/pq_known_answers.json}). The X-Wing
 * cases prove the X-Wing construction of this SDK (ML-KEM-768 + X25519 +
 * SHA3-256) byte for byte.
 */
class PqKnownAnswersTest {

    @Test
    void mlDsa65KeyGenMatchesAcvp() {
        List<JsonValue> cases = Fixtures.loadPqKnownAnswers().get("ml_dsa_65_keygen").get("cases").asArray();
        assertFalse(cases.isEmpty());
        for (JsonValue c : cases) {
            assertArrayEquals(Fixtures.hex(c.get("pk").asString()), Crypto.mlDsa65PublicKey(Fixtures.hex(c.get("seed").asString())));
        }
    }

    /** ACVP sigVer cases carry a context string; the SDK always uses the empty one, so verify through BouncyCastle here. */
    @Test
    void mlDsa65SigVerMatchesAcvp() {
        List<JsonValue> cases = Fixtures.loadPqKnownAnswers().get("ml_dsa_65_sigver").get("cases").asArray();
        assertFalse(cases.isEmpty());
        for (JsonValue c : cases) {
            byte[] pk = Fixtures.hex(c.get("pk").asString());
            byte[] msg = Fixtures.hex(c.get("message").asString());
            byte[] ctx = Fixtures.hex(c.get("context").asString());
            byte[] sig = Fixtures.hex(c.get("signature").asString());
            MLDSASigner v = new MLDSASigner();
            v.init(false, new ParametersWithContext(new MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_65, pk), ctx));
            v.update(msg, 0, msg.length);
            boolean ok;
            try {
                ok = v.verifySignature(sig);
            } catch (RuntimeException e) {
                ok = false;
            }
            assertEquals(c.get("testPassed").asBoolean(), ok, "tcId " + c.get("tcId").asLong());
            if (ctx.length == 0) {
                assertEquals(c.get("testPassed").asBoolean(), Crypto.verifyMlDsa65(msg, sig, pk));
            }
        }
    }

    @Test
    void xWingMatchesTheDraftVectors() {
        List<JsonValue> cases = Fixtures.loadPqKnownAnswers().get("x_wing").get("cases").asArray();
        assertFalse(cases.isEmpty());
        for (JsonValue c : cases) {
            byte[] seed = Fixtures.hex(c.get("seed").asString());
            byte[] pk = Fixtures.hex(c.get("pk").asString());
            byte[] ct = Fixtures.hex(c.get("ct").asString());
            byte[] ss = Fixtures.hex(c.get("ss").asString());
            assertArrayEquals(pk, Crypto.xWingPublicKey(seed));
            Crypto.KemEncapsulation enc = Crypto.xWingEncapsulateWithRandomness(pk, Fixtures.hex(c.get("eseed").asString()));
            assertArrayEquals(ct, enc.ciphertext());
            assertArrayEquals(ss, enc.sharedSecret());
            assertArrayEquals(ss, Crypto.xWingDecapsulate(ct, seed));
        }
    }

    @Test
    void xWingRefusesANonContributoryX25519Part() {
        JsonValue c = Fixtures.loadPqKnownAnswers().get("x_wing").get("cases").asArray().get(0);
        byte[] ct = Fixtures.hex(c.get("ct").asString());
        // ct_X = the all-zero u-coordinate, a low-order point: the X25519 part is all zero.
        java.util.Arrays.fill(ct, Crypto.X_WING_CIPHERTEXT_LEN - 32, Crypto.X_WING_CIPHERTEXT_LEN, (byte) 0);
        assertThrows(CryptoException.class, () -> Crypto.xWingDecapsulate(ct, Fixtures.hex(c.get("seed").asString())));
        assertThrows(CryptoException.class, () -> Crypto.xWingDecapsulate(new byte[1119], Fixtures.hex(c.get("seed").asString())));
    }
}
