package community.catalyst.linkkeys.localrp.kt

import java.nio.charset.StandardCharsets
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import community.catalyst.linkkeys.localrp.kt.protocol.ChannelBindResponse
import community.catalyst.linkkeys.localrp.kt.protocol.ChannelBinding
import community.catalyst.linkkeys.localrp.kt.protocol.Crypto
import community.catalyst.linkkeys.localrp.kt.testutil.Fixtures

/** Conformance vectors: `channel_binding.json`, every positive and negative case, through this package's [ChannelBinding]. */
class ChannelBindingConformanceTest {
    private val v = Fixtures.load("channel_binding.json")
    private val domain = v.get("domain").asString()
    private val exporter = Fixtures.hex(v.get("exporter_hex").asString())
    private val fp = v.get("server_fingerprint").asString()
    private fun response(): ChannelBindResponse = ChannelBinding.decodeBindResponse(Fixtures.hex(v.get("bind_response_cbor_hex").asString()))

    @Test
    fun constantsAndRequestMatchTheVectors() {
        assertEquals(v.get("tag").asString(), ChannelBinding.TAG)
        assertEquals(
            v.get("exporter_label").asArray().map { it.asLong().toInt() },
            ChannelBinding.EXPORTER_LABEL.toByteArray(StandardCharsets.US_ASCII).map { it.toInt() and 0xff },
        )
        assertTrue(v.get("exporter_context").isNull())
        assertEquals(v.get("exporter_len").asLong().toInt(), ChannelBinding.EXPORTER_LEN)
        assertArrayEquals(Fixtures.hex(v.get("bind_request_cbor_hex").asString()), ChannelBinding.encodeBindRequest())
    }

    @Test
    fun responseRoundTripsAndPayloadsAreByteExact() {
        val r = response()
        assertArrayEquals(Fixtures.hex(v.get("bind_response_cbor_hex").asString()), ChannelBinding.encodeBindResponse(r))
        assertEquals(domain, r.serverProof.domain)
        assertEquals(ChannelBinding.ROLE_SERVER, r.serverProof.role)
        assertEquals(Crypto.ML_DSA_65, r.serverProof.algorithm)
        assertEquals(fp, Crypto.fingerprint(r.serverProof.publicKey))
        assertNull(r.clientDomain)
        assertArrayEquals(Fixtures.hex(v.get("server_payload_hex").asString()), ChannelBinding.bindingPayload(domain, ChannelBinding.ROLE_SERVER, exporter))
        assertArrayEquals(Fixtures.hex(v.get("client_payload_hex").asString()), ChannelBinding.bindingPayload(domain, ChannelBinding.ROLE_CLIENT, exporter))
        assertFalse(Crypto.verifyMlDsa65(Fixtures.hex(v.get("client_payload_hex").asString()), r.serverProof.signature, r.serverProof.publicKey))
    }

    @Test
    fun goodProofVerifies() {
        assertEquals(domain, ChannelBinding.verifyServerProof(response(), exporter, domain, listOf("0".repeat(64), fp)))
    }

    private fun assertRefused(r: ChannelBindResponse, exp: ByteArray = exporter, dom: String = domain, fps: List<String> = listOf(fp)) {
        val e = assertThrows(LocalRpException.Network::class.java) { ChannelBinding.verifyServerProof(r, exp, dom, fps) }
        assertEquals(NetworkErrorKind.CHANNEL_BINDING, e.kind)
    }

    @Test
    fun negativeCasesAreRefused() {
        val r = response()
        assertRefused(r, exp = Fixtures.hex(v.get("negative").get("other_exporter_hex").asString()))
        assertRefused(r.copy(serverProof = r.serverProof.copy(role = ChannelBinding.ROLE_CLIENT)))
        assertRefused(r, fps = listOf("0".repeat(64)))
        assertRefused(r, dom = "other.example")
        assertRefused(r.copy(clientDomain = "client.example"))
        for (alg in listOf("x_wing", "x25519", "ed25519")) {
            assertRefused(r.copy(serverProof = r.serverProof.copy(algorithm = alg)))
        }
    }

    @Test
    fun ed25519VerifiesOnlyBeforeTheClassicalSunset() {
        val classical = community.catalyst.linkkeys.localrp.crypto.Crypto.generateEd25519KeyPair()
        val msg = byteArrayOf(1, 2, 3)
        val sig = community.catalyst.linkkeys.localrp.crypto.Crypto.signEd25519(msg, classical.privateKeySeed())
        assertTrue(Crypto.verifySignatureAt("ed25519", msg, sig, classical.publicKey(), Crypto.CLASSICAL_SUNSET.minusSeconds(1)))
        assertFalse(Crypto.verifySignatureAt("ed25519", msg, sig, classical.publicKey(), Crypto.CLASSICAL_SUNSET))
        assertFalse(Crypto.verifySignatureAt("x_wing", msg, sig, classical.publicKey(), Crypto.CLASSICAL_SUNSET.minusSeconds(1)))
    }
}
