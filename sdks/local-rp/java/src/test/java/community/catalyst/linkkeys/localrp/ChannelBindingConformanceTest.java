package community.catalyst.linkkeys.localrp;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.List;

import org.bouncycastle.tls.CipherSuite;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import community.catalyst.linkkeys.localrp.crypto.Crypto;
import community.catalyst.linkkeys.localrp.crypto.Hex;
import community.catalyst.linkkeys.localrp.rpc.ChannelBinding;
import community.catalyst.linkkeys.localrp.rpc.RpcEnvelope;
import community.catalyst.linkkeys.localrp.testutil.FakeIdp;
import community.catalyst.linkkeys.localrp.testutil.Fixtures;
import community.catalyst.linkkeys.localrp.testutil.MiniJson.JsonValue;
import community.catalyst.linkkeys.localrp.wire.Codec;
import community.catalyst.linkkeys.localrp.wire.Types.ChannelBindRequest;
import community.catalyst.linkkeys.localrp.wire.Types.ChannelBindResponse;
import community.catalyst.linkkeys.localrp.wire.Types.ChannelBindingProof;

/** {@code conformance/channel_binding.json}: every positive and negative case. */
class ChannelBindingConformanceTest {
    private static final JsonValue V = Fixtures.load("channel_binding.json");
    private static final String DOMAIN = V.get("domain").asString();
    private static final byte[] EXPORTER = Fixtures.hex(V.get("exporter_hex").asString());
    private static final String FP = V.get("server_fingerprint").asString();

    private static ChannelBindResponse vectorResponse() {
        return Codec.decodeChannelBindResponse(Fixtures.hex(V.get("bind_response_cbor_hex").asString()));
    }

    @Test
    void constantsMatchTheVectors() {
        assertEquals(V.get("tag").asString(), ChannelBinding.TAG);
        byte[] label = ChannelBinding.EXPORTER_LABEL.getBytes(StandardCharsets.US_ASCII);
        List<JsonValue> expected = V.get("exporter_label").asArray();
        assertEquals(expected.size(), label.length);
        for (int i = 0; i < label.length; i++) {
            assertEquals(expected.get(i).asLong(), label[i] & 0xff);
        }
        assertTrue(V.get("exporter_context").isNull());
        assertEquals(V.get("exporter_len").asLong(), ChannelBinding.EXPORTER_LEN);
        assertEquals(V.get("roles").get("server").asLong(), Codec.CHANNEL_BINDING_ROLE.number(ChannelBinding.ROLE_SERVER));
        assertEquals(V.get("roles").get("client").asLong(), Codec.CHANNEL_BINDING_ROLE.number(ChannelBinding.ROLE_CLIENT));
    }

    @Test
    void bindRequestIsAnEmptyMap() {
        assertEquals(V.get("bind_request_cbor_hex").asString(), Hex.encode(Codec.encodeChannelBindRequest(new ChannelBindRequest(null))));
        assertNull(Codec.decodeChannelBindRequest(Fixtures.hex(V.get("bind_request_cbor_hex").asString())).clientProof());
    }

    @Test
    void bindResponseRoundTripsAndCarriesTheVectorProof() {
        ChannelBindResponse response = vectorResponse();
        assertEquals(V.get("bind_response_cbor_hex").asString(), Hex.encode(Codec.encodeChannelBindResponse(response)));
        ChannelBindingProof proof = response.serverProof();
        assertEquals(DOMAIN, proof.domain());
        assertEquals(ChannelBinding.ROLE_SERVER, proof.role());
        assertEquals(Crypto.ML_DSA_65, proof.algorithm());
        assertEquals(V.get("server_public_key_hex").asString(), Hex.encode(proof.publicKey()));
        assertEquals(V.get("server_signature_hex").asString(), Hex.encode(proof.signature()));
        assertEquals(FP, Crypto.fingerprint(proof.publicKey()));
        assertNull(response.clientDomain());
    }

    @Test
    void payloadsAreByteExact() {
        assertEquals(V.get("server_payload_hex").asString(), Hex.encode(ChannelBinding.bindingPayload(DOMAIN, ChannelBinding.ROLE_SERVER, EXPORTER)));
        assertEquals(V.get("client_payload_hex").asString(), Hex.encode(ChannelBinding.bindingPayload(DOMAIN, ChannelBinding.ROLE_CLIENT, EXPORTER)));
    }

    @Test
    void goodProofVerifies() {
        assertTrue(Crypto.verifyMlDsa65(
                Fixtures.hex(V.get("server_payload_hex").asString()),
                Fixtures.hex(V.get("server_signature_hex").asString()),
                Fixtures.hex(V.get("server_public_key_hex").asString())));
        assertEquals(DOMAIN, ChannelBinding.verifyServerProof(vectorResponse(), EXPORTER, DOMAIN, List.of("0".repeat(64), FP)));
        // Fingerprints in DNS compare without regard to case.
        assertEquals(DOMAIN, ChannelBinding.verifyServerProof(vectorResponse(), EXPORTER, DOMAIN.toUpperCase(), List.of(FP.toUpperCase())));
    }

    private static void assertRefused(ChannelBindResponse response, byte[] exporter, String domain, List<String> fps) {
        SdkException e = assertThrows(SdkException.class, () -> ChannelBinding.verifyServerProof(response, exporter, domain, fps));
        assertEquals(SdkException.Kind.CHANNEL_BINDING, e.kind());
    }

    @Test
    void relayedSessionIsRefused() {
        assertRefused(vectorResponse(), Fixtures.hex(V.get("negative").get("other_exporter_hex").asString()), DOMAIN, List.of(FP));
    }

    @Test
    void wrongRoleIsRefused() {
        ChannelBindingProof p = vectorResponse().serverProof();
        // The client payload does not carry the server signature.
        assertTrue(!Crypto.verifyMlDsa65(
                Fixtures.hex(V.get("client_payload_hex").asString()), p.signature(), p.publicKey()));
        ChannelBindResponse asClient = new ChannelBindResponse(
                new ChannelBindingProof(p.domain(), ChannelBinding.ROLE_CLIENT, p.algorithm(), p.publicKey(), p.signature()), null);
        assertRefused(asClient, EXPORTER, DOMAIN, List.of(FP));
    }

    @Test
    void fingerprintNotPinnedIsRefused() {
        assertRefused(vectorResponse(), EXPORTER, DOMAIN, List.of("0".repeat(64)));
    }

    @Test
    void anotherDomainIsRefused() {
        assertRefused(vectorResponse(), EXPORTER, "other.example", List.of(FP));
    }

    @Test
    void confirmedClientDomainIsRefused() {
        ChannelBindResponse r = new ChannelBindResponse(vectorResponse().serverProof(), "client.example");
        assertRefused(r, EXPORTER, DOMAIN, List.of(FP));
    }

    @Test
    void classicalOrKemAlgorithmIsRefused() {
        ChannelBindingProof p = vectorResponse().serverProof();
        for (String alg : List.of("x_wing", "x25519", "ed25519")) {
            ChannelBindResponse r = new ChannelBindResponse(
                    new ChannelBindingProof(p.domain(), p.role(), alg, p.publicKey(), p.signature()), null);
            assertRefused(r, EXPORTER, DOMAIN, List.of(FP));
        }
    }

    /**
     * A live session: TLS 1.3 settles on the hybrid group and the bind
     * verifies, with each TLS 1.3 suite as the only suite of the server.
     */
    @ParameterizedTest
    @ValueSource(ints = {
        FakeIdp.ANY_SUITE,
        CipherSuite.TLS_AES_128_GCM_SHA256,
        CipherSuite.TLS_AES_256_GCM_SHA384,
        CipherSuite.TLS_CHACHA20_POLY1305_SHA256,
    })
    void liveSessionUsesTheHybridGroupAndBinds(int onlySuite) throws Exception {
        Crypto.MlDsa65KeyPair key = Crypto.generateMlDsa65KeyPair();
        FakeIdp.Server server = FakeIdp.start("idp.example", key.privateKeySeed(), 1, FakeIdp.BindMode.GOOD, onlySuite,
                (service, op, payload) -> RpcEnvelope.Response.ok("X", new byte[0]));
        String[] hp = server.addr().split(":");
        Socket raw = new Socket();
        raw.connect(new InetSocketAddress(hp[0], Integer.parseInt(hp[1])), 5000);
        try (ChannelBinding.BoundChannel channel = ChannelBinding.openBound(
                raw, "idp.example", "idp.example", List.of(Crypto.fingerprint(key.publicKey())))) {
            assertEquals("X25519MLKEM768", channel.negotiatedGroup());
            assertEquals("idp.example", channel.serverDomain());
        }
    }
}
