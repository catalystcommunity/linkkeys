package community.catalyst.linkkeys.localrp.testutil;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.concurrent.atomic.AtomicInteger;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.tls.Certificate;
import org.bouncycastle.tls.CertificateEntry;
import org.bouncycastle.tls.DefaultTlsServer;
import org.bouncycastle.tls.NamedGroup;
import org.bouncycastle.tls.ProtocolVersion;
import org.bouncycastle.tls.SignatureAndHashAlgorithm;
import org.bouncycastle.tls.SignatureScheme;
import org.bouncycastle.tls.TlsCredentials;
import org.bouncycastle.tls.TlsServerProtocol;
import org.bouncycastle.tls.crypto.TlsCertificate;
import org.bouncycastle.tls.crypto.TlsCryptoParameters;
import org.bouncycastle.tls.crypto.impl.jcajce.JcaDefaultTlsCredentialedSigner;
import org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsCrypto;
import org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsCryptoProvider;

import community.catalyst.linkkeys.localrp.crypto.Crypto;
import community.catalyst.linkkeys.localrp.rpc.ChannelBinding;
import community.catalyst.linkkeys.localrp.rpc.RpcEnvelope;
import community.catalyst.linkkeys.localrp.wire.Codec;
import community.catalyst.linkkeys.localrp.wire.Types.ChannelBindRequest;
import community.catalyst.linkkeys.localrp.wire.Types.ChannelBindResponse;
import community.catalyst.linkkeys.localrp.wire.Types.ChannelBindingProof;

/**
 * A fake LinkKeys IDP for flow tests: a real loopback TCP + TLS 1.3 +
 * channel binding + CSIL-RPC server, on the BouncyCastle TLS API. The TLS
 * certificate is a throwaway self-signed P-256 certificate made in memory for
 * each server, like the real server's. After the handshake the server answers {@code Handshake/bind}
 * with a proof by {@code domainSeed} (an ML-DSA-65 seed) over the session's
 * TLS exporter, and then answers one request per connection with
 * {@code dispatch}. {@link BindMode} makes a bad proof for negative tests.
 */
public final class FakeIdp {
    private FakeIdp() {}

    @FunctionalInterface
    public interface Dispatch {
        RpcEnvelope.Response apply(String service, String op, byte[] payload);
    }

    /** How the fake server answers the bind frame. */
    public enum BindMode {
        /** A correct proof over this session's exporter. */
        GOOD,
        /** A proof over another exporter value: a relayed session. */
        WRONG_EXPORTER,
        /** A proof with role {@code client}. */
        WRONG_ROLE,
        /** A correct proof, by the pinned key, that names another domain. */
        WRONG_DOMAIN,
        /** A proof that also confirms a client domain the client never proved. */
        UNEXPECTED_CLIENT_DOMAIN,
        /** A non-zero RPC status for the bind frame. */
        ERROR_STATUS,
    }

    /** A running fake server: its address, and how many non-bind requests it received. */
    public record Server(String addr, AtomicInteger requestsReceived) {}

    private static final JcaTlsCrypto CRYPTO =
            new JcaTlsCryptoProvider().setProvider(new BouncyCastleProvider()).create(new SecureRandom());

    /** A throwaway self-signed P-256 certificate and its key, like the real server makes. */
    private record ServerCredential(KeyPair pair, byte[] certDer) {}

    private static ServerCredential throwawayCertificate() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
        kpg.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair pair = kpg.generateKeyPair();
        Instant now = Instant.now();
        X500Name name = new X500Name("CN=throwaway");
        byte[] der = new JcaX509v3CertificateBuilder(
                        name,
                        BigInteger.valueOf(now.toEpochMilli()),
                        Date.from(now.minus(Duration.ofMinutes(5))),
                        Date.from(now.plus(Duration.ofDays(1))),
                        name,
                        pair.getPublic())
                .build(new JcaContentSignerBuilder("SHA256withECDSA").build(pair.getPrivate()))
                .getEncoded();
        return new ServerCredential(pair, der);
    }

    /** TLS 1.3 server side: the throwaway certificate, and the exporter read at handshake end. */
    private static final class FakeTlsServer extends DefaultTlsServer {
        private final ServerCredential credential;
        private final int onlyCipherSuite;
        byte[] exporter;

        FakeTlsServer(ServerCredential credential, int onlyCipherSuite) {
            super(CRYPTO);
            this.credential = credential;
            this.onlyCipherSuite = onlyCipherSuite;
        }

        /** {@link #ANY_SUITE}: the BouncyCastle default; otherwise this one suite only (like a strict rustls). */
        @Override
        protected int[] getSupportedCipherSuites() {
            return onlyCipherSuite == ANY_SUITE ? super.getSupportedCipherSuites() : new int[] {onlyCipherSuite};
        }

        @Override
        protected ProtocolVersion[] getSupportedVersions() {
            return ProtocolVersion.TLSv13.only();
        }

        /** Like the real server: the hybrid PQ group, then x25519. */
        @Override
        public int[] getSupportedGroups() {
            return new int[] {NamedGroup.X25519MLKEM768, NamedGroup.x25519};
        }

        /** TLS 1.3: DefaultTlsServer picks credentials only for TLS 1.2, so pick them here. */
        @Override
        public TlsCredentials getCredentials() throws IOException {
            TlsCertificate cert = CRYPTO.createCertificate(credential.certDer());
            Certificate chain = new Certificate(
                    new byte[0], // a server Certificate message has an empty request context
                    new CertificateEntry[] {new CertificateEntry(cert, null)});
            SignatureAndHashAlgorithm alg =
                    SignatureScheme.getSignatureAndHashAlgorithm(SignatureScheme.ecdsa_secp256r1_sha256);
            return new JcaDefaultTlsCredentialedSigner(
                    new TlsCryptoParameters(context), CRYPTO, credential.pair().getPrivate(), chain, alg);
        }

        @Override
        public void notifyHandshakeComplete() throws IOException {
            super.notifyHandshakeComplete();
            exporter = context.exportKeyingMaterial(ChannelBinding.EXPORTER_LABEL, null, ChannelBinding.EXPORTER_LEN);
        }
    }

    /** No cipher suite limit. */
    public static final int ANY_SUITE = -1;

    /** Start a server for {@code connections} connections that proves {@code domain} with {@code domainSeed}. */
    public static Server start(
            String domain, byte[] domainSeed, int connections, BindMode mode, Dispatch dispatch) throws Exception {
        return start(domain, domainSeed, connections, mode, ANY_SUITE, dispatch);
    }

    /** Like {@link #start(String, byte[], int, BindMode, Dispatch)}, with the server limited to one TLS 1.3 suite. */
    public static Server start(
            String domain, byte[] domainSeed, int connections, BindMode mode, int onlyCipherSuite, Dispatch dispatch)
            throws Exception {
        ServerSocket serverSocket = new ServerSocket(0, 50, InetAddress.getByName("127.0.0.1"));
        ServerCredential credential = throwawayCertificate();
        AtomicInteger requests = new AtomicInteger();
        byte[] publicKey = Crypto.mlDsa65PublicKey(domainSeed);
        Thread thread = new Thread(
                () -> {
                    for (int i = 0; i < connections; i++) {
                        try (Socket socket = serverSocket.accept()) {
                            serve(socket, credential, onlyCipherSuite, domain, domainSeed, publicKey, mode, dispatch, requests);
                        } catch (IOException | RuntimeException e) {
                            // A refused binding closes the connection before a request.
                        }
                    }
                    try {
                        serverSocket.close();
                    } catch (IOException ignored) {
                        // best-effort cleanup only
                    }
                },
                "fake-idp");
        thread.setDaemon(true);
        thread.start();
        return new Server("127.0.0.1:" + serverSocket.getLocalPort(), requests);
    }

    private static void serve(
            Socket socket,
            ServerCredential credential,
            int onlyCipherSuite,
            String domain,
            byte[] domainSeed,
            byte[] publicKey,
            BindMode mode,
            Dispatch dispatch,
            AtomicInteger requests)
            throws IOException {
        FakeTlsServer tlsServer = new FakeTlsServer(credential, onlyCipherSuite);
        TlsServerProtocol protocol = new TlsServerProtocol(socket.getInputStream(), socket.getOutputStream());
        protocol.accept(tlsServer);
        byte[] exporter = tlsServer.exporter;
        InputStream in = protocol.getInputStream();
        OutputStream out = protocol.getOutputStream();

        RpcEnvelope.Request bind = RpcEnvelope.decodeRequest(readFrame(in));
        if (!ChannelBinding.BIND_SERVICE.equals(bind.service()) || !ChannelBinding.BIND_OP.equals(bind.op())) {
            sendFrame(out, RpcEnvelope.Response.transportError(
                            RpcEnvelope.Status.UNAUTHENTICATED, "the first frame must be Handshake/bind")
                    .encode());
            return;
        }
        ChannelBindRequest bindRequest = Codec.decodeChannelBindRequest(bind.payload());
        if (bindRequest.clientProof() != null) {
            throw new IllegalStateException("an SDK must not send a client proof");
        }
        if (mode == BindMode.ERROR_STATUS) {
            sendFrame(out, RpcEnvelope.Response.transportError(RpcEnvelope.Status.INTERNAL, "bind failed").encode());
            return;
        }
        String role = mode == BindMode.WRONG_ROLE ? ChannelBinding.ROLE_CLIENT : ChannelBinding.ROLE_SERVER;
        byte[] signedExporter = exporter.clone();
        if (mode == BindMode.WRONG_EXPORTER) {
            signedExporter[0] ^= 0x01;
        }
        String provedDomain = mode == BindMode.WRONG_DOMAIN ? "other.example" : domain;
        byte[] signature =
                Crypto.signMlDsa65(ChannelBinding.bindingPayload(provedDomain, role, signedExporter), domainSeed);
        ChannelBindResponse response = new ChannelBindResponse(
                new ChannelBindingProof(provedDomain, role, Crypto.ML_DSA_65, publicKey, signature),
                mode == BindMode.UNEXPECTED_CLIENT_DOMAIN ? "client.example" : null);
        sendFrame(out, RpcEnvelope.Response.ok("ChannelBindResponse", Codec.encodeChannelBindResponse(response)).encode());

        byte[] reqBytes = readFrame(in);
        requests.incrementAndGet();
        RpcEnvelope.Response resp;
        try {
            RpcEnvelope.Request req = RpcEnvelope.decodeRequest(reqBytes);
            resp = dispatch.apply(req.service(), req.op(), req.payload());
        } catch (RuntimeException e) {
            resp = RpcEnvelope.Response.transportError(
                    RpcEnvelope.Status.MALFORMED_ENVELOPE, String.valueOf(e.getMessage()));
        }
        sendFrame(out, resp.encode());
    }

    private static void sendFrame(OutputStream out, byte[] data) throws IOException {
        int len = data.length;
        out.write(new byte[] {(byte) (len >>> 24), (byte) (len >>> 16), (byte) (len >>> 8), (byte) len});
        out.write(data);
        out.flush();
    }

    private static byte[] readFrame(InputStream in) throws IOException {
        byte[] lenBuf = in.readNBytes(4);
        if (lenBuf.length < 4) {
            throw new IOException("connection closed before length prefix arrived");
        }
        int len = ((lenBuf[0] & 0xff) << 24) | ((lenBuf[1] & 0xff) << 16) | ((lenBuf[2] & 0xff) << 8) | (lenBuf[3] & 0xff);
        byte[] body = in.readNBytes(len);
        if (body.length < len) {
            throw new IOException("connection closed before frame body arrived");
        }
        return body;
    }
}
