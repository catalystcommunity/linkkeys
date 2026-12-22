package community.catalyst.linkkeys.localrp.rpc;

import java.io.Closeable;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.List;
import java.util.Locale;
import java.util.Vector;

import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.tls.AlertDescription;
import org.bouncycastle.tls.CipherSuite;
import org.bouncycastle.tls.DefaultTlsClient;
import org.bouncycastle.tls.NameType;
import org.bouncycastle.tls.NamedGroup;
import org.bouncycastle.tls.ProtocolVersion;
import org.bouncycastle.tls.ServerName;
import org.bouncycastle.tls.ServerOnlyTlsAuthentication;
import org.bouncycastle.tls.TlsAuthentication;
import org.bouncycastle.tls.TlsClientProtocol;
import org.bouncycastle.tls.TlsFatalAlert;
import org.bouncycastle.tls.TlsServerCertificate;
import org.bouncycastle.tls.TlsUtils;
import org.bouncycastle.tls.crypto.TlsCrypto;
import org.bouncycastle.tls.crypto.impl.jcajce.JcaTlsCryptoProvider;

import community.catalyst.linkkeys.localrp.SdkException;
import community.catalyst.linkkeys.localrp.crypto.Crypto;
import community.catalyst.linkkeys.localrp.wire.Cbor;
import community.catalyst.linkkeys.localrp.wire.Codec;
import community.catalyst.linkkeys.localrp.wire.Types.ChannelBindRequest;
import community.catalyst.linkkeys.localrp.wire.Types.ChannelBindResponse;
import community.catalyst.linkkeys.localrp.wire.Types.ChannelBindingProof;

/**
 * TCP channel binding (docs/post-quantum-migration.md &sect;2.1; spec
 * {@code trust-and-anchors.md} &sect;5). Mirrors
 * {@code crates/linkkeys-rpc-client/src/binding.rs} and
 * {@code crates/liblinkkeys/src/channel_binding.rs}.
 *
 * <p>Steps on each new connection:
 *
 * <ol>
 *   <li>TLS 1.3 handshake. The client offers {@code X25519MLKEM768} first,
 *       then {@code x25519}. The server certificate is a throwaway
 *       self-signed certificate: this class accepts any certificate. The TLS
 *       engine still verifies the handshake signature with the certificate
 *       key, so the handshake itself stays intact.
 *   <li>Both sides read 32 bytes of TLS exporter output: label
 *       {@code EXPORTER-linkkeys-binding}, no context (RFC 8446 &sect;7.5).
 *   <li>The first frame is {@code Handshake/bind} with
 *       {@code ChannelBindRequest{client_proof: absent}}: an SDK speaks for
 *       no domain.
 *   <li>The client verifies the server proof: role {@code server}, a public
 *       key whose fingerprint is in the domain's DNS {@code fp=} set, a
 *       signing algorithm, and a signature over
 *       {@code CBOR(["linkkeys-tls-binding-v1alpha", domain, 1, bstr(exporter)])}.
 *       {@code client_domain} must be absent.
 *   <li>Only then does the client send requests on the same stream.
 * </ol>
 *
 * <p>A man in the middle has two TLS sessions with two different exporter
 * values, so it cannot relay a proof from the real server. The trust anchor
 * is the DNS-pinned signing key, not the certificate.
 *
 * <p>Why the BouncyCastle TLS API ({@code bctls}): the JDK 17 JSSE has no
 * exporter API and no {@code X25519MLKEM768} group, and the BouncyCastle JSSE
 * layer exposes the exporter only on JDK 25+. The low-level
 * {@link TlsClientProtocol} has both on JDK 17. This class makes its own
 * provider instance and does not install it in the JVM-wide provider list.
 */
public final class ChannelBinding {
    private ChannelBinding() {}

    /** Domain-separation tag of a channel binding signature. */
    public static final String TAG = "linkkeys-tls-binding-v1alpha";
    /** TLS exporter label (RFC 8446 &sect;7.5). No context. */
    public static final String EXPORTER_LABEL = "EXPORTER-linkkeys-binding";
    /** Bytes of exporter output that a proof covers. */
    public static final int EXPORTER_LEN = 32;
    /** Service and operation of the bind frame. */
    public static final String BIND_SERVICE = "Handshake";
    public static final String BIND_OP = "bind";
    /** Role labels ({@code ChannelBindingRole}). */
    public static final String ROLE_SERVER = "server";
    public static final String ROLE_CLIENT = "client";

    /** Key exchange groups the client offers, in preference order. */
    static final int[] NAMED_GROUPS = {NamedGroup.X25519MLKEM768, NamedGroup.x25519};

    /** TLS 1.3 cipher suites the client offers, in preference order. */
    static final int[] CIPHER_SUITES = {
        CipherSuite.TLS_AES_128_GCM_SHA256, CipherSuite.TLS_AES_256_GCM_SHA384, CipherSuite.TLS_CHACHA20_POLY1305_SHA256,
    };

    /** BouncyCastle crypto for TLS, from a private provider instance (never installed JVM-wide). */
    private static final JcaTlsCryptoProvider CRYPTO_PROVIDER =
            new JcaTlsCryptoProvider().setProvider(new BouncyCastleProvider());
    private static final SecureRandom RANDOM = new SecureRandom();

    /**
     * The canonical bytes a binding signature covers: the deterministic CBOR
     * array {@code [tag, domain, role number, bstr(exporter)]}.
     */
    public static byte[] bindingPayload(String domain, String role, byte[] exporter) {
        if (exporter.length != EXPORTER_LEN) {
            throw new IllegalArgumentException("exporter must be " + EXPORTER_LEN + " bytes");
        }
        return Cbor.encode(Cbor.tuple(
                Cbor.vtext(TAG),
                Cbor.vtext(domain),
                Cbor.vint(Codec.CHANNEL_BINDING_ROLE.number(role)),
                Cbor.vbytes(exporter)));
    }

    /**
     * Verify the server proof of a bind reply over this session's
     * {@code exporter}. The proof must name {@code expectedDomain} (case is
     * ignored), the domain the client dialed. {@code pinnedFingerprints} is
     * the DNS {@code fp=} set of that domain. The fingerprint is recomputed
     * from the proof's public key. Returns the domain the server proved.
     *
     * @throws SdkException (kind {@link SdkException.Kind#CHANNEL_BINDING}) on
     *     any failure
     */
    public static String verifyServerProof(
            ChannelBindResponse response, byte[] exporter, String expectedDomain, List<String> pinnedFingerprints) {
        ChannelBindingProof proof = response.serverProof();
        if (!ROLE_SERVER.equals(proof.role())) {
            throw bindingError("server proof has the wrong role: " + proof.role());
        }
        if (!proof.domain().equalsIgnoreCase(expectedDomain)) {
            throw bindingError("server proof names domain " + proof.domain() + ", not " + expectedDomain);
        }
        String fingerprint = Crypto.fingerprint(proof.publicKey());
        boolean pinned = pinnedFingerprints.stream().anyMatch(p -> p.toLowerCase(Locale.ROOT).equals(fingerprint));
        if (!pinned) {
            throw bindingError("server proof key " + fingerprint + " is not in the DNS fp= set of the domain");
        }
        if (!Crypto.isSigningAlgorithm(proof.algorithm())) {
            throw bindingError("server proof algorithm " + proof.algorithm() + " cannot sign");
        }
        byte[] payload = bindingPayload(proof.domain(), proof.role(), exporter);
        if (!Crypto.verifySignature(proof.algorithm(), payload, proof.signature(), proof.publicKey())) {
            throw bindingError("server proof signature does not verify over this TLS session");
        }
        if (response.clientDomain() != null) {
            throw bindingError("the server confirmed client domain " + response.clientDomain()
                    + " that this client did not prove");
        }
        return proof.domain();
    }

    /**
     * Do the TLS 1.3 handshake on {@code raw}, read the exporter, send the
     * bind frame, and verify the server proof. Returns the bound channel,
     * ready for requests. On any failure it closes the socket and throws; it
     * sends no request.
     */
    public static BoundChannel openBound(
            Socket raw, String hostname, String expectedDomain, List<String> pinnedFingerprints) {
        if (pinnedFingerprints.isEmpty()) {
            closeQuietly(raw);
            throw bindingError("no pinned fingerprints for the server");
        }
        BoundChannel channel = handshake(raw, hostname);
        try {
            byte[] bindPayload = Codec.encodeChannelBindRequest(new ChannelBindRequest(null));
            StreamFraming.sendFrame(
                    channel.output(), new RpcEnvelope.Request(BIND_SERVICE, BIND_OP, bindPayload).encode());
            RpcEnvelope.Response reply = RpcEnvelope.decodeResponse(StreamFraming.readFrame(channel.input()));
            if (!reply.isOk()) {
                throw bindingError("bind refused (status " + reply.status() + "): "
                        + (reply.error() == null ? "no message" : reply.error()));
            }
            ChannelBindResponse response;
            try {
                response = Codec.decodeChannelBindResponse(reply.payload());
            } catch (RuntimeException e) {
                throw new SdkException(SdkException.Kind.CHANNEL_BINDING, "malformed bind reply: " + e.getMessage(), e);
            }
            channel.bound(verifyServerProof(response, channel.exporter(), expectedDomain, pinnedFingerprints));
            return channel;
        } catch (RuntimeException e) {
            channel.close();
            throw e;
        }
    }

    /**
     * The TLS 1.3 handshake over {@code raw}, and the exporter of the session.
     * Any certificate is accepted; see the class docs.
     */
    static BoundChannel handshake(Socket raw, String hostname) {
        try {
            LinkKeysTlsClient client = new LinkKeysTlsClient(CRYPTO_PROVIDER.create(RANDOM), hostname);
            TlsClientProtocol protocol = new TlsClientProtocol(raw.getInputStream(), raw.getOutputStream());
            protocol.connect(client);
            byte[] exporter = client.exporter();
            return new BoundChannel(raw, protocol, exporter, client.negotiatedGroup());
        } catch (IOException | RuntimeException e) {
            closeQuietly(raw);
            if (e instanceof SdkException sdk) {
                throw sdk;
            }
            throw new SdkException(SdkException.Kind.TLS, "TLS handshake failed: " + e.getMessage(), e);
        }
    }

    /** The BouncyCastle TLS 1.3 client: hybrid PQ group first, any certificate, the exporter. */
    @SuppressWarnings({"rawtypes", "unchecked"}) // the BouncyCastle TLS API uses raw Vectors
    private static final class LinkKeysTlsClient extends DefaultTlsClient {
        private final String hostname;

        LinkKeysTlsClient(TlsCrypto crypto, String hostname) {
            super(crypto);
            this.hostname = hostname;
        }

        @Override
        protected ProtocolVersion[] getSupportedVersions() {
            return ProtocolVersion.TLSv13.only();
        }

        /**
         * All three TLS 1.3 suites. The BouncyCastle default has no
         * TLS_AES_256_GCM_SHA384, and a server that allows only that suite
         * (rustls can) would then fail the handshake.
         */
        @Override
        protected int[] getSupportedCipherSuites() {
            return TlsUtils.getSupportedCipherSuites(getCrypto(), CIPHER_SUITES);
        }

        @Override
        protected Vector getSupportedGroups(Vector namedGroupRoles) {
            Vector<Integer> groups = new Vector<>();
            TlsUtils.addIfSupported(groups, getCrypto(), NAMED_GROUPS);
            return groups;
        }

        @Override
        protected Vector getSNIServerNames() {
            if (isIpLiteral(hostname)) {
                return null;
            }
            Vector<ServerName> names = new Vector<>();
            names.add(new ServerName(NameType.host_name, hostname.getBytes(StandardCharsets.US_ASCII)));
            return names;
        }

        /**
         * Accepts any server certificate. Safe here only because the server
         * must then prove its domain with a DNS-pinned key over this
         * session's exporter, before any request is sent
         * ({@link #openBound}). The TLS engine still checks the
         * CertificateVerify signature with the certificate key.
         */
        @Override
        public TlsAuthentication getAuthentication() {
            return new ServerOnlyTlsAuthentication() {
                @Override
                public void notifyServerCertificate(TlsServerCertificate serverCertificate) throws IOException {
                    if (serverCertificate == null || serverCertificate.getCertificate().isEmpty()) {
                        throw new TlsFatalAlert(AlertDescription.bad_certificate);
                    }
                }
            };
        }

        private byte[] exporter;
        private String negotiatedGroup;

        /**
         * Reads the exporter: label {@link #EXPORTER_LABEL}, no context, 32
         * bytes. BouncyCastle allows the export only from this callback.
         */
        @Override
        public void notifyHandshakeComplete() throws IOException {
            super.notifyHandshakeComplete();
            if (!TlsUtils.isTLSv13(context)) {
                throw new TlsFatalAlert(AlertDescription.protocol_version);
            }
            // null context: RFC 8446 "no context", as every implementation of this protocol passes.
            exporter = context.exportKeyingMaterial(EXPORTER_LABEL, null, EXPORTER_LEN);
            negotiatedGroup = NamedGroup.getName(context.getSecurityParametersConnection().getNegotiatedGroup());
        }

        byte[] exporter() {
            if (exporter == null || exporter.length != EXPORTER_LEN) {
                throw new SdkException(SdkException.Kind.TLS, "TLS exporter gave no value");
            }
            return exporter;
        }

        String negotiatedGroup() {
            return negotiatedGroup;
        }
    }

    /**
     * A TLS 1.3 connection to a LinkKeys server. After {@link #openBound}
     * returns it, the server has proved {@link #serverDomain()} with a
     * DNS-pinned key over this session.
     */
    public static final class BoundChannel implements Closeable {
        private final Socket raw;
        private final TlsClientProtocol protocol;
        private final byte[] exporter;
        private final String negotiatedGroup;
        private String serverDomain;

        BoundChannel(Socket raw, TlsClientProtocol protocol, byte[] exporter, String negotiatedGroup) {
            this.raw = raw;
            this.protocol = protocol;
            this.exporter = exporter;
            this.negotiatedGroup = negotiatedGroup;
        }

        void bound(String domain) {
            this.serverDomain = domain;
        }

        byte[] exporter() {
            return exporter.clone();
        }

        public InputStream input() {
            return protocol.getInputStream();
        }

        public OutputStream output() {
            return protocol.getOutputStream();
        }

        /** The domain the server proved, or {@code null} before the bind succeeds. */
        public String serverDomain() {
            return serverDomain;
        }

        /** The TLS key exchange group of the session, for example {@code X25519MLKEM768}. */
        public String negotiatedGroup() {
            return negotiatedGroup;
        }

        @Override
        public void close() {
            try {
                protocol.close();
            } catch (IOException ignored) {
                // best-effort cleanup only
            }
            closeQuietly(raw);
        }
    }

    private static boolean isIpLiteral(String host) {
        return host.contains(":") || host.matches("[0-9.]+");
    }

    private static SdkException bindingError(String message) {
        return new SdkException(SdkException.Kind.CHANNEL_BINDING, message);
    }

    private static void closeQuietly(java.io.Closeable c) {
        try {
            c.close();
        } catch (IOException ignored) {
            // best-effort cleanup only
        }
    }
}
