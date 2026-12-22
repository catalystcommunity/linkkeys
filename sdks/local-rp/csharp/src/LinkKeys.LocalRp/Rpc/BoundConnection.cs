using System.Net.Sockets;
using LinkKeys.LocalRp.Wire;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Tls;
using Org.BouncyCastle.Tls.Crypto.Impl.BC;
using static LinkKeys.LocalRp.Wire.Types;

namespace LinkKeys.LocalRp.Rpc;

/// <summary>
/// A TLS 1.3 connection to a LinkKeys TCP endpoint whose server proved its domain with a
/// channel binding proof (mirrors <c>crates/linkkeys-rpc-client/src/binding.rs</c>).
/// Requests go out only on a <see cref="BoundConnection"/>.
///
/// <para>Steps of <see cref="Open"/>:</para>
/// <list type="number">
/// <item>TLS 1.3 handshake. The client offers X25519MLKEM768 first, then X25519. The
/// server certificate is a throwaway self-signed certificate, so the client accepts any
/// certificate. The TLS library still verifies the handshake signature
/// (CertificateVerify) with the key of that certificate.</item>
/// <item>Read 32 bytes of TLS exporter output: label <c>EXPORTER-linkkeys-binding</c>, no
/// context.</item>
/// <item>The first frame is <c>Handshake/bind</c> with
/// <c>ChannelBindRequest{client_proof: null}</c>. An SDK speaks for no domain.</item>
/// <item>Verify the server proof of the <c>ChannelBindResponse</c> against the DNS
/// <c>fp=</c> set (<see cref="ChannelBinding.VerifyProof"/>). <c>client_domain</c> must be
/// absent. On any failure the connection closes and no request is sent.</item>
/// </list>
///
/// <para><b>Why BouncyCastle TLS.</b> .NET 8 <see cref="System.Net.Security.SslStream"/>
/// has no TLS exporter API (RFC 8446 section 7.5) and no X25519MLKEM768. The
/// BouncyCastle TLS client has both, and it is in the same pinned package as the
/// ML-DSA and ML-KEM code (decision D11).</para>
/// </summary>
public sealed class BoundConnection : IDisposable
{
    /// <summary>The service of the bind frame.</summary>
    public const string BindService = "Handshake";

    /// <summary>The operation of the bind frame.</summary>
    public const string BindOp = "bind";

    private readonly TlsClientProtocol _protocol;
    private readonly Stream _stream;

    /// <summary>The domain that the server proved.</summary>
    public string ServerDomain { get; }

    /// <summary>The TLS key exchange group of the session (a <see cref="NamedGroup"/> value).</summary>
    public int NegotiatedGroup { get; }

    private BoundConnection(TlsClientProtocol protocol, string serverDomain, int negotiatedGroup)
    {
        _protocol = protocol;
        _stream = protocol.Stream;
        ServerDomain = serverDomain;
        NegotiatedGroup = negotiatedGroup;
    }

    /// <summary>
    /// Do the TLS handshake on <paramref name="socket"/> and bind the session.
    /// <paramref name="hostname"/> is the SNI name. <paramref name="domain"/> is the
    /// LinkKeys domain the caller wants to reach, and <paramref name="pinnedFingerprints"/>
    /// is its DNS <c>fp=</c> set. The socket is closed on any failure.
    /// </summary>
    /// <exception cref="SdkException">Kind <see cref="SdkException.ErrorKind.Tls"/> or <see cref="SdkException.ErrorKind.Protocol"/> on failure.</exception>
    public static BoundConnection Open(Socket socket, string hostname, string domain, IReadOnlyList<string> pinnedFingerprints)
    {
        if (pinnedFingerprints.Count == 0)
        {
            socket.Close();
            throw new SdkException(SdkException.ErrorKind.Tls, "no pinned fingerprints for the server");
        }

        var protocol = new TlsClientProtocol(new NetworkStream(socket, ownsSocket: true));
        try
        {
            var client = new BindingTlsClient(hostname);
            try
            {
                protocol.Connect(client);
            }
            catch (Exception e) when (e is TlsFatalAlert or TlsFatalAlertReceived or IOException)
            {
                throw new SdkException(SdkException.ErrorKind.Tls, $"TLS handshake failed: {e.Message}", e);
            }

            var exporter = client.Exporter();
            var bindRequest = new RpcEnvelope.Request(
                BindService, BindOp, Codec.EncodeChannelBindRequest(new ChannelBindRequest(null)));
            var reply = Exchange(protocol.Stream, bindRequest);

            ChannelBindResponse response;
            try
            {
                response = Codec.DecodeChannelBindResponse(reply);
            }
            catch (Exception e) when (e is Cbor.CborDecodeException or ArgumentException)
            {
                throw new SdkException(SdkException.ErrorKind.Protocol, $"decode bind response: {e.Message}", e);
            }

            var serverDomain = ChannelBinding.VerifyProof(
                response.ServerProof, ChannelBinding.RoleServer, domain, exporter, pinnedFingerprints);
            if (response.ClientDomain is not null)
            {
                throw new SdkException(
                    SdkException.ErrorKind.Tls, "the server confirmed a client domain that this client did not prove");
            }

            return new BoundConnection(protocol, serverDomain, client.Context.SecurityParameters.NegotiatedGroup);
        }
        catch
        {
            CloseQuietly(protocol);
            throw;
        }
    }

    /// <summary>
    /// Test hook: do only the TLS handshake on <paramref name="socket"/> and return the
    /// exporter value, then close. The exporter interop test compares it with OpenSSL.
    /// </summary>
    internal static byte[] ExporterForTests(Socket socket, string hostname)
    {
        var protocol = new TlsClientProtocol(new NetworkStream(socket, ownsSocket: true));
        try
        {
            var client = new BindingTlsClient(hostname);
            protocol.Connect(client);
            return client.Exporter();
        }
        finally
        {
            CloseQuietly(protocol);
        }
    }

    /// <summary>
    /// Send one request and read its reply payload. A non-zero status is an
    /// <see cref="SdkException"/> of kind <see cref="SdkException.ErrorKind.Server"/>.
    /// </summary>
    public byte[] Call(string service, string op, byte[] payload) =>
        Exchange(_stream, new RpcEnvelope.Request(service, op, payload));

    /// <summary>
    /// Send one full request envelope (for example, one that carries an <c>auth</c>
    /// value) and return the full response envelope, with no status check. Use this
    /// when the caller must read the status, the error or the variant itself.
    /// </summary>
    /// <exception cref="SdkException">Kind <see cref="SdkException.ErrorKind.Transport"/> on an I/O failure.</exception>
    public RpcEnvelope.Response Send(RpcEnvelope.Request request)
    {
        try
        {
            StreamFraming.SendFrame(_stream, request.Encode());
            return RpcEnvelope.DecodeResponse(StreamFraming.ReadFrame(_stream));
        }
        catch (Exception e) when (e is IOException or TlsFatalAlert or TlsFatalAlertReceived)
        {
            throw new SdkException(SdkException.ErrorKind.Transport, $"TCP exchange failed: {e.Message}", e);
        }
    }

    private static byte[] Exchange(Stream stream, RpcEnvelope.Request request)
    {
        try
        {
            StreamFraming.SendFrame(stream, request.Encode());
            var resp = RpcEnvelope.DecodeResponse(StreamFraming.ReadFrame(stream));
            if (!resp.IsOk)
            {
                throw new SdkException(resp.StatusCode, resp.Error ?? "unknown error");
            }

            return resp.Payload;
        }
        catch (Exception e) when (e is IOException or TlsFatalAlert or TlsFatalAlertReceived)
        {
            throw new SdkException(SdkException.ErrorKind.Transport, $"TCP exchange failed: {e.Message}", e);
        }
    }

    public void Dispose() => CloseQuietly(_protocol);

    private static void CloseQuietly(TlsClientProtocol protocol)
    {
        try
        {
            protocol.Close();
        }
        catch (Exception e) when (e is IOException or TlsFatalAlert or ObjectDisposedException)
        {
            // best-effort cleanup only
        }
    }

    /// <summary>The TLS 1.3 client: version, groups, SNI, and a certificate check that accepts any certificate.</summary>
    private sealed class BindingTlsClient(string hostname) : DefaultTlsClient(new BcTlsCrypto(new SecureRandom()))
    {
        public TlsClientContext Context => m_context;

        protected override ProtocolVersion[] GetSupportedVersions() => ProtocolVersion.TLSv13.Only();

        protected override IList<int> GetSupportedGroups(IList<int> namedGroupRoles) =>
            [NamedGroup.X25519MLKEM768, NamedGroup.x25519];

        public override IList<int> GetEarlyKeyShareGroups() => [NamedGroup.X25519MLKEM768];

        /// <summary>
        /// All three TLS 1.3 suites. The BouncyCastle default omits TLS_AES_256_GCM_SHA384,
        /// and a rustls server that allows only that suite then fails the handshake. The
        /// exporter uses the hash of the negotiated suite, so each suite must work.
        /// </summary>
        protected override int[] GetSupportedCipherSuites() =>
        [
            CipherSuite.TLS_AES_128_GCM_SHA256,
            CipherSuite.TLS_AES_256_GCM_SHA384,
            CipherSuite.TLS_CHACHA20_POLY1305_SHA256,
        ];

        protected override IList<ServerName> GetSniServerNames()
        {
            // SNI carries a DNS name only, never an IP literal (RFC 6066 section 3).
            if (System.Net.IPAddress.TryParse(hostname, out _))
            {
                return null!;
            }

            return [new ServerName(NameType.host_name, System.Text.Encoding.ASCII.GetBytes(hostname))];
        }

        public override TlsAuthentication GetAuthentication() => new AnyServerCertificate();

        private byte[]? _exporter;

        /// <summary>
        /// BouncyCastle allows the export only inside this callback, so the value is read
        /// here: 32 bytes, label <see cref="ChannelBinding.ExporterLabel"/>, no context.
        /// </summary>
        public override void NotifyHandshakeComplete()
        {
            base.NotifyHandshakeComplete();
            _exporter = m_context.ExportKeyingMaterial(ChannelBinding.ExporterLabel, null, ChannelBinding.ExporterLen);
        }

        /// <summary>The exporter value of the completed handshake.</summary>
        public byte[] Exporter() =>
            _exporter ?? throw new SdkException(SdkException.ErrorKind.Tls, "TLS exporter is not available");
    }

    /// <summary>
    /// Accepts any server certificate: it carries no trust (the channel binding proof
    /// does). BouncyCastle still verifies the TLS 1.3 CertificateVerify signature with
    /// the key of this certificate, so the handshake itself stays authenticated to the
    /// certificate key, and the exporter is bound to this session.
    /// </summary>
    private sealed class AnyServerCertificate : TlsAuthentication
    {
        public void NotifyServerCertificate(TlsServerCertificate serverCertificate)
        {
            if (serverCertificate.Certificate is null || serverCertificate.Certificate.IsEmpty)
            {
                throw new TlsFatalAlert(AlertDescription.bad_certificate);
            }
        }

        public TlsCredentials GetClientCredentials(CertificateRequest certificateRequest) => null!;
    }
}
