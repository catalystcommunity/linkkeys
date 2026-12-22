using System.Net;
using System.Net.Sockets;
using LinkKeys.LocalRp.Dns;
using LinkKeys.LocalRp.Rpc;
using LinkKeys.LocalRp.Wire;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Tls;
using Org.BouncyCastle.Tls.Crypto;
using Org.BouncyCastle.Tls.Crypto.Impl.BC;
using static LinkKeys.LocalRp.Wire.Types;
using ChannelBinding = LinkKeys.LocalRp.Rpc.ChannelBinding;

namespace LinkKeys.LocalRp.Tests.TestUtil;

/// <summary>How the fake IDP answers the <c>Handshake/bind</c> frame.</summary>
public enum BindMode
{
    /// <summary>A correct server proof over this session's exporter.</summary>
    Good,

    /// <summary>A proof over another exporter value: a relayed proof from another session.</summary>
    WrongExporter,

    /// <summary>A correct signature, but for the client role.</summary>
    WrongRole,

    /// <summary>A correct proof, signed by a key that is not in the DNS <c>fp=</c> set.</summary>
    UnpinnedKey,

    /// <summary>A correct proof, but the response confirms a client domain that the client did not prove.</summary>
    ClientDomainSet,

    /// <summary>A non-zero RPC status in reply to the bind frame.</summary>
    ErrorStatus,
}

/// <summary>
/// A fake LinkKeys IDP TCP endpoint for flow tests: an in-process BouncyCastle TLS 1.3
/// server with a throwaway self-signed certificate. It answers the
/// <c>Handshake/bind</c> frame with a channel binding proof signed by the ML-DSA-65
/// domain key of <c>domainSeed</c> over the exporter of the session, as the real server
/// does. Then it reads one request frame and writes the canned response for it.
///
/// <para>The production <see cref="RpcClient"/> opens one connection for each RPC call.
/// Thus this fake opens one listener for each expected call, each on its own loopback
/// port, and <see cref="RotatingDnsResolver"/> gives a different port for each
/// <c>_linkkeys_apis</c> lookup. This is a test-harness artifact, not a protocol
/// concept.</para>
/// </summary>
public sealed class FakeIdp : IDisposable
{
    private readonly List<TcpListener> _listeners = [];
    private readonly List<Task<byte[]>> _received = [];

    /// <summary>The loopback ports, one for each expected call, in call order.</summary>
    public IReadOnlyList<int> Ports { get; }

    private FakeIdp(IReadOnlyList<int> ports)
    {
        Ports = ports;
    }

    /// <summary>
    /// Start one single-connection TLS server for each entry in
    /// <paramref name="framedResponses"/>. <paramref name="certificate"/> selects the
    /// throwaway certificate algorithm (Ed25519 by default, as the real server uses for a
    /// client that does not offer ML-DSA). <paramref name="captureRequests"/> is kept for
    /// call-site compatibility: requests are always captured. <paramref name="cipherSuites"/>
    /// limits the TLS 1.3 suites of the server (null = the BouncyCastle default).
    /// </summary>
    public static FakeIdp Start(
        string domain,
        byte[] domainSeed,
        IReadOnlyList<byte[]> framedResponses,
        bool captureRequests = false,
        BindMode bindMode = BindMode.Good,
        ThrowawayCertificate.Algorithm certificate = ThrowawayCertificate.Algorithm.Ed25519,
        int[]? cipherSuites = null)
    {
        _ = captureRequests;
        var domainKey = Crypto.Crypto.MlDsa65KeyPairFromSeed(domainSeed);
        var listeners = framedResponses.Select(_ =>
        {
            var l = new TcpListener(IPAddress.Loopback, 0);
            l.Start();
            return l;
        }).ToList();
        var fake = new FakeIdp(listeners.Select(l => ((IPEndPoint)l.LocalEndpoint).Port).ToList());
        fake._listeners.AddRange(listeners);
        var cert = ThrowawayCertificate.Make(certificate);

        for (int i = 0; i < listeners.Count; i++)
        {
            var listener = listeners[i];
            var response = framedResponses[i];
            fake._received.Add(Task.Run(() => ServeOne(listener, domain, domainKey, response, bindMode, cert, cipherSuites)));
        }

        return fake;
    }

    private static byte[] ServeOne(
        TcpListener listener, string domain, Crypto.Crypto.SigningKeyPair domainKey, byte[] response, BindMode mode,
        ThrowawayCertificate cert, int[]? cipherSuites)
    {
        using var socket = listener.AcceptSocket();
        socket.ReceiveTimeout = 10_000;
        socket.SendTimeout = 10_000;
        var protocol = new TlsServerProtocol(new NetworkStream(socket, ownsSocket: false));
        var server = new FakeTlsServer(cert, cipherSuites);
        try
        {
            protocol.Accept(server);
            var stream = protocol.Stream;

            var bind = RpcEnvelope.DecodeRequest(StreamFraming.ReadFrame(stream));
            if (bind.Service != BoundConnection.BindService || bind.Op != BoundConnection.BindOp)
            {
                throw new InvalidOperationException($"first frame is {bind.Service}/{bind.Op}, not Handshake/bind");
            }

            if (Codec.DecodeChannelBindRequest(bind.Payload).ClientProof is not null)
            {
                throw new InvalidOperationException("an SDK must not send a client proof");
            }

            StreamFraming.SendFrame(stream, BindReply(server.Exporter(), domain, domainKey, mode).Encode());

            byte[] request;
            try
            {
                request = StreamFraming.ReadFrame(stream);
            }
            catch (Exception e) when (e is IOException or TlsFatalAlertReceived or TlsNoCloseNotifyException or SdkException)
            {
                // The client refused the binding and closed: no request was sent.
                return [];
            }

            stream.Write(response);
            stream.Flush();
            var framed = new byte[4 + request.Length];
            framed[0] = (byte)(request.Length >> 24);
            framed[1] = (byte)(request.Length >> 16);
            framed[2] = (byte)(request.Length >> 8);
            framed[3] = (byte)request.Length;
            request.CopyTo(framed, 4);
            return framed;
        }
        catch (Exception e) when (e is IOException or TlsFatalAlert or TlsFatalAlertReceived or TlsNoCloseNotifyException)
        {
            return [];
        }
        finally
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
    }

    private static RpcEnvelope.Response BindReply(byte[] exporter, string domain, Crypto.Crypto.SigningKeyPair domainKey, BindMode mode)
    {
        if (mode == BindMode.ErrorStatus)
        {
            return RpcEnvelope.Response.TransportError(RpcEnvelope.Status.Forbidden, "bind refused");
        }

        var key = mode == BindMode.UnpinnedKey ? Crypto.Crypto.GenerateMlDsa65KeyPair() : domainKey;
        var signedExporter = mode == BindMode.WrongExporter ? exporter.Select(b => (byte)(b ^ 0x01)).ToArray() : exporter;
        var proof = ChannelBinding.MakeProof(domain, ChannelBinding.RoleServer, signedExporter, key.PublicKey, key.PrivateKeySeed);
        if (mode == BindMode.WrongRole)
        {
            var clientProof = ChannelBinding.MakeProof(domain, ChannelBinding.RoleClient, exporter, key.PublicKey, key.PrivateKeySeed);
            proof = proof with { Signature = clientProof.Signature, Role = ChannelBinding.RoleClient };
        }

        var clientDomain = mode == BindMode.ClientDomainSet ? "other.test" : null;
        return RpcEnvelope.Response.Ok("ChannelBindResponse", Codec.EncodeChannelBindResponse(new ChannelBindResponse(proof, clientDomain)));
    }

    /// <summary>
    /// The framed request (4-byte length + RPC envelope) that the client sent after the
    /// bind frame to the <paramref name="index"/>-th server. Empty when the client sent
    /// none (it refused the binding).
    /// </summary>
    public byte[] ReceivedBytes(int index, TimeSpan timeout)
    {
        if (!_received[index].Wait(timeout))
        {
            throw new TimeoutException($"fake IDP server {index} never finished its connection");
        }

        return _received[index].Result;
    }

    public void Dispose()
    {
        foreach (var l in _listeners)
        {
            l.Stop();
        }
    }

    private sealed class FakeTlsServer(ThrowawayCertificate cert, int[]? cipherSuites) : DefaultTlsServer(new BcTlsCrypto(new SecureRandom()))
    {
        // A restricted suite list models a rustls server that allows one suite only.
        protected override int[] GetSupportedCipherSuites() => cipherSuites ?? base.GetSupportedCipherSuites();

        protected override ProtocolVersion[] GetSupportedVersions() => ProtocolVersion.TLSv13.Only();

        // The LinkKeys server prefers X25519MLKEM768 (rustls aws-lc-rs), then X25519.
        public override int[] GetSupportedGroups() => [NamedGroup.X25519MLKEM768, NamedGroup.x25519];

        public override TlsCredentials GetCredentials() => cert.Signer((BcTlsCrypto)Crypto, m_context);

        private byte[]? _exporter;

        public override void NotifyHandshakeComplete()
        {
            base.NotifyHandshakeComplete();
            _exporter = m_context.ExportKeyingMaterial(ChannelBinding.ExporterLabel, null, ChannelBinding.ExporterLen);
        }

        public byte[] Exporter() => _exporter ?? throw new InvalidOperationException("no exporter yet");
    }
}

/// <summary>A throwaway self-signed TLS certificate, as the LinkKeys server makes at startup (§2.1).</summary>
public sealed class ThrowawayCertificate
{
    public enum Algorithm
    {
        Ed25519,
        MlDsa65,

        /// <summary>
        /// An Ed25519 certificate whose server signs CertificateVerify with ANOTHER key: the
        /// client must refuse the handshake even though it accepts any certificate.
        /// </summary>
        Ed25519WrongHandshakeKey,
    }

    private readonly byte[] _der;
    private readonly AsymmetricKeyParameter _privateKey;
    private readonly SignatureAndHashAlgorithm _sigAlg;

    private ThrowawayCertificate(byte[] der, AsymmetricKeyParameter privateKey, SignatureAndHashAlgorithm sigAlg)
    {
        _der = der;
        _privateKey = privateKey;
        _sigAlg = sigAlg;
    }

    public static ThrowawayCertificate Make(Algorithm algorithm)
    {
        var random = new SecureRandom();
        AsymmetricCipherKeyPair keyPair;
        string sigName;
        SignatureAndHashAlgorithm sigAlg;
        if (algorithm is Algorithm.Ed25519 or Algorithm.Ed25519WrongHandshakeKey)
        {
            var gen = new Org.BouncyCastle.Crypto.Generators.Ed25519KeyPairGenerator();
            gen.Init(new Org.BouncyCastle.Crypto.Parameters.Ed25519KeyGenerationParameters(random));
            keyPair = gen.GenerateKeyPair();
            sigName = "Ed25519";
            sigAlg = SignatureAndHashAlgorithm.ed25519;
        }
        else
        {
            var gen = new Org.BouncyCastle.Crypto.Generators.MLDsaKeyPairGenerator();
            gen.Init(new Org.BouncyCastle.Crypto.Parameters.MLDsaKeyGenerationParameters(
                random, Org.BouncyCastle.Crypto.Parameters.MLDsaParameters.ml_dsa_65));
            keyPair = gen.GenerateKeyPair();
            sigName = "ML-DSA-65";
            sigAlg = SignatureScheme.GetSignatureAndHashAlgorithm(SignatureScheme.mldsa65);
        }

        var name = new Org.BouncyCastle.Asn1.X509.X509Name("CN=linkkeys-throwaway");
        var certGen = new Org.BouncyCastle.X509.X509V3CertificateGenerator();
        certGen.SetSerialNumber(Org.BouncyCastle.Math.BigInteger.One);
        certGen.SetIssuerDN(name);
        certGen.SetSubjectDN(name);
        certGen.SetNotBefore(DateTime.UtcNow.AddMinutes(-5));
        certGen.SetNotAfter(DateTime.UtcNow.AddDays(1));
        certGen.SetPublicKey(keyPair.Public);
        var cert = certGen.Generate(new Org.BouncyCastle.Crypto.Operators.Asn1SignatureFactory(sigName, keyPair.Private, random));
        var signingKey = keyPair.Private;
        if (algorithm == Algorithm.Ed25519WrongHandshakeKey)
        {
            var other = new Org.BouncyCastle.Crypto.Generators.Ed25519KeyPairGenerator();
            other.Init(new Org.BouncyCastle.Crypto.Parameters.Ed25519KeyGenerationParameters(random));
            signingKey = other.GenerateKeyPair().Private;
        }

        return new ThrowawayCertificate(cert.GetEncoded(), signingKey, sigAlg);
    }

    public TlsCredentialedSigner Signer(BcTlsCrypto crypto, TlsContext context)
    {
        var chain = new Certificate(TlsUtilities.EmptyBytes, [new CertificateEntry(crypto.CreateCertificate(_der), null)]);
        return new BcDefaultTlsCredentialedSigner(new TlsCryptoParameters(context), crypto, _privateKey, chain, _sigAlg);
    }
}

/// <summary>
/// A call-order-aware <see cref="IDnsResolver"/>: the <c>_linkkeys</c> (trust-anchor)
/// answer is fixed, but each successive <c>_linkkeys_apis</c> lookup advances to the
/// next port in <see cref="FakeIdp.Ports"/> (see that class's docs for why). Any lookup
/// past the end of the port list repeats the last port.
/// </summary>
public sealed class RotatingDnsResolver(string domain, string linkkeysFingerprint, IReadOnlyList<int> apiPorts) : IDnsResolver
{
    private int _apisCallCount;

    public IReadOnlyList<string> TxtLookup(string name)
    {
        if (name == $"_linkkeys.{domain}")
        {
            return [$"v=lk1 fp={linkkeysFingerprint}"];
        }

        if (name == $"_linkkeys_apis.{domain}")
        {
            int idx = Math.Min(_apisCallCount, apiPorts.Count - 1);
            _apisCallCount++;
            return [$"v=lk1 tcp=127.0.0.1:{apiPorts[idx]}"];
        }

        throw new SdkException(SdkException.ErrorKind.Dns, $"no fake record for {name}");
    }
}
