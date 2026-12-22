using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using LinkKeys.LocalRp.Crypto;
using LinkKeys.LocalRp.Rpc;
using LinkKeys.LocalRp.Tests.TestUtil;
using LinkKeys.LocalRp.Wire;
using Org.BouncyCastle.Tls;
using static LinkKeys.LocalRp.Wire.Types;
using ChannelBinding = LinkKeys.LocalRp.Rpc.ChannelBinding;

namespace LinkKeys.LocalRp.Tests;

/// <summary>
/// TCP channel binding: the <c>channel_binding.json</c> conformance vector, and the
/// <see cref="BoundConnection"/> client against an in-process TLS 1.3 server
/// (<see cref="FakeIdp"/>) and against <c>openssl s_server</c> (exporter interop).
/// </summary>
public class ChannelBindingTests
{
    private static readonly System.Text.Json.JsonElement V = Fixtures.Load("channel_binding.json");
    private const string Domain = "example.test";

    // -----------------------------------------------------------------
    // Conformance vector
    // -----------------------------------------------------------------

    private static ChannelBindingProof VectorProof() =>
        Codec.DecodeChannelBindResponse(Fixtures.Hex(V.Get("bind_response_cbor_hex").AsString())).ServerProof;

    private static byte[] Exporter() => Fixtures.Hex(V.Get("exporter_hex").AsString());

    private static List<string> Pinned() => [V.Get("server_fingerprint").AsString()];

    [Fact]
    public void ConstantsMatchTheVector()
    {
        Assert.Equal(ChannelBinding.Tag, V.Get("tag").AsString());
        Assert.Equal(ChannelBinding.ExporterLabel, System.Text.Encoding.ASCII.GetString(
            V.Get("exporter_label").AsArray().Select(b => (byte)b.AsLong()).ToArray()));
        Assert.Equal(ChannelBinding.ExporterLen, (int)V.Get("exporter_len").AsLong());
        Assert.True(V.Get("exporter_context").IsNull());
        Assert.Equal(1, Codec.ChannelBindingRole.Number(ChannelBinding.RoleServer));
        Assert.Equal(2, Codec.ChannelBindingRole.Number(ChannelBinding.RoleClient));
        Assert.Equal(V.Get("roles").Get("server").AsLong(), Codec.ChannelBindingRole.Number(ChannelBinding.RoleServer));
        Assert.Equal(V.Get("roles").Get("client").AsLong(), Codec.ChannelBindingRole.Number(ChannelBinding.RoleClient));
    }

    [Fact]
    public void PayloadsAndFramesAreByteExact()
    {
        var domain = V.Get("domain").AsString();
        Assert.Equal(V.Get("server_payload_hex").AsString(), Hex.Encode(ChannelBinding.BindingPayload(domain, ChannelBinding.RoleServer, Exporter())));
        Assert.Equal(V.Get("client_payload_hex").AsString(), Hex.Encode(ChannelBinding.BindingPayload(domain, ChannelBinding.RoleClient, Exporter())));
        Assert.Equal(V.Get("bind_request_cbor_hex").AsString(), Hex.Encode(Codec.EncodeChannelBindRequest(new ChannelBindRequest(null))));

        var response = Codec.DecodeChannelBindResponse(Fixtures.Hex(V.Get("bind_response_cbor_hex").AsString()));
        Assert.Null(response.ClientDomain);
        Assert.Equal(V.Get("bind_response_cbor_hex").AsString(), Hex.Encode(Codec.EncodeChannelBindResponse(response)));
        Assert.Equal(V.Get("server_public_key_hex").AsString(), Hex.Encode(response.ServerProof.PublicKey));
        Assert.Equal(V.Get("server_signature_hex").AsString(), Hex.Encode(response.ServerProof.Signature));
        Assert.Equal(Crypto.Crypto.MlDsa65, response.ServerProof.Algorithm);
    }

    [Fact]
    public void GoodProofVerifies() =>
        Assert.Equal(V.Get("domain").AsString(), ChannelBinding.VerifyProof(VectorProof(), ChannelBinding.RoleServer, V.Get("domain").AsString(), Exporter(), Pinned()));

    [Fact]
    public void RelayedProofOverAnotherExporterFails()
    {
        var other = Fixtures.Hex(V.Get("negative").Get("other_exporter_hex").AsString());
        Assert.Throws<SdkException>(() => ChannelBinding.VerifyProof(VectorProof(), ChannelBinding.RoleServer, null, other, Pinned()));
    }

    [Fact]
    public void WrongRoleFails()
    {
        // Expecting a client proof, and the server signature presented as a client proof.
        Assert.Throws<SdkException>(() => ChannelBinding.VerifyProof(VectorProof(), ChannelBinding.RoleClient, null, Exporter(), Pinned()));
        var relabelled = VectorProof() with { Role = ChannelBinding.RoleClient };
        Assert.Throws<SdkException>(() => ChannelBinding.VerifyProof(relabelled, ChannelBinding.RoleClient, null, Exporter(), Pinned()));
    }

    [Fact]
    public void FingerprintNotInDnsSetFails()
    {
        Assert.Throws<SdkException>(() => ChannelBinding.VerifyProof(VectorProof(), ChannelBinding.RoleServer, null, Exporter(), [new string('a', 64)]));
        Assert.Throws<SdkException>(() => ChannelBinding.VerifyProof(VectorProof(), ChannelBinding.RoleServer, null, Exporter(), []));
    }

    [Fact]
    public void WrongDomainOrAlgorithmFails()
    {
        Assert.Throws<SdkException>(() => ChannelBinding.VerifyProof(VectorProof(), ChannelBinding.RoleServer, "other.example", Exporter(), Pinned()));
        Assert.Throws<SdkException>(() => ChannelBinding.VerifyProof(
            VectorProof() with { Algorithm = Crypto.Crypto.XWing }, ChannelBinding.RoleServer, null, Exporter(), Pinned()));
    }

    // -----------------------------------------------------------------
    // BoundConnection against an in-process TLS 1.3 server
    // -----------------------------------------------------------------

    private static byte[] Frame(RpcEnvelope.Response r)
    {
        var data = r.Encode();
        var framed = new byte[4 + data.Length];
        framed[0] = (byte)(data.Length >> 24);
        framed[1] = (byte)(data.Length >> 16);
        framed[2] = (byte)(data.Length >> 8);
        framed[3] = (byte)data.Length;
        data.CopyTo(framed, 4);
        return framed;
    }

    private static readonly byte[] Reply = Frame(RpcEnvelope.Response.Ok("EmptyRequest", Codec.EncodeEmptyRequest(new EmptyRequest())));

    private static Socket Dial(int port)
    {
        var s = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp) { ReceiveTimeout = 10_000, SendTimeout = 10_000 };
        s.Connect(IPAddress.Loopback, port);
        return s;
    }

    [Theory]
    [InlineData(ThrowawayCertificate.Algorithm.Ed25519)]
    [InlineData(ThrowawayCertificate.Algorithm.MlDsa65)]
    public void GoodBindingSendsTheRequestOnTheSameStream(ThrowawayCertificate.Algorithm certificate)
    {
        var domainKey = Crypto.Crypto.GenerateMlDsa65KeyPair();
        using var fake = FakeIdp.Start(Domain, domainKey.PrivateKeySeed, [Reply], certificate: certificate);

        using (var conn = BoundConnection.Open(Dial(fake.Ports[0]), "localhost", Domain, [Crypto.Crypto.Fingerprint(domainKey.PublicKey)]))
        {
            Assert.Equal(Domain, conn.ServerDomain);
            Assert.Equal(NamedGroup.X25519MLKEM768, conn.NegotiatedGroup);
            conn.Call("DomainKeys", "get-domain-keys", Codec.EncodeEmptyRequest(new EmptyRequest()));
        }

        var received = fake.ReceivedBytes(0, TimeSpan.FromSeconds(10));
        var request = RpcEnvelope.DecodeRequest(received[4..]);
        Assert.Equal("DomainKeys", request.Service);
        Assert.Equal("get-domain-keys", request.Op);
    }

    /// <summary>
    /// Each TLS 1.3 suite must work: the exporter uses the hash of the negotiated suite,
    /// and a rustls server can allow TLS_AES_256_GCM_SHA384 only.
    /// </summary>
    [Theory]
    [InlineData(CipherSuite.TLS_AES_128_GCM_SHA256)]
    [InlineData(CipherSuite.TLS_AES_256_GCM_SHA384)]
    [InlineData(CipherSuite.TLS_CHACHA20_POLY1305_SHA256)]
    public void EachTls13SuiteBinds(int suite)
    {
        var domainKey = Crypto.Crypto.GenerateMlDsa65KeyPair();
        using var fake = FakeIdp.Start(Domain, domainKey.PrivateKeySeed, [Reply], cipherSuites: [suite]);

        using (var conn = BoundConnection.Open(Dial(fake.Ports[0]), "localhost", Domain, [Crypto.Crypto.Fingerprint(domainKey.PublicKey)]))
        {
            conn.Call("DomainKeys", "get-domain-keys", Codec.EncodeEmptyRequest(new EmptyRequest()));
        }

        Assert.NotEmpty(fake.ReceivedBytes(0, TimeSpan.FromSeconds(10)));
    }

    [Theory]
    [InlineData(BindMode.WrongExporter)]
    [InlineData(BindMode.WrongRole)]
    [InlineData(BindMode.UnpinnedKey)]
    [InlineData(BindMode.ClientDomainSet)]
    [InlineData(BindMode.ErrorStatus)]
    public void BadBindingSendsNoRequest(BindMode mode)
    {
        var domainKey = Crypto.Crypto.GenerateMlDsa65KeyPair();
        using var fake = FakeIdp.Start(Domain, domainKey.PrivateKeySeed, [Reply], bindMode: mode);

        Assert.Throws<SdkException>(() =>
            BoundConnection.Open(Dial(fake.Ports[0]), "localhost", Domain, [Crypto.Crypto.Fingerprint(domainKey.PublicKey)]));
        Assert.Empty(fake.ReceivedBytes(0, TimeSpan.FromSeconds(10)));
    }

    [Fact]
    public void HandshakeSignatureIsStillVerified()
    {
        // The client accepts any certificate, but a server that cannot sign
        // CertificateVerify with the certificate key fails the TLS handshake.
        var domainKey = Crypto.Crypto.GenerateMlDsa65KeyPair();
        using var fake = FakeIdp.Start(
            Domain, domainKey.PrivateKeySeed, [Reply], certificate: ThrowawayCertificate.Algorithm.Ed25519WrongHandshakeKey);

        var e = Assert.Throws<SdkException>(() =>
            BoundConnection.Open(Dial(fake.Ports[0]), "localhost", Domain, [Crypto.Crypto.Fingerprint(domainKey.PublicKey)]));
        Assert.Equal(SdkException.ErrorKind.Tls, e.Kind);
        Assert.Empty(fake.ReceivedBytes(0, TimeSpan.FromSeconds(10)));
    }

    [Fact]
    public void FingerprintNotInDnsSetSendsNoRequest()
    {
        var domainKey = Crypto.Crypto.GenerateMlDsa65KeyPair();
        using var fake = FakeIdp.Start(Domain, domainKey.PrivateKeySeed, [Reply]);

        var e = Assert.Throws<SdkException>(() => BoundConnection.Open(Dial(fake.Ports[0]), "localhost", Domain, [new string('c', 64)]));
        Assert.Equal(SdkException.ErrorKind.Tls, e.Kind);
        Assert.Empty(fake.ReceivedBytes(0, TimeSpan.FromSeconds(10)));
    }

    [Fact]
    public void ProofForAnotherDomainSendsNoRequest()
    {
        var domainKey = Crypto.Crypto.GenerateMlDsa65KeyPair();
        using var fake = FakeIdp.Start("attacker.test", domainKey.PrivateKeySeed, [Reply]);

        Assert.Throws<SdkException>(() =>
            BoundConnection.Open(Dial(fake.Ports[0]), "localhost", Domain, [Crypto.Crypto.Fingerprint(domainKey.PublicKey)]));
        Assert.Empty(fake.ReceivedBytes(0, TimeSpan.FromSeconds(10)));
    }

    /// <summary>
    /// Exporter interop: the exporter that this SDK binds to must be the value that
    /// OpenSSL (the TLS library of most LinkKeys peers) exports for the same session with
    /// no context. <c>openssl s_server -keymatexport</c> prints it.
    /// </summary>
    [Fact]
    public void ExporterMatchesOpenSslWithNoContext()
    {
        var (cert, key) = CertFixtures.GenerateThrowawayTlsCert();
        int port;
        using (var probe = new TcpListener(IPAddress.Loopback, 0))
        {
            probe.Start();
            port = ((IPEndPoint)probe.LocalEndpoint).Port;
            probe.Stop();
        }

        var psi = new ProcessStartInfo
        {
            FileName = "openssl",
            ArgumentList =
            {
                "s_server", "-accept", port.ToString(), "-cert", cert, "-key", key, "-naccept", "1", "-tls1_3",
                "-keymatexport", ChannelBinding.ExporterLabel, "-keymatexportlen", "32",
            },
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        using var proc = Process.Start(psi)!;
        var output = new System.Text.StringBuilder();
        var keymatSeen = new ManualResetEventSlim();
        proc.OutputDataReceived += (_, e) =>
        {
            if (e.Data is null) return;
            lock (output) output.AppendLine(e.Data);
            if (e.Data.Contains("Keying material:")) keymatSeen.Set();
        };
        proc.BeginOutputReadLine();
        proc.BeginErrorReadLine();
        try
        {
            Socket? socket = null;
            for (int i = 0; i < 100 && socket is null; i++)
            {
                try
                {
                    socket = Dial(port);
                }
                catch (SocketException)
                {
                    Thread.Sleep(50);
                }
            }

            Assert.NotNull(socket);
            var exporter = BoundConnection.ExporterForTests(socket!, "localhost");
            Assert.True(keymatSeen.Wait(TimeSpan.FromSeconds(10)), "openssl printed no keying material");
            string text;
            lock (output) text = output.ToString();
            var line = text.Split('\n').First(l => l.Contains("Keying material:"));
            Assert.Equal(line.Split(':')[1].Trim().ToLowerInvariant(), Hex.Encode(exporter));
        }
        finally
        {
            if (!proc.HasExited) proc.Kill(entireProcessTree: true);
            proc.WaitForExit(2000);
            Directory.Delete(Path.GetDirectoryName(cert)!, recursive: true);
        }
    }
}
