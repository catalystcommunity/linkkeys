using LinkKeys.LocalRp.Wire;
using static LinkKeys.LocalRp.Wire.Types;

namespace LinkKeys.LocalRp.Rpc;

/// <summary>
/// TCP channel binding proofs (spec <c>trust-and-anchors.md</c> section 5; mirrors
/// <c>crates/liblinkkeys/src/channel_binding.rs</c>). This class is pure: the caller
/// reads the exporter value from its TLS library.
///
/// <para>The TCP TLS certificate is a throwaway: no party pins it. After the handshake,
/// the server signs the TLS 1.3 exporter value of the session with one of its
/// DNS-pinned domain signing keys. A man in the middle has two sessions with two
/// different exporter values, so it cannot relay a proof.</para>
/// </summary>
public static class ChannelBinding
{
    /// <summary>Domain-separation tag of a channel binding signature.</summary>
    public const string Tag = "linkkeys-tls-binding-v1alpha";

    /// <summary>TLS exporter label (RFC 8446 section 7.5). No context.</summary>
    public const string ExporterLabel = "EXPORTER-linkkeys-binding";

    /// <summary>Bytes of exporter output that a proof covers.</summary>
    public const int ExporterLen = 32;

    /// <summary>The <c>ChannelBindingRole</c> label of the server.</summary>
    public const string RoleServer = "server";

    /// <summary>The <c>ChannelBindingRole</c> label of the client.</summary>
    public const string RoleClient = "client";

    /// <summary>
    /// The bytes a binding signature covers:
    /// <c>CBOR([tag, domain, role_number, bstr(exporter)])</c>, deterministic.
    /// </summary>
    public static byte[] BindingPayload(string domain, string role, byte[] exporter)
    {
        if (exporter.Length != ExporterLen)
        {
            throw new ArgumentException($"exporter must be {ExporterLen} bytes", nameof(exporter));
        }

        return Cbor.Encode(Cbor.Tuple(
            Cbor.VTextOf(Tag), Cbor.VTextOf(domain), Codec.ChannelBindingRole.Encode(role), Cbor.VBytesOf(exporter)));
    }

    /// <summary>
    /// Make a proof of <paramref name="domain"/> for <paramref name="role"/> over
    /// <paramref name="exporter"/> with an ML-DSA-65 domain signing key (hedged). An SDK
    /// never speaks for a domain; fake servers in tests use this.
    /// </summary>
    public static ChannelBindingProof MakeProof(string domain, string role, byte[] exporter, byte[] publicKey, byte[] privateKeySeed) =>
        new(domain, role, Crypto.Crypto.MlDsa65, publicKey,
            Crypto.Crypto.SignMlDsa65(BindingPayload(domain, role, exporter), privateKeySeed));

    /// <summary>
    /// Verify a proof for <paramref name="expectedRole"/> over this session's
    /// <paramref name="exporter"/>. <paramref name="pinnedFingerprints"/> is the DNS
    /// <c>fp=</c> set of the domain the caller wants to reach. The fingerprint is
    /// recomputed from <c>proof.PublicKey</c>; the algorithm must be a signing algorithm.
    /// Returns the proved domain.
    /// </summary>
    /// <exception cref="SdkException">Kind <see cref="SdkException.ErrorKind.Tls"/> on any failure.</exception>
    public static string VerifyProof(
        ChannelBindingProof proof, string expectedRole, string? expectedDomain, byte[] exporter, IReadOnlyList<string> pinnedFingerprints)
    {
        if (proof.Role != expectedRole)
        {
            throw Refused("the proof has the wrong role");
        }

        if (expectedDomain is not null && !string.Equals(proof.Domain, expectedDomain, StringComparison.OrdinalIgnoreCase))
        {
            throw Refused("the proof names another domain");
        }

        var fingerprint = Crypto.Crypto.Fingerprint(proof.PublicKey);
        if (!pinnedFingerprints.Any(f => string.Equals(f, fingerprint, StringComparison.OrdinalIgnoreCase)))
        {
            throw Refused("the proof key is not in the DNS fp= set");
        }

        bool ok;
        try
        {
            ok = Crypto.Crypto.VerifyWithAlgorithm(proof.Algorithm, BindingPayload(proof.Domain, proof.Role, exporter), proof.Signature, proof.PublicKey);
        }
        catch (Crypto.Crypto.UnsupportedAlgorithmException e)
        {
            throw Refused($"algorithm {e.Algorithm} refused");
        }

        if (!ok)
        {
            throw Refused("the signature does not verify");
        }

        return proof.Domain;
    }

    private static SdkException Refused(string why) =>
        new(SdkException.ErrorKind.Tls, $"server channel binding proof refused: {why}");
}
