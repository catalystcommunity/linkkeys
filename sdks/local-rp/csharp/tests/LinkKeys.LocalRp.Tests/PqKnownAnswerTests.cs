using LinkKeys.LocalRp.Crypto;
using LinkKeys.LocalRp.Tests.TestUtil;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace LinkKeys.LocalRp.Tests;

/// <summary>
/// Known-answer tests of the PQ primitives: NIST ACVP ML-DSA-65 key generation and
/// signature verification, and the X-Wing draft vectors
/// (<c>crates/liblinkkeys/tests/data/pq_known_answers.json</c>). The X-Wing combiner of
/// this SDK is hand-built on ML-KEM-768 + X25519, so these vectors prove it.
/// </summary>
public class PqKnownAnswerTests
{
    private static readonly System.Text.Json.JsonElement Vectors = Fixtures.LoadPqKnownAnswers();

    [Fact]
    public void MlDsa65KeyGenMatchesAcvp()
    {
        var cases = Vectors.Get("ml_dsa_65_keygen").Get("cases").AsArray().ToList();
        Assert.NotEmpty(cases);
        foreach (var c in cases)
        {
            var kp = Crypto.Crypto.MlDsa65KeyPairFromSeed(Fixtures.Hex(c.Get("seed").AsString()));
            Assert.Equal(c.Get("pk").AsString().ToLowerInvariant(), Hex.Encode(kp.PublicKey));
        }
    }

    [Fact]
    public void MlDsa65SigVerMatchesAcvp()
    {
        // ACVP sigver cases carry a context string; the SDK always signs with the empty
        // context, so this test drives the same BouncyCastle verifier with the context.
        var cases = Vectors.Get("ml_dsa_65_sigver").Get("cases").AsArray().ToList();
        Assert.Contains(cases, c => c.Get("testPassed").AsBoolean());
        Assert.Contains(cases, c => !c.Get("testPassed").AsBoolean());
        foreach (var c in cases)
        {
            var pk = MLDsaPublicKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_65, Fixtures.Hex(c.Get("pk").AsString()));
            var verifier = new MLDsaSigner(MLDsaParameters.ml_dsa_65, false);
            verifier.Init(false, new ParametersWithContext(pk, Fixtures.Hex(c.Get("context").AsString())));
            var message = Fixtures.Hex(c.Get("message").AsString());
            verifier.BlockUpdate(message, 0, message.Length);
            Assert.Equal(c.Get("testPassed").AsBoolean(), verifier.VerifySignature(Fixtures.Hex(c.Get("signature").AsString())));
        }
    }

    [Fact]
    public void XWingMatchesTheDraftVectors()
    {
        var cases = Vectors.Get("x_wing").Get("cases").AsArray().ToList();
        Assert.NotEmpty(cases);
        foreach (var c in cases)
        {
            var seed = Fixtures.Hex(c.Get("seed").AsString());
            var kp = Crypto.Crypto.XWingKeyPairFromSeed(seed);
            Assert.Equal(c.Get("pk").AsString(), Hex.Encode(kp.PublicKey));

            var enc = Crypto.Crypto.XWingEncapsulateWithRandomness(kp.PublicKey, Fixtures.Hex(c.Get("eseed").AsString()));
            Assert.Equal(c.Get("ct").AsString(), Hex.Encode(enc.Ciphertext));
            Assert.Equal(c.Get("ss").AsString(), Hex.Encode(enc.SharedSecret));

            var dec = Crypto.Crypto.XWingDecapsulate(enc.Ciphertext, seed);
            Assert.Equal(c.Get("ss").AsString(), Hex.Encode(dec.SharedSecret));
            Assert.Equal(kp.PublicKey, dec.RecipientPublicKey);
        }
    }

    [Fact]
    public void XWingRejectsANonContributoryX25519Part()
    {
        var kp = Crypto.Crypto.GenerateXWingKeyPair();
        var enc = Crypto.Crypto.XWingEncapsulate(kp.PublicKey);
        var lowOrder = (byte[])enc.Ciphertext.Clone();
        Array.Clear(lowOrder, Crypto.Crypto.XWingCiphertextLen - 32, 32);
        Assert.Throws<CryptoException>(() => Crypto.Crypto.XWingDecapsulate(lowOrder, kp.PrivateKeySeed));
        Assert.Throws<CryptoException>(() => Crypto.Crypto.XWingDecapsulate(enc.Ciphertext[..^1], kp.PrivateKeySeed));
    }

    [Fact]
    public void XWingWrongKeyGivesAnotherSecret()
    {
        var a = Crypto.Crypto.GenerateXWingKeyPair();
        var b = Crypto.Crypto.GenerateXWingKeyPair();
        var enc = Crypto.Crypto.XWingEncapsulate(a.PublicKey);
        Assert.NotEqual(enc.SharedSecret, Crypto.Crypto.XWingDecapsulate(enc.Ciphertext, b.PrivateKeySeed).SharedSecret);
        Assert.Equal(enc.SharedSecret, Crypto.Crypto.XWingDecapsulate(enc.Ciphertext, a.PrivateKeySeed).SharedSecret);
    }

    [Fact]
    public void Ed25519DomainSignaturesVerifyOnlyBeforeTheSunset()
    {
        // RFC 8032 test 1: empty message.
        var pub = Hex.Decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        var sig = Hex.Decode(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
        var beforeSunset = DateTimeOffset.FromUnixTimeSeconds(Crypto.Crypto.ClassicalSunsetUnix - 1);
        var atSunset = DateTimeOffset.FromUnixTimeSeconds(Crypto.Crypto.ClassicalSunsetUnix);
        Assert.True(Crypto.Crypto.VerifyWithAlgorithmAt("ed25519", [], sig, pub, beforeSunset));
        Assert.False(Crypto.Crypto.VerifyWithAlgorithmAt("ed25519", [1], sig, pub, beforeSunset));
        Assert.Throws<Crypto.Crypto.UnsupportedAlgorithmException>(
            () => Crypto.Crypto.VerifyWithAlgorithmAt("ed25519", [], sig, pub, atSunset));
        Assert.Throws<Crypto.Crypto.UnsupportedAlgorithmException>(
            () => Crypto.Crypto.VerifyWithAlgorithmAt("x_wing", [], sig, pub, beforeSunset));
    }
}
