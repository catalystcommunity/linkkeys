using LinkKeys.LocalRp.Crypto;
using LinkKeys.LocalRp.Tests.TestUtil;
using LinkKeys.LocalRp.Wire;
using static LinkKeys.LocalRp.Wire.Types;

namespace LinkKeys.LocalRp.Tests;

/// <summary>Conformance vectors: <c>callback_box.json</c>.</summary>
public class CallbackBoxConformanceTests
{
    private static List<AeadSuite> ParseAllowedSuites(System.Text.Json.JsonElement c)
    {
        var outSuites = new List<AeadSuite>();
        foreach (var s in c.Get("allowed_suites").AsArray())
        {
            var suite = AeadSuiteExtensions.Parse(s.AsString());
            if (suite is null)
            {
                throw new InvalidOperationException($"unregistered suite id in fixture: {s.AsString()}");
            }

            outSuites.Add(suite.Value);
        }

        return outSuites;
    }

    [Fact]
    public void PositiveCasesOpenViaSdkDependency()
    {
        var d = Fixtures.Load("callback_box.json");
        var cases = d.Get("positive_cases").AsArray().ToList();
        Assert.Equal(2, cases.Count);

        foreach (var c in cases)
        {
            var headerBytes = Fixtures.Hex(c.Get("header_cbor_hex").AsString());
            var ciphertext = Fixtures.Hex(c.Get("ciphertext_hex").AsString());
            var decryptKey = Fixtures.Hex(c.Get("decrypt_private_key_hex").AsString());
            var allowed = ParseAllowedSuites(c);

            var encrypted = new LocalRpEncryptedCallback(headerBytes, ciphertext);
            var opened = LocalRp.OpenLocalRpCallback(encrypted, decryptKey, allowed);

            Assert.Equal(c.Get("suite").AsString(), opened.Header.Suite);
            Assert.Equal(c.Get("fingerprint").AsString(), opened.Header.Fingerprint);
            Assert.Equal(Fixtures.Hex(c.Get("nonce_hex").AsString()), opened.Header.Nonce);
            Assert.Equal(Fixtures.Hex(c.Get("state_hex").AsString()), opened.Header.State);
            Assert.Equal(c.Get("issued_at").AsTime(), opened.Header.IssuedAt);
            Assert.Equal(c.Get("expires_at").AsTime(), opened.Header.ExpiresAt);

            Assert.Equal(c.Get("kem").AsString(), opened.Header.Kem);
            Assert.Equal(Fixtures.Hex(c.Get("kem_ciphertext_hex").AsString()), opened.Header.KemCiphertext);

            var plaintext = Codec.EncodeSignedLocalRpCallbackPayload(opened.SignedPayload);
            Assert.Equal(Fixtures.Hex(c.Get("plaintext_cbor_hex").AsString()), plaintext);
        }
    }

    [Fact]
    public void KemStepMatchesThePublishedSharedSecret()
    {
        var d = Fixtures.Load("callback_box.json");
        foreach (var c in d.Get("positive_cases").AsArray())
        {
            Assert.Equal(Cbor.KeyAlgorithm.Number("x_wing"), c.Get("kem_number").AsLong());
            var ct = Fixtures.Hex(c.Get("kem_ciphertext_hex").AsString());
            var decap = Crypto.Crypto.XWingDecapsulate(ct, Fixtures.Hex(c.Get("decrypt_private_key_hex").AsString()));
            Assert.Equal(c.Get("kem_shared_secret_hex").AsString(), Hex.Encode(decap.SharedSecret));
            Assert.Equal(c.Get("recipient_public_key_hex").AsString(), Hex.Encode(decap.RecipientPublicKey));
            var aad = Fixtures.Hex(c.Get("aad_hex").AsString());
            Assert.Equal(c.Get("kdf_context_hex").AsString() + c.Get("header_cbor_hex").AsString(), Hex.Encode(aad));
        }
    }

    [Fact]
    public void SealWithFixedRandomnessReproducesTheVectorBytes()
    {
        var d = Fixtures.Load("callback_box.json");
        foreach (var c in d.Get("positive_cases").AsArray())
        {
            var signed = Codec.DecodeSignedLocalRpCallbackPayload(Fixtures.Hex(c.Get("plaintext_cbor_hex").AsString()));
            var sealedBox = LocalRp.SealLocalRpCallbackWithRandomness(
                signed,
                AeadSuiteExtensions.Parse(c.Get("suite").AsString())!.Value,
                Fixtures.Hex(c.Get("recipient_public_key_hex").AsString()),
                c.Get("fingerprint").AsString(),
                Fixtures.Hex(c.Get("nonce_hex").AsString()),
                Fixtures.Hex(c.Get("state_hex").AsString()),
                c.Get("issued_at").AsTime(),
                c.Get("expires_at").AsTime(),
                Fixtures.Hex(c.Get("kem_randomness_hex").AsString()),
                Fixtures.Hex(c.Get("aead_nonce_hex").AsString()));
            Assert.Equal(c.Get("header_cbor_hex").AsString(), Hex.Encode(sealedBox.Header));
            Assert.Equal(c.Get("ciphertext_hex").AsString(), Hex.Encode(sealedBox.Ciphertext));
        }
    }

    [Fact]
    public void NegativeCasesFail()
    {
        var d = Fixtures.Load("callback_box.json");
        var cases = d.Get("negative_cases").AsArray().ToList();
        Assert.Equal(17, cases.Count);

        foreach (var c in cases)
        {
            var headerBytes = Fixtures.Hex(c.Get("header_cbor_hex").AsString());
            var ciphertext = Fixtures.Hex(c.Get("ciphertext_hex").AsString());
            var decryptKey = Fixtures.Hex(c.Get("decrypt_private_key_hex").AsString());
            var allowed = ParseAllowedSuites(c);

            var encrypted = new LocalRpEncryptedCallback(headerBytes, ciphertext);
            var name = c.GetOrNull("name")?.AsString() ?? "<unnamed>";
            Assert.False(c.Get("expected_valid").AsBoolean(), name);
            var e = Record.Exception(() => LocalRp.OpenLocalRpCallback(encrypted, decryptKey, allowed));
            Assert.True(e is LocalRpError, $"{name}: expected LocalRpError, got {e?.GetType().Name ?? "success"}");
        }
    }
}
