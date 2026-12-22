using LinkKeys.LocalRp.Crypto;
using LinkKeys.LocalRp.Tests.TestUtil;

namespace LinkKeys.LocalRp.Tests;

/// <summary>Conformance vectors: <c>envelopes.json</c> — the four signature contexts.</summary>
public class EnvelopesConformanceTests
{
    private static void CheckCase(System.Text.Json.JsonElement c, bool expectValid)
    {
        var context = c.Get("context").AsString();
        var payload = Fixtures.Hex(c.Get("payload_cbor_hex").AsString());
        var expectedSigInput = Fixtures.Hex(c.Get("signature_input_cbor_hex").AsString());
        var signature = Fixtures.Hex(c.Get("signature_hex").AsString());
        var verifyKey = Fixtures.Hex(c.Get("verify_key_hex").AsString());

        var computedSigInput = LocalRp.EnvelopeSignatureInput(context, payload);
        Assert.Equal(expectedSigInput, computedSigInput);

        var valid = Crypto.Crypto.VerifyMlDsa65(computedSigInput, signature, verifyKey);
        Assert.Equal(expectValid, valid);
    }

    [Fact]
    public void PositiveCasesVerify()
    {
        var d = Fixtures.Load("envelopes.json");
        var cases = d.Get("cases").AsArray().ToList();
        Assert.Equal(4, cases.Count);
        foreach (var c in cases)
        {
            Assert.True(c.Get("expected_valid").AsBoolean());
            CheckCase(c, true);
        }
    }

    [Fact]
    public void NegativeCasesFail()
    {
        var d = Fixtures.Load("envelopes.json");
        var cases = d.Get("negative_cases").AsArray().ToList();
        Assert.Equal(20, cases.Count);
        foreach (var c in cases)
        {
            Assert.False(c.Get("expected_valid").AsBoolean());
            CheckCase(c, false);
        }
    }

    [Fact]
    public void DeterministicSignerReproducesTheLocalRpSignedVectors()
    {
        // The generator signs with the FIPS 204 deterministic variant. With the same
        // seed and the deterministic mode, this SDK's signer gives the same bytes.
        var keys = Fixtures.Load("keys.json");
        var seed = Fixtures.Hex(keys.Get("local_rp").Get("signing").Get("seed_hex").AsString());
        var d = Fixtures.Load("envelopes.json");
        foreach (var c in d.Get("cases").AsArray().Where(c => c.Get("structure").AsString() != "callback_payload"))
        {
            var sigInput = Fixtures.Hex(c.Get("signature_input_cbor_hex").AsString());
            Assert.Equal(c.Get("signature_hex").AsString(), Hex.Encode(Crypto.Crypto.SignMlDsa65(sigInput, seed, deterministic: true)));
        }
    }

    [Fact]
    public void HedgedSignaturesDifferAndVerify()
    {
        var keys = Fixtures.Load("keys.json").Get("local_rp").Get("signing");
        var seed = Fixtures.Hex(keys.Get("seed_hex").AsString());
        var pub = Fixtures.Hex(keys.Get("public_key_hex").AsString());
        var message = "hedged"u8.ToArray();
        var a = Crypto.Crypto.SignMlDsa65(message, seed);
        var b = Crypto.Crypto.SignMlDsa65(message, seed);
        Assert.NotEqual(a, b);
        Assert.Equal(Crypto.Crypto.MlDsa65SignatureLen, a.Length);
        Assert.True(Crypto.Crypto.VerifyMlDsa65(message, a, pub));
        Assert.True(Crypto.Crypto.VerifyMlDsa65(message, b, pub));
    }

    [Fact]
    public void ContextStringsMatchTheFourConstants()
    {
        var d = Fixtures.Load("envelopes.json").Get("context_strings");
        Assert.Equal(LocalRp.CtxLocalRpDescriptor, d.Get("descriptor").AsString());
        Assert.Equal(LocalRp.CtxLocalRpLoginRequest, d.Get("login_request").AsString());
        Assert.Equal(LocalRp.CtxLocalRpCallback, d.Get("callback_payload").AsString());
        Assert.Equal(LocalRp.CtxLocalRpTicketRedemption, d.Get("ticket_redemption").AsString());
    }
}
