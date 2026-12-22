using LinkKeys.LocalRp.Crypto;
using LinkKeys.LocalRp.Tests.TestUtil;

namespace LinkKeys.LocalRp.Tests;

/// <summary>Conformance vectors: <c>keys.json</c>.</summary>
public class KeysConformanceTests
{
    [Fact]
    public void FingerprintsRoundTripThroughSdkFingerprintHelpers()
    {
        var d = Fixtures.Load("keys.json");

        foreach (var node in new[] { d.Get("local_rp").Get("signing"), d.Get("domain_signing_key") })
        {
            var seed = Fixtures.Hex(node.Get("seed_hex").AsString());
            var expectedPublic = Fixtures.Hex(node.Get("public_key_hex").AsString());
            var expectedFp = node.Get("fingerprint_hex").AsString();

            // The FIPS 204 seed gives exactly the fixture's public key.
            Assert.Equal(expectedPublic, Crypto.Crypto.MlDsa65KeyPairFromSeed(seed).PublicKey);
            Assert.Equal(Crypto.Crypto.MlDsa65PublicKeyLen, expectedPublic.Length);
            Assert.Equal(Crypto.Crypto.MlDsa65, node.Get("algorithm").AsString());

            var computed = Crypto.Crypto.Fingerprint(expectedPublic);
            Assert.Equal(expectedFp, computed);

            // Round-trip through the SDK's own fingerprint string helpers.
            var s = Identity.FingerprintToString(computed);
            Assert.Equal(expectedFp, Identity.FingerprintFromString(s));

            Assert.Equal(32, seed.Length);
        }

        // FingerprintFromString must reject non-fingerprint strings even when they
        // happen to be valid hex of the wrong length.
        Assert.Throws<SdkException>(() => Identity.FingerprintFromString("deadbeef"));
    }

    [Fact]
    public void XWingPublicKeysDeriveFromSeeds()
    {
        var d = Fixtures.Load("keys.json");
        foreach (var node in new[] { d.Get("local_rp").Get("encryption"), d.Get("domain_encryption_recipient") })
        {
            var seed = Fixtures.Hex(node.Get("private_key_hex").AsString());
            var expectedPublic = Fixtures.Hex(node.Get("public_key_hex").AsString());
            Assert.Equal(32, seed.Length);
            Assert.Equal(expectedPublic, Crypto.Crypto.XWingKeyPairFromSeed(seed).PublicKey);
            Assert.Equal(Crypto.Crypto.XWing, node.Get("algorithm").AsString());
        }
    }
}
