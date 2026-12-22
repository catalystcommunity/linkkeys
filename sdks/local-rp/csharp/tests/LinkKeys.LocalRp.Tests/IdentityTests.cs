using LinkKeys.LocalRp.Crypto;
using LinkKeys.LocalRp.Tests.TestUtil;
using LinkKeys.LocalRp.Wire;

namespace LinkKeys.LocalRp.Tests;

/// <summary>Unit tests for <see cref="Identity"/> (mirrors the Rust/Go/Java SDKs' own identity-module tests).</summary>
public class IdentityTests
{
    private static Identity.LocalRpKeyMaterial Material() =>
        Identity.GenerateLocalRpIdentity(new Identity.GenerateLocalRpIdentityConfig("Test App", DateTimeOffset.UtcNow));

    [Fact]
    public void GenerateIdentityDefaultsBothSuitesAndTenYearLifetime()
    {
        var identity = Material();
        Assert.Equal(64, identity.Fingerprint.Length);
        Assert.Equal(Crypto.Crypto.Fingerprint(identity.SigningPublicKey), identity.Fingerprint);

        var descriptor = Codec.DecodeLocalRpDescriptor(identity.Descriptor.Descriptor);
        Assert.Equal("Test App", descriptor.AppName);
        Assert.Equal(AeadSuiteExtensions.AllSupported, descriptor.SupportedSuites);
    }

    [Fact]
    public void GenerateIdentityRejectsEmptyAppName() =>
        Assert.Throws<SdkException>(() =>
            Identity.GenerateLocalRpIdentity(new Identity.GenerateLocalRpIdentityConfig("", DateTimeOffset.UtcNow)));

    [Fact]
    public void GenerateIdentityRejectsEmptySuiteList()
    {
        var config = new Identity.GenerateLocalRpIdentityConfig("Test App", DateTimeOffset.UtcNow, SupportedSuites: []);
        Assert.Throws<SdkException>(() => Identity.GenerateLocalRpIdentity(config));
    }

    [Fact]
    public void SigningAndEncryptionKeyByteRoundTrips()
    {
        var key = new byte[32];
        Array.Fill(key, (byte)7);
        Assert.Equal(key, Identity.SigningKeyFromBytes(Identity.SigningKeyToBytes(key)));
        Assert.Equal(key, Identity.EncryptionKeyFromBytes(Identity.EncryptionKeyToBytes(key)));
        Assert.Throws<SdkException>(() => Identity.SigningKeyFromBytes(new byte[31]));
        Assert.Throws<SdkException>(() => Identity.EncryptionKeyFromBytes(new byte[33]));
    }

    [Fact]
    public void FingerprintStringRoundTripValidatesHex()
    {
        var identity = Material();
        var s = Identity.FingerprintToString(identity.Fingerprint);
        Assert.Equal(identity.Fingerprint, Identity.FingerprintFromString(s));
        Assert.Throws<SdkException>(() => Identity.FingerprintFromString("not-hex"));
        Assert.Throws<SdkException>(() => Identity.FingerprintFromString(new string('a', 63)));
    }

    [Fact]
    public void IdentityBundleByteRoundTrip()
    {
        var identity = Material();
        var bytes = Identity.LocalRpIdentityToBytes(identity);
        var roundTripped = Identity.LocalRpIdentityFromBytes(bytes);

        Assert.Equal(identity.SigningPrivateKey, roundTripped.SigningPrivateKey);
        Assert.Equal(identity.SigningPublicKey, roundTripped.SigningPublicKey);
        Assert.Equal(identity.EncryptionPrivateKey, roundTripped.EncryptionPrivateKey);
        Assert.Equal(identity.EncryptionPublicKey, roundTripped.EncryptionPublicKey);
        Assert.Equal(identity.Fingerprint, roundTripped.Fingerprint);
        Assert.Equal(identity.Descriptor.Descriptor, roundTripped.Descriptor.Descriptor);
        Assert.Equal(identity.Descriptor.Signature, roundTripped.Descriptor.Signature);
    }

    [Fact]
    public void IdentityBundleRejectsBadMagicAndTruncation()
    {
        var identity = Material();
        var bytes = Identity.LocalRpIdentityToBytes(identity);
        var badMagic = (byte[])bytes.Clone();
        badMagic[0] ^= 0xff;
        Assert.Throws<SdkException>(() => Identity.LocalRpIdentityFromBytes(badMagic));

        var truncated = bytes[..10];
        Assert.Throws<SdkException>(() => Identity.LocalRpIdentityFromBytes(truncated));
    }

    [Fact]
    public void CheckExpirationsWrapsThresholds()
    {
        var config = new Identity.GenerateLocalRpIdentityConfig("Test App", DateTimeOffset.UtcNow, Lifetime: TimeSpan.FromDays(100));
        var identity = Identity.GenerateLocalRpIdentity(config);

        var status = LinkKeysLocalRp.CheckExpirations(identity, DateTimeOffset.UtcNow);
        Assert.Equal(LocalRp.ExpirationLevel.Notice, status.Level);

        var farFuture = DateTimeOffset.UtcNow + TimeSpan.FromDays(200);
        var expired = LinkKeysLocalRp.CheckExpirations(identity, farFuture);
        Assert.Equal(LocalRp.ExpirationLevel.Expired, expired.Level);
    }

    // -----------------------------------------------------------------
    // PQ identity and re-key on upgrade (D14)
    // -----------------------------------------------------------------

    [Fact]
    public void NewIdentityIsMlDsa65AndXWing()
    {
        var identity = Material();
        var descriptor = Codec.DecodeLocalRpDescriptor(identity.Descriptor.Descriptor);
        Assert.Equal("ml_dsa_65", descriptor.SigningAlgorithm);
        Assert.Equal("x_wing", descriptor.EncryptionAlgorithm);
        Assert.Equal(Crypto.Crypto.MlDsa65PublicKeyLen, identity.SigningPublicKey.Length);
        Assert.Equal(Crypto.Crypto.XWingPublicKeyLen, identity.EncryptionPublicKey.Length);
        Assert.Equal(32, identity.SigningPrivateKey.Length);
        Assert.Equal(32, identity.EncryptionPrivateKey.Length);
        LocalRp.VerifyLocalRpDescriptor(identity.Descriptor, DateTimeOffset.UtcNow, LocalRp.DefaultClockSkewSeconds);
    }

    /// <summary>The identity bundle an older (Ed25519/X25519) SDK wrote: magic LKI1, 32-byte keys, no algorithm fields.</summary>
    private static byte[] ClassicalBundle(out string fingerprint)
    {
        var signingPublic = new byte[32];
        Array.Fill(signingPublic, (byte)0x11);
        fingerprint = Crypto.Crypto.Fingerprint(signingPublic);
        var e = new List<Cbor.Entry>();
        Cbor.PutText(e, "app_name", "Old App");
        Cbor.PutBytes(e, "signing_public_key", signingPublic);
        Cbor.PutBytes(e, "encryption_public_key", new byte[32]);
        Cbor.PutText(e, "fingerprint", fingerprint);
        e.Add(Cbor.EntryOf("supported_suites", Cbor.VArrayOf([Cbor.AeadSuite.Encode("aes-256-gcm")])));
        Cbor.PutTimestamp(e, "created_at", Fixtures.Time("2026-01-01T00:00:00Z"));
        Cbor.PutTimestamp(e, "expires_at", Fixtures.Time("2036-01-01T00:00:00Z"));
        var descriptor = Cbor.Encode(Cbor.VMapOf(e));
        var signed = new List<Cbor.Entry>();
        Cbor.PutBytes(signed, "descriptor", descriptor);
        Cbor.PutBytes(signed, "signature", new byte[64]);
        var signedBytes = Cbor.Encode(Cbor.VMapOf(signed));

        using var stream = new MemoryStream();
        stream.Write("LKI1"u8);
        stream.Write(new byte[32]);
        stream.Write(new byte[32]);
        int len = signedBytes.Length;
        stream.Write([(byte)(len >> 24), (byte)(len >> 16), (byte)(len >> 8), (byte)len]);
        stream.Write(signedBytes);
        return stream.ToArray();
    }

    private static Identity.GenerateLocalRpIdentityConfig NewConfig() => new("Old App", DateTimeOffset.UtcNow);

    [Fact]
    public void ClassicalBundleIsRefusedByTheLoader()
    {
        var bundle = ClassicalBundle(out _);
        Assert.True(Identity.IsClassicalIdentityBundle(bundle));
        var e = Assert.Throws<SdkException>(() => Identity.LocalRpIdentityFromBytes(bundle));
        Assert.Equal(SdkException.ErrorKind.ClassicalIdentity, e.Kind);
    }

    [Fact]
    public void ClassicalBundleIsReKeyed()
    {
        var bundle = ClassicalBundle(out var oldFingerprint);
        var loaded = Identity.LoadOrUpgradeLocalRpIdentity(bundle, NewConfig());
        Assert.True(loaded.Rekeyed);
        Assert.Equal(oldFingerprint, loaded.PreviousFingerprint);
        Assert.NotEqual(oldFingerprint, loaded.Identity.Fingerprint);
        Assert.Equal("ml_dsa_65", Codec.DecodeLocalRpDescriptor(loaded.Identity.Descriptor.Descriptor).SigningAlgorithm);

        // The new bundle loads with no re-key.
        var again = Identity.LoadOrUpgradeLocalRpIdentity(Identity.LocalRpIdentityToBytes(loaded.Identity), NewConfig());
        Assert.False(again.Rekeyed);
        Assert.Equal(loaded.Identity.Fingerprint, again.Identity.Fingerprint);
    }

    [Fact]
    public void MalformedBundleIsNotReKeyed()
    {
        var bytes = Identity.LocalRpIdentityToBytes(Material());
        bytes[^1] ^= 0xff;
        Assert.Throws<SdkException>(() => Identity.LoadOrUpgradeLocalRpIdentity(bytes, NewConfig()));
        Assert.Throws<SdkException>(() => Identity.LoadOrUpgradeLocalRpIdentity([1, 2, 3], NewConfig()));
    }

    [Fact]
    public void BundleWithSeedsThatDoNotMatchIsRefused()
    {
        var bytes = Identity.LocalRpIdentityToBytes(Material());
        bytes[4] ^= 0x01;
        Assert.Throws<SdkException>(() => Identity.LocalRpIdentityFromBytes(bytes));
    }

    [Fact]
    public void IdentityFileIsCreatedThenReKeyedInPlace()
    {
        var dir = Directory.CreateTempSubdirectory("linkkeys-local-rp-identity-");
        try
        {
            var path = Path.Combine(dir.FullName, "identity.bin");

            var created = Identity.LoadOrCreateIdentityFile(path, NewConfig());
            Assert.False(created.Rekeyed);
            Assert.Equal(created.Identity.Fingerprint, Identity.LocalRpIdentityFromBytes(File.ReadAllBytes(path)).Fingerprint);
            if (!OperatingSystem.IsWindows())
            {
                Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(path));
            }

            var reopened = Identity.LoadOrCreateIdentityFile(path, NewConfig());
            Assert.False(reopened.Rekeyed);
            Assert.Equal(created.Identity.Fingerprint, reopened.Identity.Fingerprint);

            File.WriteAllBytes(path, ClassicalBundle(out var oldFingerprint));
            var upgraded = Identity.LoadOrCreateIdentityFile(path, NewConfig());
            Assert.True(upgraded.Rekeyed);
            Assert.Equal(oldFingerprint, upgraded.PreviousFingerprint);
            Assert.Equal(upgraded.Identity.Fingerprint, Identity.LocalRpIdentityFromBytes(File.ReadAllBytes(path)).Fingerprint);
            Assert.Single(Directory.GetFiles(dir.FullName));
        }
        finally
        {
            dir.Delete(recursive: true);
        }
    }

    [Fact]
    public void MalformedIdentityFileIsLeftAlone()
    {
        var dir = Directory.CreateTempSubdirectory("linkkeys-local-rp-identity-");
        try
        {
            var path = Path.Combine(dir.FullName, "identity.bin");
            File.WriteAllBytes(path, [9, 9, 9, 9, 9]);
            Assert.Throws<SdkException>(() => Identity.LoadOrCreateIdentityFile(path, NewConfig()));
            Assert.Equal([9, 9, 9, 9, 9], File.ReadAllBytes(path));
        }
        finally
        {
            dir.Delete(recursive: true);
        }
    }

    [Fact]
    public void ClassicalOrMalformedDescriptorsAreRefused()
    {
        var identity = Material();
        var now = DateTimeOffset.UtcNow;
        var descriptor = Codec.DecodeLocalRpDescriptor(identity.Descriptor.Descriptor);

        LocalRpError Refuse(Func<Types.LocalRpDescriptor, Types.LocalRpDescriptor> mutate)
        {
            var mutated = mutate(descriptor);
            var signed = LocalRp.SignLocalRpDescriptor(mutated, identity.SigningPrivateKey);
            return Assert.Throws<LocalRpError>(() => LocalRp.VerifyLocalRpDescriptor(signed, now, LocalRp.DefaultClockSkewSeconds));
        }

        Assert.Equal(LocalRpError.ErrorKind.UnsupportedAlgorithm, Refuse(d => d with { SigningAlgorithm = "ed25519" }).Kind);
        Assert.Equal(LocalRpError.ErrorKind.UnsupportedAlgorithm, Refuse(d => d with { EncryptionAlgorithm = "x25519" }).Kind);
        Assert.Equal(LocalRpError.ErrorKind.InvalidKeyLength, Refuse(d => d with { EncryptionPublicKey = new byte[32] }).Kind);
        Assert.Equal(LocalRpError.ErrorKind.InvalidKeyLength, Refuse(d => d with { SigningPublicKey = d.SigningPublicKey[..32] }).Kind);
    }
}
