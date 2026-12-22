using LinkKeys.LocalRp.Wire;
using static LinkKeys.LocalRp.Wire.Types;

namespace LinkKeys.LocalRp;

/// <summary>
/// <c>generate_local_rp_identity</c> and the raw-byte storage helpers (design doc: "SDK
/// API Shape", "Byte Storage Helpers").
///
/// <para>A local RP identity is one ML-DSA-65 signing key pair, one X-Wing encryption
/// key pair, and a self-signed <see cref="SignedLocalRpDescriptor"/> that binds them.
/// Each private key is a 32-byte seed. A new identity has a new fingerprint, and every
/// LinkKeys domain must approve it again.</para>
///
/// <para><b>Re-key on upgrade (D14).</b> An identity stored by an older SDK has classical
/// keys (Ed25519, X25519). LinkKeys refuses them. <see cref="LoadOrUpgradeLocalRpIdentity"/>
/// and <see cref="LoadOrCreateIdentityFile"/> make a new PQ identity for such a stored
/// identity. The operator approves the new fingerprint again.</para>
///
/// <para>Security note: the private key fields in <see cref="LocalRpKeyMaterial"/>
/// control this app's local RP identity. A person who has them can sign login requests
/// and redeem claim tickets as this app. Keep them with the same care as a database
/// credential or an API key.</para>
/// </summary>
public static class Identity
{
    /// <summary>Default local RP key lifetime: 10 years (design doc: "Default lifetime: 10 years").</summary>
    public static readonly TimeSpan DefaultLifetime = TimeSpan.FromDays(3650);

    /// <summary>Input to <see cref="GenerateLocalRpIdentity"/>.</summary>
    /// <param name="AppName">Display name on the IDP's consent screen. Display and audit data only, not identity.</param>
    /// <param name="Now">The current time. This class never reads the system clock.</param>
    /// <param name="LocalDomainHint">Optional local domain or origin hint. Display and audit data only.</param>
    /// <param name="SupportedSuites">AEAD suites this app can decrypt callbacks with, in preference order. Defaults to both registry suites.</param>
    /// <param name="Lifetime">Key and descriptor lifetime from <paramref name="Now"/>. Defaults to <see cref="DefaultLifetime"/>.</param>
    public sealed record GenerateLocalRpIdentityConfig(
        string AppName,
        DateTimeOffset Now,
        string? LocalDomainHint = null,
        IReadOnlyList<string>? SupportedSuites = null,
        TimeSpan? Lifetime = null);

    /// <summary>
    /// A local RP's full key material: the signing key pair (ML-DSA-65), the encryption
    /// key pair (X-Wing), the self-signed descriptor that binds them, and the identity
    /// fingerprint. The private keys are 32-byte seeds.
    /// </summary>
    public sealed record LocalRpKeyMaterial(
        byte[] SigningPrivateKey,
        byte[] SigningPublicKey,
        byte[] EncryptionPrivateKey,
        byte[] EncryptionPublicKey,
        SignedLocalRpDescriptor Descriptor,
        string Fingerprint);

    /// <summary>
    /// <c>generate_local_rp_identity(config) -&gt; LocalRpKeyMaterial</c>. Makes a new
    /// ML-DSA-65 signing key pair and a separate X-Wing encryption key pair, then builds
    /// and self-signs the descriptor that binds them.
    /// </summary>
    public static LocalRpKeyMaterial GenerateLocalRpIdentity(GenerateLocalRpIdentityConfig config)
    {
        if (string.IsNullOrWhiteSpace(config.AppName))
        {
            throw new SdkException(SdkException.ErrorKind.InvalidInput, "app_name must not be empty");
        }

        var suites = config.SupportedSuites ?? Crypto.AeadSuiteExtensions.AllSupported;
        if (suites.Count == 0)
        {
            throw new SdkException(SdkException.ErrorKind.InvalidInput, "supported_suites must not be empty");
        }

        var signing = Crypto.Crypto.GenerateMlDsa65KeyPair();
        var encryption = Crypto.Crypto.GenerateXWingKeyPair();

        var lifetime = config.Lifetime ?? DefaultLifetime;
        var descriptor = LocalRp.BuildLocalRpDescriptor(
            config.AppName, config.LocalDomainHint, signing.PublicKey, encryption.PublicKey, suites, config.Now,
            config.Now + lifetime);
        var signedDescriptor = LocalRp.SignLocalRpDescriptor(descriptor, signing.PrivateKeySeed);

        return new LocalRpKeyMaterial(
            signing.PrivateKeySeed, signing.PublicKey, encryption.PrivateKeySeed, encryption.PublicKey, signedDescriptor,
            descriptor.Fingerprint);
    }

    // -----------------------------------------------------------------
    // Byte storage helpers (design doc: "Byte Storage Helpers")
    // -----------------------------------------------------------------

    public static byte[] SigningKeyToBytes(byte[] key) => (byte[])key.Clone();

    public static byte[] SigningKeyFromBytes(byte[] bytes)
    {
        if (bytes.Length != Crypto.Crypto.PrivateKeySeedLen)
        {
            throw new SdkException(SdkException.ErrorKind.InvalidInput, $"signing key must be 32 bytes, got {bytes.Length}");
        }

        return (byte[])bytes.Clone();
    }

    public static byte[] EncryptionKeyToBytes(byte[] key) => (byte[])key.Clone();

    public static byte[] EncryptionKeyFromBytes(byte[] bytes)
    {
        if (bytes.Length != Crypto.Crypto.PrivateKeySeedLen)
        {
            throw new SdkException(SdkException.ErrorKind.InvalidInput, $"encryption key must be 32 bytes, got {bytes.Length}");
        }

        return (byte[])bytes.Clone();
    }

    /// <summary>The canonical fingerprint string form. The fingerprint is already a hex string, so this returns it unchanged.</summary>
    public static string FingerprintToString(string fingerprint) => fingerprint;

    /// <summary>Parse and check a fingerprint string: exactly 64 hex characters (a SHA-256 digest), returned in lowercase.</summary>
    public static string FingerprintFromString(string s)
    {
        if (!Dns.Dns.IsValidFingerprint(s))
        {
            throw new SdkException(SdkException.ErrorKind.InvalidInput, $"not a valid fingerprint (want 64 hex chars): {s}");
        }

        return s.ToLowerInvariant();
    }

    /// <summary>
    /// Magic prefix of the PQ identity bundle. An SDK-local storage format, not a protocol
    /// wire format. <c>LKI1</c> was the classical (Ed25519/X25519) bundle of older SDKs.
    /// </summary>
    private static readonly byte[] IdentityBundleMagic = "LKI2"u8.ToArray();

    private static readonly byte[] ClassicalIdentityBundleMagic = "LKI1"u8.ToArray();

    private const int HeaderLen = 4 + 32 + 32 + 4;

    /// <summary>
    /// <c>local_rp_identity_to_bytes(identity) -&gt; bytes</c>. Layout:
    /// <c>"LKI2" || signing_seed(32) || encryption_seed(32) || descriptor_len(4, BE) || descriptor_cbor</c>.
    /// </summary>
    public static byte[] LocalRpIdentityToBytes(LocalRpKeyMaterial identity)
    {
        var descriptorBytes = Codec.EncodeSignedLocalRpDescriptor(identity.Descriptor);
        using var stream = new MemoryStream(HeaderLen + descriptorBytes.Length);
        stream.Write(IdentityBundleMagic);
        stream.Write(identity.SigningPrivateKey);
        stream.Write(identity.EncryptionPrivateKey);
        int len = descriptorBytes.Length;
        stream.Write([(byte)(len >> 24), (byte)(len >> 16), (byte)(len >> 8), (byte)len]);
        stream.Write(descriptorBytes);
        return stream.ToArray();
    }

    /// <summary>True when <paramref name="bytes"/> is a classical identity bundle of an older SDK (D14).</summary>
    public static bool IsClassicalIdentityBundle(byte[] bytes) =>
        bytes.Length >= 4 && bytes.AsSpan(0, 4).SequenceEqual(ClassicalIdentityBundleMagic);

    /// <summary>
    /// <c>local_rp_identity_from_bytes(bytes) -&gt; LocalRpIdentity</c>, the inverse of
    /// <see cref="LocalRpIdentityToBytes"/>. It reads the public keys and the fingerprint
    /// from the embedded descriptor, and checks that the seeds give those public keys.
    /// It does no signature or expiry check.
    /// </summary>
    /// <exception cref="SdkException">
    /// Kind <see cref="SdkException.ErrorKind.ClassicalIdentity"/> for a classical bundle
    /// (use <see cref="LoadOrUpgradeLocalRpIdentity"/>), and
    /// <see cref="SdkException.ErrorKind.InvalidInput"/> for a malformed bundle.
    /// </exception>
    public static LocalRpKeyMaterial LocalRpIdentityFromBytes(byte[] bytes)
    {
        if (IsClassicalIdentityBundle(bytes))
        {
            throw new SdkException(
                SdkException.ErrorKind.ClassicalIdentity,
                "identity bundle has classical keys (Ed25519/X25519); make a new identity and register it again");
        }

        if (bytes.Length < HeaderLen)
        {
            throw new SdkException(SdkException.ErrorKind.InvalidInput, "identity bundle too short");
        }

        if (!bytes.AsSpan(0, 4).SequenceEqual(IdentityBundleMagic))
        {
            throw new SdkException(SdkException.ErrorKind.InvalidInput, "identity bundle has an unrecognized magic prefix");
        }

        var signingPrivateKey = bytes[4..36];
        var encryptionPrivateKey = bytes[36..68];
        long descriptorLen = ((long)bytes[68] << 24) | ((long)bytes[69] << 16) | ((long)bytes[70] << 8) | bytes[71];
        if (HeaderLen + descriptorLen != bytes.Length)
        {
            throw new SdkException(SdkException.ErrorKind.InvalidInput, "identity bundle descriptor length does not match the bundle");
        }

        SignedLocalRpDescriptor signedDescriptor;
        LocalRpDescriptor descriptor;
        try
        {
            signedDescriptor = Codec.DecodeSignedLocalRpDescriptor(bytes[HeaderLen..]);
            descriptor = Codec.DecodeLocalRpDescriptor(signedDescriptor.Descriptor);
        }
        catch (Cbor.CborDecodeException e)
        {
            throw new SdkException(SdkException.ErrorKind.InvalidInput, $"identity bundle descriptor did not decode: {e.Message}", e);
        }

        if (descriptor.SigningAlgorithm != LocalRp.LocalRpSigningAlgorithm
            || descriptor.EncryptionAlgorithm != LocalRp.LocalRpEncryptionAlgorithm)
        {
            throw new SdkException(SdkException.ErrorKind.ClassicalIdentity, "identity descriptor does not use ML-DSA-65 and X-Wing");
        }

        if (!Crypto.Crypto.MlDsa65KeyPairFromSeed(signingPrivateKey).PublicKey.AsSpan().SequenceEqual(descriptor.SigningPublicKey)
            || !Crypto.Crypto.XWingKeyPairFromSeed(encryptionPrivateKey).PublicKey.AsSpan().SequenceEqual(descriptor.EncryptionPublicKey))
        {
            throw new SdkException(SdkException.ErrorKind.InvalidInput, "identity bundle seeds do not match the descriptor keys");
        }

        return new LocalRpKeyMaterial(
            signingPrivateKey, descriptor.SigningPublicKey, encryptionPrivateKey, descriptor.EncryptionPublicKey,
            signedDescriptor, descriptor.Fingerprint);
    }

    // -----------------------------------------------------------------
    // Re-key on upgrade (D14)
    // -----------------------------------------------------------------

    /// <summary>The result of <see cref="LoadOrUpgradeLocalRpIdentity"/>.</summary>
    /// <param name="Identity">The identity to use.</param>
    /// <param name="Rekeyed">True when the stored identity was classical and this is a new PQ identity. Save it, and register it again at each LinkKeys domain.</param>
    /// <param name="PreviousFingerprint">The fingerprint of the classical identity, when <paramref name="Rekeyed"/> is true and it was readable. Give it to the operator, who can revoke it.</param>
    public sealed record LoadedIdentity(LocalRpKeyMaterial Identity, bool Rekeyed, string? PreviousFingerprint);

    /// <summary>
    /// Load a stored identity bundle. If it is a classical bundle of an older SDK, make a
    /// new PQ identity from <paramref name="newIdentityConfig"/> and return it with
    /// <see cref="LoadedIdentity.Rekeyed"/> = <c>true</c>. The caller saves the new bundle
    /// BEFORE it deletes or replaces the old one. A malformed bundle is an error, not a
    /// re-key: this method never replaces an identity that it cannot identify as classical.
    /// </summary>
    public static LoadedIdentity LoadOrUpgradeLocalRpIdentity(byte[] stored, GenerateLocalRpIdentityConfig newIdentityConfig)
    {
        if (!IsClassicalIdentityBundle(stored))
        {
            return new LoadedIdentity(LocalRpIdentityFromBytes(stored), false, null);
        }

        return new LoadedIdentity(GenerateLocalRpIdentity(newIdentityConfig), true, ClassicalFingerprint(stored));
    }

    /// <summary>
    /// Load the identity at <paramref name="path"/>, or make one when the file does not
    /// exist. A classical identity file is replaced by a new PQ identity: the new bundle
    /// is written to a temporary file in the same directory, flushed to disk, and then
    /// moved over the old file in one atomic rename. Thus the old file stays until the
    /// new one is saved. The file mode is owner read/write only on Unix.
    /// </summary>
    public static LoadedIdentity LoadOrCreateIdentityFile(string path, GenerateLocalRpIdentityConfig newIdentityConfig)
    {
        if (!File.Exists(path))
        {
            var created = GenerateLocalRpIdentity(newIdentityConfig);
            SaveIdentityFileAtomically(path, created);
            return new LoadedIdentity(created, false, null);
        }

        var loaded = LoadOrUpgradeLocalRpIdentity(File.ReadAllBytes(path), newIdentityConfig);
        if (loaded.Rekeyed)
        {
            SaveIdentityFileAtomically(path, loaded.Identity);
        }

        return loaded;
    }

    private static void SaveIdentityFileAtomically(string path, LocalRpKeyMaterial identity)
    {
        var full = Path.GetFullPath(path);
        var tmp = Path.Combine(Path.GetDirectoryName(full)!, $".{Path.GetFileName(full)}.{Guid.NewGuid():N}.tmp");
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        try
        {
            using (var stream = new FileStream(tmp, options))
            {
                stream.Write(LocalRpIdentityToBytes(identity));
                stream.Flush(flushToDisk: true);
            }

            File.Move(tmp, full, overwrite: true);
        }
        catch
        {
            File.Delete(tmp);
            throw;
        }
    }

    /// <summary>The fingerprint inside a classical bundle's descriptor, or null when it cannot be read.</summary>
    private static string? ClassicalFingerprint(byte[] stored)
    {
        if (stored.Length < HeaderLen)
        {
            return null;
        }

        try
        {
            var signed = Cbor.Decode(stored[HeaderLen..]);
            var descriptorBytes = Cbor.MapGet(signed, "descriptor");
            if (descriptorBytes is null)
            {
                return null;
            }

            var descriptor = Cbor.Decode(Cbor.AsBytes(descriptorBytes));
            var fingerprint = Cbor.MapGet(descriptor, "fingerprint");
            return fingerprint is null ? null : Cbor.AsText(fingerprint);
        }
        catch (Cbor.CborDecodeException)
        {
            return null;
        }
    }
}
