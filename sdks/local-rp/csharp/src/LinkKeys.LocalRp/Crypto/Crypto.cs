using System.Security.Cryptography;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;
using Org.BouncyCastle.Math.EC.Rfc7748;
using Org.BouncyCastle.Math.EC.Rfc8032;
using Org.BouncyCastle.Security;

namespace LinkKeys.LocalRp.Crypto;

/// <summary>
/// The crypto primitives of this SDK. It mirrors <c>crates/liblinkkeys/src/crypto.rs</c>.
///
/// <para><b>Asymmetric algorithms.</b> Signatures are ML-DSA-65 (FIPS 204, pure mode,
/// empty context). Encryption is the X-Wing hybrid KEM
/// (draft-connolly-cfrg-xwing-kem-06: ML-KEM-768 + X25519 + SHA3-256). Each private key
/// is a 32-byte seed. .NET 8 has no ML-DSA, ML-KEM, X25519 or Ed25519, so these come
/// from <a href="https://www.bouncycastle.org/">BouncyCastle.Cryptography</a> (pinned in
/// the csproj). BouncyCastle has ML-KEM-768 but no X-Wing, so <see cref="XWingEncapsulate"/>
/// and <see cref="XWingDecapsulate"/> build X-Wing from ML-KEM-768, X25519, SHAKE256 and
/// SHA3-256 exactly as the draft specifies. The X-Wing test vectors of the draft
/// (<c>crates/liblinkkeys/tests/data/pq_known_answers.json</c>) prove this.</para>
///
/// <para><b>Classical keys.</b> A domain can still sign with Ed25519 until
/// <see cref="ClassicalSunsetUnix"/> (2027-01-21). <see cref="VerifyWithAlgorithm"/>
/// accepts an Ed25519 domain signature only before that instant, the same as
/// liblinkkeys. This SDK never makes Ed25519 or X25519 keys.</para>
///
/// <para><b>Symmetric algorithms.</b> The BCL supplies <see cref="AesGcm"/>,
/// <see cref="System.Security.Cryptography.ChaCha20Poly1305"/>, <see cref="HKDF"/>,
/// <see cref="SHA256"/> and <see cref="RandomNumberGenerator"/>.</para>
/// </summary>
public static class Crypto
{
    /// <summary>ML-DSA-65 public key length (FIPS 204).</summary>
    public const int MlDsa65PublicKeyLen = 1952;

    /// <summary>ML-DSA-65 signature length (FIPS 204).</summary>
    public const int MlDsa65SignatureLen = 3309;

    /// <summary>X-Wing public key length: ML-KEM-768 public key (1184) + X25519 public key (32).</summary>
    public const int XWingPublicKeyLen = 1216;

    /// <summary>X-Wing ciphertext length: ML-KEM-768 ciphertext (1088) + X25519 ephemeral public key (32).</summary>
    public const int XWingCiphertextLen = 1120;

    /// <summary>Every private key (ML-DSA-65 and X-Wing) is a 32-byte seed.</summary>
    public const int PrivateKeySeedLen = 32;

    /// <summary>
    /// End of the classical migration window, 2027-01-21T00:00:00Z. From this instant no
    /// verifier accepts an Ed25519 signature (liblinkkeys <c>CLASSICAL_SUNSET_UNIX</c>).
    /// </summary>
    public const long ClassicalSunsetUnix = 1_800_489_600;

    /// <summary>The <c>KeyAlgorithm</c> label of ML-DSA-65.</summary>
    public const string MlDsa65 = "ml_dsa_65";

    /// <summary>The <c>KeyAlgorithm</c> label of X-Wing.</summary>
    public const string XWing = "x_wing";

    /// <summary>The <c>KeyAlgorithm</c> label of Ed25519 (verification only, before the sunset).</summary>
    public const string Ed25519Label = "ed25519";

    private const int MlKem768PublicKeyLen = 1184;
    private const int MlKem768CiphertextLen = 1088;

    /// <summary>X-Wing combiner label <c>\.//^\</c> (draft-06 §5.3).</summary>
    private static readonly byte[] XWingLabel = [0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c];

    // -----------------------------------------------------------------
    // Fingerprint / randomness
    // -----------------------------------------------------------------

    /// <summary><c>sha256(public_key_bytes)</c>, lowercase hex. This is the LinkKeys fingerprint format everywhere.</summary>
    public static string Fingerprint(byte[] publicKeyBytes) => Hex.Encode(SHA256.HashData(publicKeyBytes));

    /// <summary>CSPRNG bytes (<see cref="RandomNumberGenerator"/>).</summary>
    public static byte[] RandomBytes(int length) => RandomNumberGenerator.GetBytes(length);

    private static void RequireLen(byte[] b, int len, string what)
    {
        if (b.Length != len)
        {
            throw new CryptoException($"{what} must be {len} bytes, got {b.Length}");
        }
    }

    /// <summary>True while classical (Ed25519) signatures are still accepted at <paramref name="now"/>.</summary>
    public static bool ClassicalAcceptedAt(DateTimeOffset now) => now.ToUnixTimeSeconds() < ClassicalSunsetUnix;

    // -----------------------------------------------------------------
    // ML-DSA-65
    // -----------------------------------------------------------------

    /// <summary>A signing key pair: the 1952-byte public key and the 32-byte seed.</summary>
    public sealed record SigningKeyPair(byte[] PublicKey, byte[] PrivateKeySeed);

    /// <summary>Make a new ML-DSA-65 key pair from a fresh 32-byte seed.</summary>
    public static SigningKeyPair GenerateMlDsa65KeyPair() => MlDsa65KeyPairFromSeed(RandomBytes(PrivateKeySeedLen));

    /// <summary>Derive the ML-DSA-65 key pair of a 32-byte seed (FIPS 204 <c>ML-DSA.KeyGen_internal(xi)</c>). Deterministic.</summary>
    public static SigningKeyPair MlDsa65KeyPairFromSeed(byte[] seed)
    {
        RequireLen(seed, PrivateKeySeedLen, "ML-DSA-65 seed");
        var sk = MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_65, seed);
        return new SigningKeyPair(sk.GetPublicKeyEncoded(), (byte[])seed.Clone());
    }

    /// <summary>
    /// Sign <paramref name="message"/> with ML-DSA-65 in hedged mode (fresh randomness for
    /// each signature), empty context. Returns a 3309-byte signature.
    /// </summary>
    public static byte[] SignMlDsa65(byte[] message, byte[] privateKeySeed) =>
        SignMlDsa65(message, privateKeySeed, deterministic: false);

    /// <summary>
    /// <see cref="SignMlDsa65(byte[], byte[])"/> with a mode switch. Use
    /// <paramref name="deterministic"/> = <c>true</c> (FIPS 204 deterministic variant,
    /// <c>rnd</c> = 32 zero bytes) only in tests that compare with the conformance vectors.
    /// </summary>
    public static byte[] SignMlDsa65(byte[] message, byte[] privateKeySeed, bool deterministic)
    {
        RequireLen(privateKeySeed, PrivateKeySeedLen, "ML-DSA-65 seed");
        var sk = MLDsaPrivateKeyParameters.FromSeed(MLDsaParameters.ml_dsa_65, privateKeySeed);
        var signer = new MLDsaSigner(MLDsaParameters.ml_dsa_65, deterministic);
        signer.Init(true, deterministic ? sk : new ParametersWithRandom(sk, new SecureRandom()));
        signer.BlockUpdate(message, 0, message.Length);
        return signer.GenerateSignature();
    }

    /// <summary>
    /// Verify an ML-DSA-65 signature (pure, empty context). It accepts hedged and
    /// deterministic signatures. Never throws: every failure returns <c>false</c>.
    /// </summary>
    public static bool VerifyMlDsa65(byte[] message, byte[] signature, byte[] publicKey)
    {
        if (publicKey.Length != MlDsa65PublicKeyLen || signature.Length != MlDsa65SignatureLen)
        {
            return false;
        }

        try
        {
            var pk = MLDsaPublicKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_65, publicKey);
            var verifier = new MLDsaSigner(MLDsaParameters.ml_dsa_65, false);
            verifier.Init(false, pk);
            verifier.BlockUpdate(message, 0, message.Length);
            return verifier.VerifySignature(signature);
        }
        catch (Exception e) when (e is ArgumentException or InvalidOperationException)
        {
            return false;
        }
    }

    // -----------------------------------------------------------------
    // Ed25519 (verification of classical domain keys, before the sunset)
    // -----------------------------------------------------------------

    /// <summary>
    /// Verify an Ed25519 signature. Never throws: every failure returns <c>false</c>.
    /// Only <see cref="VerifyWithAlgorithm"/> calls this, and only before the sunset.
    /// </summary>
    private static bool VerifyEd25519(byte[] message, byte[] signature, byte[] publicKey)
    {
        if (publicKey.Length != Ed25519.PublicKeySize || signature.Length != Ed25519.SignatureSize)
        {
            return false;
        }

        try
        {
            if (!Ed25519.ValidatePublicKeyFull(publicKey, 0))
            {
                return false;
            }

            return Ed25519.Verify(signature, 0, publicKey, 0, message, 0, message.Length);
        }
        catch (ArgumentException)
        {
            return false;
        }
    }

    /// <summary>
    /// Verify a signature made by a key with the <c>KeyAlgorithm</c> label
    /// <paramref name="algorithm"/>, at the current instant. <c>ml_dsa_65</c> always;
    /// <c>ed25519</c> only before <see cref="ClassicalSunsetUnix"/>. Any other label is
    /// <see cref="UnsupportedAlgorithmException"/>. A bad signature returns <c>false</c>.
    /// </summary>
    public static bool VerifyWithAlgorithm(string algorithm, byte[] message, byte[] signature, byte[] publicKey) =>
        VerifyWithAlgorithmAt(algorithm, message, signature, publicKey, DateTimeOffset.UtcNow);

    /// <summary><see cref="VerifyWithAlgorithm"/> at an explicit instant <paramref name="now"/>.</summary>
    public static bool VerifyWithAlgorithmAt(
        string algorithm, byte[] message, byte[] signature, byte[] publicKey, DateTimeOffset now) => algorithm switch
    {
        MlDsa65 => VerifyMlDsa65(message, signature, publicKey),
        Ed25519Label when ClassicalAcceptedAt(now) => VerifyEd25519(message, signature, publicKey),
        Ed25519Label => throw new UnsupportedAlgorithmException("ed25519 (classical sunset passed)"),
        _ => throw new UnsupportedAlgorithmException(algorithm),
    };

    /// <summary>A key algorithm label that this SDK cannot use for the operation.</summary>
    public sealed class UnsupportedAlgorithmException(string algorithm)
        : CryptoException($"unsupported algorithm: {algorithm}")
    {
        public string Algorithm { get; } = algorithm;
    }

    // -----------------------------------------------------------------
    // X-Wing KEM (draft-connolly-cfrg-xwing-kem-06)
    // -----------------------------------------------------------------

    /// <summary>A KEM key pair: the 1216-byte X-Wing public key and the 32-byte seed.</summary>
    public sealed record KemKeyPair(byte[] PublicKey, byte[] PrivateKeySeed);

    /// <summary>The result of an encapsulation: the 1120-byte ciphertext and the 32-byte shared secret.</summary>
    public sealed record KemEncapsulation(byte[] Ciphertext, byte[] SharedSecret);

    private sealed record ExpandedXWingKey(MLKemPrivateKeyParameters MlKem, byte[] X25519Private, byte[] PublicKey);

    /// <summary>Make a new X-Wing key pair from a fresh 32-byte seed. A dedicated key, never derived from a signing key.</summary>
    public static KemKeyPair GenerateXWingKeyPair() => XWingKeyPairFromSeed(RandomBytes(PrivateKeySeedLen));

    /// <summary>Derive the X-Wing key pair of a 32-byte seed. Deterministic.</summary>
    public static KemKeyPair XWingKeyPairFromSeed(byte[] seed)
    {
        var expanded = ExpandXWingSeed(seed);
        return new KemKeyPair(expanded.PublicKey, (byte[])seed.Clone());
    }

    /// <summary>
    /// draft-06 §5.2 <c>expandDecapsulationKey</c>: <c>SHAKE256(seed, 96) = d || z || sk_X</c>,
    /// ML-KEM-768 key from <c>(d, z)</c>, X25519 public key from <c>sk_X</c>.
    /// </summary>
    private static ExpandedXWingKey ExpandXWingSeed(byte[] seed)
    {
        RequireLen(seed, PrivateKeySeedLen, "X-Wing seed");
        var shake = new ShakeDigest(256);
        shake.BlockUpdate(seed, 0, seed.Length);
        var expanded = new byte[96];
        shake.OutputFinal(expanded, 0, expanded.Length);

        var mlKem = MLKemPrivateKeyParameters.FromSeed(MLKemParameters.ml_kem_768, expanded[..64]);
        var skX = expanded[64..96];
        var pkX = new byte[X25519.PointSize];
        X25519.ScalarMultBase(skX, 0, pkX, 0);

        var pk = new byte[XWingPublicKeyLen];
        mlKem.GetPublicKeyEncoded().CopyTo(pk, 0);
        pkX.CopyTo(pk, MlKem768PublicKeyLen);
        CryptographicOperations.ZeroMemory(expanded);
        return new ExpandedXWingKey(mlKem, skX, pk);
    }

    /// <summary>draft-06 §5.3 combiner: <c>SHA3-256(ss_M || ss_X || ct_X || pk_X || label)</c>.</summary>
    private static byte[] XWingCombiner(byte[] ssM, byte[] ssX, byte[] ctX, byte[] pkX)
    {
        var sha3 = new Sha3Digest(256);
        foreach (var part in new[] { ssM, ssX, ctX, pkX, XWingLabel })
        {
            sha3.BlockUpdate(part, 0, part.Length);
        }

        var ss = new byte[32];
        sha3.DoFinal(ss, 0);
        return ss;
    }

    /// <summary>Encapsulate to an X-Wing public key with fresh randomness.</summary>
    public static KemEncapsulation XWingEncapsulate(byte[] recipientPublicKey) =>
        XWingEncapsulateWithRandomness(recipientPublicKey, RandomBytes(64));

    /// <summary>
    /// Encapsulate with the caller's 64 bytes of randomness (the draft's <c>eseed</c>:
    /// <c>m || ek_X</c>). Production code calls <see cref="XWingEncapsulate"/>; this
    /// variant exists for the conformance vectors and fake IDPs in tests.
    /// </summary>
    public static KemEncapsulation XWingEncapsulateWithRandomness(byte[] recipientPublicKey, byte[] eseed)
    {
        RequireLen(recipientPublicKey, XWingPublicKeyLen, "X-Wing public key");
        RequireLen(eseed, 64, "X-Wing encapsulation randomness");
        var pkM = recipientPublicKey[..MlKem768PublicKeyLen];
        var pkX = recipientPublicKey[MlKem768PublicKeyLen..];

        MLKemPublicKeyParameters mlKemPublic;
        try
        {
            mlKemPublic = MLKemPublicKeyParameters.FromEncoding(MLKemParameters.ml_kem_768, pkM);
        }
        catch (ArgumentException e)
        {
            throw new CryptoException("invalid ML-KEM-768 public key", e);
        }

        var encapsulator = new MLKemEncapsulator(MLKemParameters.ml_kem_768);
        encapsulator.Init(new ParametersWithRandom(mlKemPublic, new FixedRandom(eseed[..32])));
        var ctM = new byte[MlKem768CiphertextLen];
        var ssM = new byte[32];
        encapsulator.Encapsulate(ctM, 0, ctM.Length, ssM, 0, ssM.Length);

        var ekX = eseed[32..64];
        var ctX = new byte[X25519.PointSize];
        X25519.ScalarMultBase(ekX, 0, ctX, 0);
        var ssX = new byte[X25519.PointSize];
        if (!X25519.CalculateAgreement(ekX, 0, pkX, 0, ssX, 0))
        {
            throw new CryptoException("non-contributory X25519 recipient key rejected");
        }

        var ct = new byte[XWingCiphertextLen];
        ctM.CopyTo(ct, 0);
        ctX.CopyTo(ct, MlKem768CiphertextLen);
        var ss = XWingCombiner(ssM, ssX, ctX, pkX);
        CryptographicOperations.ZeroMemory(ssM);
        CryptographicOperations.ZeroMemory(ssX);
        return new KemEncapsulation(ct, ss);
    }

    /// <summary>The result of a decapsulation: the shared secret and the recipient public key (for the KDF context).</summary>
    public sealed record KemDecapsulation(byte[] SharedSecret, byte[] RecipientPublicKey);

    /// <summary>
    /// Decapsulate an X-Wing ciphertext with the 32-byte seed. A ciphertext that is not
    /// 1120 bytes, or a non-contributory X25519 part (all-zero shared secret), is
    /// <see cref="CryptoException"/>. A wrong key gives a different shared secret
    /// (ML-KEM implicit rejection), so the AEAD tag check fails later.
    /// </summary>
    public static KemDecapsulation XWingDecapsulate(byte[] ciphertext, byte[] privateKeySeed)
    {
        RequireLen(ciphertext, XWingCiphertextLen, "X-Wing ciphertext");
        var key = ExpandXWingSeed(privateKeySeed);
        var ctM = ciphertext[..MlKem768CiphertextLen];
        var ctX = ciphertext[MlKem768CiphertextLen..];

        var decapsulator = new MLKemDecapsulator(MLKemParameters.ml_kem_768);
        decapsulator.Init(key.MlKem);
        var ssM = new byte[32];
        decapsulator.Decapsulate(ctM, 0, ctM.Length, ssM, 0, ssM.Length);

        var ssX = new byte[X25519.PointSize];
        bool contributory = X25519.CalculateAgreement(key.X25519Private, 0, ctX, 0, ssX, 0);
        CryptographicOperations.ZeroMemory(key.X25519Private);
        if (!contributory)
        {
            CryptographicOperations.ZeroMemory(ssM);
            throw new CryptoException("non-contributory X25519 ciphertext part rejected");
        }

        var pkX = key.PublicKey[MlKem768PublicKeyLen..];
        var ss = XWingCombiner(ssM, ssX, ctX, pkX);
        CryptographicOperations.ZeroMemory(ssM);
        CryptographicOperations.ZeroMemory(ssX);
        return new KemDecapsulation(ss, key.PublicKey);
    }

    /// <summary>
    /// A <see cref="SecureRandom"/> that returns exactly the bytes it was given, then
    /// fails. ML-KEM encapsulation reads its 32-byte message <c>m</c> from it. If the
    /// library ever asks for more or other bytes, this throws rather than give weak output.
    /// </summary>
    private sealed class FixedRandom(byte[] bytes) : SecureRandom
    {
        private readonly byte[] _bytes = (byte[])bytes.Clone();
        private int _pos;

        public override void NextBytes(byte[] buf) => NextBytes(buf, 0, buf.Length);

        public override void NextBytes(byte[] buf, int off, int len) => NextBytes(buf.AsSpan(off, len));

        public override void NextBytes(Span<byte> buffer)
        {
            if (_pos + buffer.Length > _bytes.Length)
            {
                throw new InvalidOperationException("fixed KEM randomness exhausted");
            }

            _bytes.AsSpan(_pos, buffer.Length).CopyTo(buffer);
            _pos += buffer.Length;
        }
    }

    // -----------------------------------------------------------------
    // HKDF-SHA256 (BCL: System.Security.Cryptography.HKDF)
    // -----------------------------------------------------------------

    /// <summary>
    /// HKDF-SHA256(salt=none, ikm).expand(info, length). This is
    /// <c>hkdf::Hkdf::&lt;Sha256&gt;::new(None, ikm).expand(info, &amp;mut out)</c> in Rust.
    /// </summary>
    public static byte[] HkdfSha256(byte[] ikm, byte[] info, int length) =>
        HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, length, salt: null, info: info);

    // -----------------------------------------------------------------
    // AEAD dispatch (AES-256-GCM baseline, ChaCha20-Poly1305 optional)
    // -----------------------------------------------------------------

    private const int AeadTagLen = 16;
    private const int AeadNonceLen = 12;

    /// <summary>Whether <paramref name="suite"/> is usable on this runtime.</summary>
    public static bool IsSuiteSupported(AeadSuite suite) => suite switch
    {
        AeadSuite.Aes256Gcm => AesGcm.IsSupported,
        AeadSuite.ChaCha20Poly1305 => System.Security.Cryptography.ChaCha20Poly1305.IsSupported,
        _ => false,
    };

    /// <summary>Encrypt under <paramref name="suite"/>. Output is <c>ciphertext || 16-byte tag</c>.</summary>
    public static byte[] AeadEncrypt(AeadSuite suite, byte[] key, byte[] nonce, byte[] aad, byte[] plaintext)
    {
        RequireLen(key, 32, "AEAD key");
        RequireLen(nonce, AeadNonceLen, "AEAD nonce");
        RequireSuiteSupported(suite);

        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[AeadTagLen];
        try
        {
            switch (suite)
            {
                case AeadSuite.Aes256Gcm:
                    using (var aes = new AesGcm(key, AeadTagLen))
                    {
                        aes.Encrypt(nonce, plaintext, ciphertext, tag, aad);
                    }

                    break;
                case AeadSuite.ChaCha20Poly1305:
                    using (var cc = new System.Security.Cryptography.ChaCha20Poly1305(key))
                    {
                        cc.Encrypt(nonce, plaintext, ciphertext, tag, aad);
                    }

                    break;
                default:
                    throw new ArgumentOutOfRangeException(nameof(suite));
            }
        }
        catch (CryptographicException e)
        {
            throw new CryptoException("AEAD encryption failed", e);
        }

        var combined = new byte[ciphertext.Length + tag.Length];
        ciphertext.CopyTo(combined, 0);
        tag.CopyTo(combined, ciphertext.Length);
        return combined;
    }

    /// <summary>
    /// Decrypt <c>ciphertext || tag</c> under <paramref name="suite"/>. Throws
    /// <see cref="CryptoException"/> on any authentication failure. It never returns
    /// unauthenticated plaintext.
    /// </summary>
    public static byte[] AeadDecrypt(AeadSuite suite, byte[] key, byte[] nonce, byte[] aad, byte[] ciphertextAndTag)
    {
        RequireLen(key, 32, "AEAD key");
        RequireLen(nonce, AeadNonceLen, "AEAD nonce");
        RequireSuiteSupported(suite);

        if (ciphertextAndTag.Length < AeadTagLen)
        {
            throw new CryptoException("AEAD decryption failed (ciphertext shorter than the authentication tag)");
        }

        int ctLen = ciphertextAndTag.Length - AeadTagLen;
        var ciphertext = ciphertextAndTag.AsSpan(0, ctLen);
        var tag = ciphertextAndTag.AsSpan(ctLen, AeadTagLen);
        var plaintext = new byte[ctLen];

        try
        {
            switch (suite)
            {
                case AeadSuite.Aes256Gcm:
                    using (var aes = new AesGcm(key, AeadTagLen))
                    {
                        aes.Decrypt(nonce, ciphertext, tag, plaintext, aad);
                    }

                    break;
                case AeadSuite.ChaCha20Poly1305:
                    using (var cc = new System.Security.Cryptography.ChaCha20Poly1305(key))
                    {
                        cc.Decrypt(nonce, ciphertext, tag, plaintext, aad);
                    }

                    break;
                default:
                    throw new ArgumentOutOfRangeException(nameof(suite));
            }
        }
        catch (CryptographicException e)
        {
            throw new CryptoException("AEAD decryption failed (tampering, wrong key, or wrong AAD)", e);
        }

        return plaintext;
    }

    private static void RequireSuiteSupported(AeadSuite suite)
    {
        if (!IsSuiteSupported(suite))
        {
            throw new CryptoException($"AEAD suite {suite.WireId()} is not supported on this runtime");
        }
    }

    /// <summary>Constant-time byte-array equality.</summary>
    public static bool ConstantTimeEquals(byte[] a, byte[] b) => CryptographicOperations.FixedTimeEquals(a, b);
}
