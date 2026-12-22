package community.catalyst.linkkeys.localrp.crypto;

import java.math.BigInteger;
import java.security.GeneralSecurityException;
import java.security.InvalidKeyException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.EdECPrivateKey;
import java.security.interfaces.EdECPublicKey;
import java.security.interfaces.XECPrivateKey;
import java.security.interfaces.XECPublicKey;
import java.security.spec.EdECPoint;
import java.security.spec.EdECPrivateKeySpec;
import java.security.spec.EdECPublicKeySpec;
import java.security.spec.NamedParameterSpec;
import java.security.spec.XECPrivateKeySpec;
import java.security.spec.XECPublicKeySpec;
import java.time.Instant;
import java.util.Optional;

import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;

import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.crypto.kems.MLKEMExtractor;
import org.bouncycastle.crypto.kems.MLKEMGenerator;
import org.bouncycastle.crypto.params.MLDSAParameters;
import org.bouncycastle.crypto.params.MLDSAPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLDSAPublicKeyParameters;
import org.bouncycastle.crypto.params.MLKEMParameters;
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters;
import org.bouncycastle.crypto.params.ParametersWithRandom;
import org.bouncycastle.crypto.signers.MLDSASigner;

/**
 * The crypto primitives of this SDK.
 *
 * <ul>
 *   <li><b>ML-DSA-65</b> (FIPS 204, pure, empty context): every signature
 *       this SDK makes, and the signatures it verifies. The private key is
 *       the 32-byte seed {@code xi}. BouncyCastle low-level API.
 *   <li><b>X-Wing</b> (draft-connolly-cfrg-xwing-kem-06): the KEM of the
 *       callback sealed box. Built here from ML-KEM-768 (BouncyCastle),
 *       X25519 (JCA) and SHA3-256 (JCA), exactly as the draft says, and
 *       checked against the draft's test vectors. The private key is the
 *       32-byte seed. Decapsulation refuses a non-contributory X25519 part.
 *   <li><b>Ed25519</b> (JCA): verification of classical domain keys only,
 *       and only before {@link #CLASSICAL_SUNSET} (see
 *       {@link #verifySignature}). This SDK never makes a new Ed25519 key.
 *   <li>AES-256-GCM and ChaCha20-Poly1305 (JCA), SHA-256, CSPRNG bytes, and a
 *       hand-rolled HKDF-SHA256 (JDK 17 has no {@code javax.crypto.KDF}).
 * </ul>
 *
 * <h2>Raw Ed25519 and X25519 keys in JCA</h2>
 *
 * JCA's {@code KeyFactory} for Ed25519/XDH does not take raw 32-byte keys
 * directly. An Ed25519 public key (RFC 8032) is the little-endian {@code y}
 * coordinate with the {@code x} parity bit in the top bit of byte 31;
 * {@link EdECPoint} models it as {@code (xOdd, y)}. An X25519 public key
 * (RFC 7748) is the little-endian {@code u} coordinate; the decoder masks
 * the top bit of the last byte. {@link XECPrivateKeySpec} takes the raw
 * scalar, and SunEC clamps it at agreement time.
 */
public final class Crypto {
    private Crypto() {}

    private static final NamedParameterSpec ED25519_PARAMS = new NamedParameterSpec("Ed25519");
    private static final NamedParameterSpec X25519_PARAMS = new NamedParameterSpec("X25519");
    private static final SecureRandom RANDOM = new SecureRandom();

    // -----------------------------------------------------------------
    // Fingerprint / randomness
    // -----------------------------------------------------------------

    /** {@code sha256(public_key_bytes)}, lowercase hex &mdash; the canonical LinkKeys fingerprint format, everywhere. */
    public static String fingerprint(byte[] publicKeyBytes) {
        try {
            MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
            return Hex.encode(sha256.digest(publicKeyBytes));
        } catch (GeneralSecurityException e) {
            throw new CryptoException("SHA-256 unavailable", e);
        }
    }

    /** CSPRNG bytes ({@code SecureRandom}, the JCA equivalent of {@code OsRng}/{@code rand::random}). */
    public static byte[] randomBytes(int length) {
        byte[] out = new byte[length];
        RANDOM.nextBytes(out);
        return out;
    }

    private static void requireLen(byte[] b, int len, String what) {
        if (b.length != len) {
            throw new CryptoException(what + " must be " + len + " bytes, got " + b.length);
        }
    }

    /**
     * Reverse a byte array's order, returning a new array. Used to flip
     * between the wire's little-endian raw-key encoding and JCA's
     * big-endian {@link BigInteger} magnitude.
     */
    private static byte[] reversedCopy(byte[] a) {
        byte[] out = new byte[a.length];
        for (int i = 0; i < a.length; i++) {
            out[i] = a[a.length - 1 - i];
        }
        return out;
    }

    /**
     * Encode a nonnegative {@link BigInteger} magnitude as exactly
     * {@code len} little-endian bytes (left-zero-padded in big-endian terms
     * before reversal). Throws if the magnitude does not fit.
     */
    private static byte[] toFixedLenLittleEndian(BigInteger v, int len) {
        byte[] be = v.toByteArray(); // big-endian, two's complement (v >= 0, so at most one leading zero sign byte)
        int offset = 0;
        while (offset < be.length - 1 && be[offset] == 0) {
            offset++;
        }
        int usedLen = be.length - offset;
        if (usedLen > len) {
            throw new CryptoException("value does not fit in " + len + " bytes");
        }
        byte[] bigEndianFixed = new byte[len];
        System.arraycopy(be, offset, bigEndianFixed, len - usedLen, usedLen);
        return reversedCopy(bigEndianFixed);
    }

    // -----------------------------------------------------------------
    // Algorithm labels, lengths, classical sunset
    // -----------------------------------------------------------------

    /** {@code KeyAlgorithm} text id of ML-DSA-65. These labels are bound into KDF contexts: exact strings. */
    public static final String ML_DSA_65 = "ml_dsa_65";
    /** {@code KeyAlgorithm} text id of the X-Wing KEM. */
    public static final String X_WING = "x_wing";
    /** {@code KeyAlgorithm} text id of classical Ed25519 (verification before the sunset only). */
    public static final String ED25519 = "ed25519";
    /** {@code KeyAlgorithm} text id of classical X25519 (decoded, never used). */
    public static final String X25519 = "x25519";

    public static final int ML_DSA_65_PUBLIC_KEY_LEN = 1952;
    public static final int ML_DSA_65_SIGNATURE_LEN = 3309;
    public static final int X_WING_PUBLIC_KEY_LEN = 1216;
    public static final int X_WING_CIPHERTEXT_LEN = 1120;
    /** Every private key of this SDK is a 32-byte seed. */
    public static final int SEED_LEN = 32;

    /**
     * End of the classical migration window: 2027-01-21T00:00:00Z
     * ({@code liblinkkeys::crypto::CLASSICAL_SUNSET_UNIX}). From this instant
     * no Ed25519 signature verifies.
     */
    public static final Instant CLASSICAL_SUNSET = Instant.ofEpochSecond(1_800_489_600L);

    /** True while classical (Ed25519) signatures are still accepted at {@code now}. */
    public static boolean classicalAcceptedAt(Instant now) {
        return now.isBefore(CLASSICAL_SUNSET);
    }

    /** True for a {@code KeyAlgorithm} label that can sign (ML-DSA-65, or classical Ed25519). */
    public static boolean isSigningAlgorithm(String algorithm) {
        return ML_DSA_65.equals(algorithm) || ED25519.equals(algorithm);
    }

    /**
     * Verify a signature by a key of {@code algorithm} at the current wall
     * clock. Mirrors {@code liblinkkeys::crypto::resolve_and_verify}:
     * {@code ml_dsa_65} always; {@code ed25519} only before
     * {@link #CLASSICAL_SUNSET}; any other algorithm (a KEM key) never.
     * Returns {@code false} for every failure, never throws.
     */
    public static boolean verifySignature(String algorithm, byte[] message, byte[] signature, byte[] publicKey) {
        return verifySignatureAt(algorithm, message, signature, publicKey, Instant.now());
    }

    /** {@link #verifySignature} at an explicit instant {@code now}. */
    public static boolean verifySignatureAt(
            String algorithm, byte[] message, byte[] signature, byte[] publicKey, Instant now) {
        if (ML_DSA_65.equals(algorithm)) {
            return verifyMlDsa65(message, signature, publicKey);
        }
        if (ED25519.equals(algorithm) && classicalAcceptedAt(now)) {
            return verifyEd25519(message, signature, publicKey);
        }
        return false;
    }

    // -----------------------------------------------------------------
    // ML-DSA-65 (FIPS 204, pure, empty context)
    // -----------------------------------------------------------------

    public record MlDsa65KeyPair(byte[] publicKey, byte[] privateKeySeed) {}

    /** A new ML-DSA-65 key pair from a fresh 32-byte seed. */
    public static MlDsa65KeyPair generateMlDsa65KeyPair() {
        byte[] seed = randomBytes(SEED_LEN);
        return new MlDsa65KeyPair(mlDsa65PublicKey(seed), seed);
    }

    /** The 1952-byte ML-DSA-65 public key of a 32-byte seed (FIPS 204 ML-DSA.KeyGen_internal). */
    public static byte[] mlDsa65PublicKey(byte[] seed) {
        return mlDsa65PrivateKey(seed).getPublicKey();
    }

    private static MLDSAPrivateKeyParameters mlDsa65PrivateKey(byte[] seed) {
        requireLen(seed, SEED_LEN, "ML-DSA-65 seed");
        return new MLDSAPrivateKeyParameters(MLDSAParameters.ml_dsa_65, seed.clone());
    }

    /** Sign {@code message} in hedged mode (fresh randomness). The production signer. */
    public static byte[] signMlDsa65(byte[] message, byte[] seed) {
        return mlDsa65Sign(message, seed, true);
    }

    /**
     * Sign {@code message} with the FIPS 204 deterministic variant
     * ({@code rnd} = 32 zero bytes). Only tests use it, to reproduce the
     * conformance vectors byte for byte. Production code uses
     * {@link #signMlDsa65}.
     */
    public static byte[] signMlDsa65Deterministic(byte[] message, byte[] seed) {
        return mlDsa65Sign(message, seed, false);
    }

    private static byte[] mlDsa65Sign(byte[] message, byte[] seed, boolean hedged) {
        MLDSASigner signer = new MLDSASigner();
        MLDSAPrivateKeyParameters key = mlDsa65PrivateKey(seed);
        signer.init(true, hedged ? new ParametersWithRandom(key, RANDOM) : key);
        signer.update(message, 0, message.length);
        try {
            return signer.generateSignature();
        } catch (org.bouncycastle.crypto.CryptoException e) {
            throw new CryptoException("ML-DSA-65 signing failed", e);
        }
    }

    /** Verify an ML-DSA-65 signature (hedged or deterministic). Returns {@code false} for every failure. */
    public static boolean verifyMlDsa65(byte[] message, byte[] signature, byte[] publicKey) {
        if (publicKey.length != ML_DSA_65_PUBLIC_KEY_LEN || signature.length != ML_DSA_65_SIGNATURE_LEN) {
            return false;
        }
        try {
            MLDSASigner verifier = new MLDSASigner();
            verifier.init(false, new MLDSAPublicKeyParameters(MLDSAParameters.ml_dsa_65, publicKey));
            verifier.update(message, 0, message.length);
            return verifier.verifySignature(signature);
        } catch (RuntimeException e) {
            return false;
        }
    }

    // -----------------------------------------------------------------
    // X-Wing KEM (draft-connolly-cfrg-xwing-kem-06)
    // -----------------------------------------------------------------

    /** The X-Wing combiner label: the 6 ASCII bytes {@code \./^\} (hex {@code 5c2e2f2f5e5c}). */
    private static final byte[] X_WING_LABEL = {0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c};
    private static final int ML_KEM_768_PUBLIC_KEY_LEN = 1184;
    private static final int ML_KEM_768_CIPHERTEXT_LEN = 1088;

    public record XWingKeyPair(byte[] publicKey, byte[] privateKeySeed) {}

    /** An encapsulation: the 1120-byte ciphertext and the 32-byte shared secret. */
    public record KemEncapsulation(byte[] ciphertext, byte[] sharedSecret) {}

    private record XWingExpanded(MLKEMPrivateKeyParameters mlKem, byte[] x25519Private, byte[] x25519Public) {}

    /** {@code expandDecapsulationKey(sk)}: SHAKE256(sk, 96) gives the ML-KEM-768 seed (d || z) and the X25519 key. */
    private static XWingExpanded xWingExpand(byte[] seed) {
        requireLen(seed, SEED_LEN, "X-Wing seed");
        SHAKEDigest shake = new SHAKEDigest(256);
        shake.update(seed, 0, seed.length);
        byte[] expanded = new byte[96];
        shake.doFinal(expanded, 0, expanded.length);
        MLKEMPrivateKeyParameters mlKem =
                new MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, java.util.Arrays.copyOfRange(expanded, 0, 64));
        byte[] skX = java.util.Arrays.copyOfRange(expanded, 64, 96);
        return new XWingExpanded(mlKem, skX, derivePublicFromX25519Private(skX));
    }

    /** A new X-Wing key pair from a fresh 32-byte seed. */
    public static XWingKeyPair generateXWingKeyPair() {
        byte[] seed = randomBytes(SEED_LEN);
        return new XWingKeyPair(xWingPublicKey(seed), seed);
    }

    /** The 1216-byte X-Wing public key ({@code pk_M || pk_X}) of a 32-byte seed. */
    public static byte[] xWingPublicKey(byte[] seed) {
        XWingExpanded e = xWingExpand(seed);
        return concat(e.mlKem().getPublicKey(), e.x25519Public());
    }

    private static byte[] xWingCombiner(byte[] ssM, byte[] ssX, byte[] ctX, byte[] pkX) {
        try {
            MessageDigest sha3 = MessageDigest.getInstance("SHA3-256");
            sha3.update(ssM);
            sha3.update(ssX);
            sha3.update(ctX);
            sha3.update(pkX);
            sha3.update(X_WING_LABEL);
            return sha3.digest();
        } catch (GeneralSecurityException e) {
            throw new CryptoException("SHA3-256 unavailable", e);
        }
    }

    /** X-Wing encapsulation to {@code publicKey} with fresh randomness. */
    public static KemEncapsulation xWingEncapsulate(byte[] publicKey) {
        return xWingEncapsulateWithRandomness(publicKey, randomBytes(64));
    }

    /**
     * X-Wing encapsulation with caller-supplied 64-byte {@code eseed}
     * (the ML-KEM message {@code m} = eseed[0:32], the ephemeral X25519
     * key = eseed[32:64]). Only tests and vector checks pass fixed bytes;
     * production uses {@link #xWingEncapsulate}.
     */
    public static KemEncapsulation xWingEncapsulateWithRandomness(byte[] publicKey, byte[] eseed) {
        requireLen(publicKey, X_WING_PUBLIC_KEY_LEN, "X-Wing public key");
        requireLen(eseed, 64, "X-Wing encapsulation randomness");
        byte[] pkM = java.util.Arrays.copyOfRange(publicKey, 0, ML_KEM_768_PUBLIC_KEY_LEN);
        byte[] pkX = java.util.Arrays.copyOfRange(publicKey, ML_KEM_768_PUBLIC_KEY_LEN, X_WING_PUBLIC_KEY_LEN);
        byte[] ekX = java.util.Arrays.copyOfRange(eseed, 32, 64);
        byte[] ctX = derivePublicFromX25519Private(ekX);
        byte[] ssX = x25519DiffieHellman(ekX, pkX);
        SecretWithEncapsulation mlKem;
        try {
            mlKem = MLKEMGenerator.internalGenerateEncapsulated(
                    new MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_768, pkM),
                    java.util.Arrays.copyOfRange(eseed, 0, 32));
        } catch (RuntimeException e) {
            throw new CryptoException("invalid X-Wing public key", e);
        }
        byte[] ss = xWingCombiner(mlKem.getSecret(), ssX, ctX, pkX);
        return new KemEncapsulation(concat(mlKem.getEncapsulation(), ctX), ss);
    }

    /**
     * X-Wing decapsulation with the 32-byte seed. Throws
     * {@link CryptoException} for a ciphertext that is not 1120 bytes and
     * for a non-contributory X25519 part (an all-zero X25519 shared
     * secret). A ciphertext for another key gives a different secret
     * (ML-KEM implicit rejection), so the AEAD tag check fails after it.
     */
    public static byte[] xWingDecapsulate(byte[] ciphertext, byte[] seed) {
        requireLen(ciphertext, X_WING_CIPHERTEXT_LEN, "X-Wing ciphertext");
        XWingExpanded e = xWingExpand(seed);
        byte[] ctM = java.util.Arrays.copyOfRange(ciphertext, 0, ML_KEM_768_CIPHERTEXT_LEN);
        byte[] ctX = java.util.Arrays.copyOfRange(ciphertext, ML_KEM_768_CIPHERTEXT_LEN, X_WING_CIPHERTEXT_LEN);
        byte[] ssM = new MLKEMExtractor(e.mlKem()).extractSecret(ctM);
        byte[] ssX = x25519DiffieHellman(e.x25519Private(), ctX);
        return xWingCombiner(ssM, ssX, ctX, e.x25519Public());
    }

    /** {@code a || b}. */
    public static byte[] concat(byte[]... parts) {
        int len = 0;
        for (byte[] p : parts) {
            len += p.length;
        }
        byte[] out = new byte[len];
        int pos = 0;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, out, pos, p.length);
            pos += p.length;
        }
        return out;
    }

    // -----------------------------------------------------------------
    // Ed25519
    // -----------------------------------------------------------------

    public record Ed25519KeyPair(byte[] publicKey, byte[] privateKeySeed) {}

    /**
     * Generate a fresh Ed25519 keypair, returning raw 32-byte public key and
     * 32-byte private seed. Only tests use it (classical fixtures before the
     * sunset); this SDK makes no Ed25519 identity key.
     */
    public static Ed25519KeyPair generateEd25519KeyPair() {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("Ed25519");
            KeyPair pair = kpg.generateKeyPair();
            return new Ed25519KeyPair(
                    exportEd25519PublicKey(pair.getPublic()), exportEd25519PrivateKey(pair.getPrivate()));
        } catch (GeneralSecurityException e) {
            throw new CryptoException("Ed25519 key generation failed", e);
        }
    }

    /** Raw 32-byte Ed25519 public key -&gt; JCA {@link PublicKey}. See class docs for the point encoding. */
    public static PublicKey importEd25519PublicKey(byte[] raw) {
        requireLen(raw, 32, "Ed25519 public key");
        byte[] bigEndian = reversedCopy(raw);
        boolean xOdd = (bigEndian[0] & 0x80) != 0;
        bigEndian[0] = (byte) (bigEndian[0] & 0x7f);
        BigInteger y = new BigInteger(1, bigEndian);
        try {
            KeyFactory kf = KeyFactory.getInstance("Ed25519");
            return kf.generatePublic(new EdECPublicKeySpec(ED25519_PARAMS, new EdECPoint(xOdd, y)));
        } catch (GeneralSecurityException e) {
            throw new CryptoException("invalid Ed25519 public key bytes", e);
        }
    }

    /** JCA Ed25519 {@link PublicKey} -&gt; raw 32 bytes. Inverse of {@link #importEd25519PublicKey}. */
    public static byte[] exportEd25519PublicKey(PublicKey pub) {
        if (!(pub instanceof EdECPublicKey edPub)) {
            throw new CryptoException("not an Ed25519 public key: " + pub.getClass());
        }
        EdECPoint point = edPub.getPoint();
        byte[] out = toFixedLenLittleEndian(point.getY(), 32);
        out[31] = (byte) (out[31] & 0x7f);
        if (point.isXOdd()) {
            out[31] = (byte) (out[31] | 0x80);
        }
        return out;
    }

    /** Raw 32-byte Ed25519 private key seed -&gt; JCA {@link PrivateKey}. */
    public static PrivateKey importEd25519PrivateKey(byte[] seed) {
        requireLen(seed, 32, "Ed25519 private key seed");
        try {
            KeyFactory kf = KeyFactory.getInstance("Ed25519");
            return kf.generatePrivate(new EdECPrivateKeySpec(ED25519_PARAMS, seed.clone()));
        } catch (GeneralSecurityException e) {
            throw new CryptoException("invalid Ed25519 private key seed", e);
        }
    }

    /** JCA Ed25519 {@link PrivateKey} -&gt; raw 32-byte seed. Inverse of {@link #importEd25519PrivateKey}. */
    public static byte[] exportEd25519PrivateKey(PrivateKey priv) {
        if (!(priv instanceof EdECPrivateKey edPriv)) {
            throw new CryptoException("not an Ed25519 private key: " + priv.getClass());
        }
        Optional<byte[]> bytes = edPriv.getBytes();
        return bytes.orElseThrow(() -> new CryptoException("Ed25519 private key seed not extractable"));
    }

    /** Sign {@code message} with an Ed25519 seed (raw 32-byte private key). Returns a 64-byte signature. */
    public static byte[] signEd25519(byte[] message, byte[] privateKeySeed) {
        try {
            Signature sig = Signature.getInstance("Ed25519");
            sig.initSign(importEd25519PrivateKey(privateKeySeed));
            sig.update(message);
            return sig.sign();
        } catch (GeneralSecurityException e) {
            throw new CryptoException("Ed25519 signing failed", e);
        }
    }

    /**
     * Verify an Ed25519 signature. Never throws for a malformed key/signature
     * &mdash; returns {@code false} uniformly, so callers can treat every
     * failure mode alike (design doc: signature verification is a closed,
     * uniform pass/fail boundary).
     */
    public static boolean verifyEd25519(byte[] message, byte[] signature, byte[] publicKey) {
        if (publicKey.length != 32 || signature.length != 64) {
            return false;
        }
        try {
            Signature sig = Signature.getInstance("Ed25519");
            sig.initVerify(importEd25519PublicKey(publicKey));
            sig.update(message);
            return sig.verify(signature);
        } catch (GeneralSecurityException | CryptoException e) {
            return false;
        }
    }

    // -----------------------------------------------------------------
    // X25519 (XDH)
    // -----------------------------------------------------------------

    public record X25519KeyPair(byte[] publicKey, byte[] privateKey) {}

    /** Generate a fresh X25519 key pair. Only the X-Wing tests use it; this SDK has no X25519 encryption key. */
    public static X25519KeyPair generateX25519KeyPair() {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("X25519");
            KeyPair pair = kpg.generateKeyPair();
            return new X25519KeyPair(
                    exportX25519PublicKey(pair.getPublic()), exportX25519PrivateKey(pair.getPrivate()));
        } catch (GeneralSecurityException e) {
            throw new CryptoException("X25519 key generation failed", e);
        }
    }

    /** Raw 32-byte X25519 public key (u-coordinate, RFC 7748) -&gt; JCA {@link PublicKey}. */
    public static PublicKey importX25519PublicKey(byte[] raw) {
        requireLen(raw, 32, "X25519 public key");
        byte[] bigEndian = reversedCopy(raw);
        // RFC 7748 section 5: mask the most significant bit of the final (here: first, post-reversal) byte.
        bigEndian[0] = (byte) (bigEndian[0] & 0x7f);
        BigInteger u = new BigInteger(1, bigEndian);
        try {
            KeyFactory kf = KeyFactory.getInstance("X25519");
            return kf.generatePublic(new XECPublicKeySpec(X25519_PARAMS, u));
        } catch (GeneralSecurityException e) {
            throw new CryptoException("invalid X25519 public key bytes", e);
        }
    }

    /** JCA X25519 {@link PublicKey} -&gt; raw 32 bytes. Inverse of {@link #importX25519PublicKey}. */
    public static byte[] exportX25519PublicKey(PublicKey pub) {
        if (!(pub instanceof XECPublicKey xecPub)) {
            throw new CryptoException("not an X25519 public key: " + pub.getClass());
        }
        return toFixedLenLittleEndian(xecPub.getU(), 32);
    }

    /** Raw 32-byte X25519 private scalar -&gt; JCA {@link PrivateKey}. Clamping happens internally at agreement time. */
    public static PrivateKey importX25519PrivateKey(byte[] raw) {
        requireLen(raw, 32, "X25519 private key");
        try {
            KeyFactory kf = KeyFactory.getInstance("X25519");
            return kf.generatePrivate(new XECPrivateKeySpec(X25519_PARAMS, raw.clone()));
        } catch (GeneralSecurityException e) {
            throw new CryptoException("invalid X25519 private key bytes", e);
        }
    }

    /** JCA X25519 {@link PrivateKey} -&gt; raw 32-byte scalar. Inverse of {@link #importX25519PrivateKey}. */
    public static byte[] exportX25519PrivateKey(PrivateKey priv) {
        if (!(priv instanceof XECPrivateKey xecPriv)) {
            throw new CryptoException("not an X25519 private key: " + priv.getClass());
        }
        Optional<byte[]> scalar = xecPriv.getScalar();
        return scalar.orElseThrow(() -> new CryptoException("X25519 private scalar not extractable"));
    }

    /**
     * RFC 7748 base point ({@code u = 9}), little-endian 32-byte encoding.
     * Used by {@link #derivePublicFromX25519Private} below.
     */
    private static final byte[] X25519_BASE_POINT_RAW = basePointRaw();

    private static byte[] basePointRaw() {
        byte[] b = new byte[32];
        b[0] = 9;
        return b;
    }

    /**
     * Derive the raw 32-byte X25519 public key for a raw 32-byte private
     * scalar. X-Wing needs it for {@code pk_X}, {@code ct_X} and the
     * recipient's own {@code pk_X} in the combiner.
     *
     * <p>JCA has no direct "scalar -&gt; point" primitive, but a key
     * agreement against the RFC 7748 base point ({@code u = 9}) computes
     * exactly that scalar multiplication.
     */
    public static byte[] derivePublicFromX25519Private(byte[] privateKey) {
        return x25519DiffieHellman(privateKey, X25519_BASE_POINT_RAW);
    }

    /**
     * X25519 Diffie-Hellman, rejecting a non-contributory (low-order) result
     * (Wire Precision: "reject an all-zero shared secret"). JDK's XDH
     * {@link KeyAgreement} already rejects several known low-order inputs at
     * {@code doPhase} time by throwing {@link InvalidKeyException}; this
     * method treats that identically to an explicit all-zero check on the
     * output, so rejection is uniform regardless of which layer catches it.
     */
    public static byte[] x25519DiffieHellman(byte[] privateKey, byte[] publicKey) {
        try {
            KeyAgreement ka = KeyAgreement.getInstance("XDH");
            ka.init(importX25519PrivateKey(privateKey));
            ka.doPhase(importX25519PublicKey(publicKey), true);
            byte[] shared = ka.generateSecret();
            rejectLowOrder(shared);
            return shared;
        } catch (InvalidKeyException e) {
            throw new CryptoException("non-contributory (low-order) X25519 key rejected", e);
        } catch (GeneralSecurityException e) {
            throw new CryptoException("X25519 key agreement failed", e);
        }
    }

    private static void rejectLowOrder(byte[] sharedSecret) {
        boolean allZero = true;
        for (byte b : sharedSecret) {
            if (b != 0) {
                allZero = false;
                break;
            }
        }
        if (allZero) {
            throw new CryptoException("non-contributory (low-order) X25519 key rejected");
        }
    }

    // -----------------------------------------------------------------
    // HKDF-SHA256 (hand-rolled: the one JCA/JCE gap on JDK 17 -- the
    // standard javax.crypto.KDF API only lands in JDK 24)
    // -----------------------------------------------------------------

    private static final int HASH_LEN = 32;

    /** RFC 5869 HKDF-Extract with HMAC-SHA256. A {@code null}/empty salt uses a zero-filled salt of hash length. */
    static byte[] hkdfExtract(byte[] salt, byte[] ikm) {
        byte[] realSalt = (salt == null || salt.length == 0) ? new byte[HASH_LEN] : salt;
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(realSalt, "HmacSHA256"));
            return mac.doFinal(ikm);
        } catch (GeneralSecurityException e) {
            throw new CryptoException("HKDF extract failed", e);
        }
    }

    /** RFC 5869 HKDF-Expand with HMAC-SHA256, to {@code length} output bytes. */
    static byte[] hkdfExpand(byte[] prk, byte[] info, int length) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(prk, "HmacSHA256"));
            int n = (length + HASH_LEN - 1) / HASH_LEN;
            if (n > 255) {
                throw new CryptoException("HKDF expand length too large: " + length);
            }
            byte[] out = new byte[length];
            byte[] t = new byte[0];
            int written = 0;
            for (int i = 1; i <= n; i++) {
                mac.reset();
                mac.update(t);
                mac.update(info);
                mac.update((byte) i);
                t = mac.doFinal();
                int toCopy = Math.min(HASH_LEN, length - written);
                System.arraycopy(t, 0, out, written, toCopy);
                written += toCopy;
            }
            return out;
        } catch (GeneralSecurityException e) {
            throw new CryptoException("HKDF expand failed", e);
        }
    }

    /**
     * HKDF-SHA256(salt=none, ikm).expand(info, length) &mdash; exactly
     * {@code hkdf::Hkdf::<Sha256>::new(None, ikm).expand(info, &mut out)} on
     * the Rust side. This is the ~15-line hand-rolled gap the design doc
     * calls out for Java on JDK 17.
     */
    public static byte[] hkdfSha256(byte[] ikm, byte[] info, int length) {
        byte[] prk = hkdfExtract(null, ikm);
        return hkdfExpand(prk, info, length);
    }

    // -----------------------------------------------------------------
    // AEAD dispatch (AES-256-GCM baseline, ChaCha20-Poly1305 optional)
    // -----------------------------------------------------------------

    private static final int AEAD_TAG_BITS = 128;

    private static Cipher aeadCipher(AeadSuite suite) {
        try {
            return switch (suite) {
                case AES_256_GCM -> Cipher.getInstance("AES/GCM/NoPadding");
                case CHACHA20_POLY1305 -> Cipher.getInstance("ChaCha20-Poly1305");
            };
        } catch (GeneralSecurityException e) {
            throw new CryptoException("AEAD cipher unavailable: " + suite, e);
        }
    }

    /** Encrypt under {@code suite}. Output is {@code ciphertext || 16-byte tag} (RustCrypto/JCA convention). */
    public static byte[] aeadEncrypt(AeadSuite suite, byte[] key, byte[] nonce, byte[] aad, byte[] plaintext) {
        requireLen(key, 32, "AEAD key");
        requireLen(nonce, 12, "AEAD nonce");
        try {
            Cipher cipher = aeadCipher(suite);
            String keyAlg = suite == AeadSuite.AES_256_GCM ? "AES" : "ChaCha20";
            cipher.init(
                    Cipher.ENCRYPT_MODE,
                    new SecretKeySpec(key, keyAlg),
                    aeadParams(suite, nonce));
            cipher.updateAAD(aad);
            return cipher.doFinal(plaintext);
        } catch (GeneralSecurityException e) {
            throw new CryptoException("AEAD encryption failed", e);
        }
    }

    /**
     * Decrypt {@code ciphertext || tag} under {@code suite}. Throws
     * {@link CryptoException} on any authentication failure (tampering,
     * wrong key/nonce/AAD, truncation) &mdash; never returns unauthenticated
     * plaintext.
     */
    public static byte[] aeadDecrypt(AeadSuite suite, byte[] key, byte[] nonce, byte[] aad, byte[] ciphertext) {
        requireLen(key, 32, "AEAD key");
        requireLen(nonce, 12, "AEAD nonce");
        try {
            Cipher cipher = aeadCipher(suite);
            String keyAlg = suite == AeadSuite.AES_256_GCM ? "AES" : "ChaCha20";
            cipher.init(
                    Cipher.DECRYPT_MODE,
                    new SecretKeySpec(key, keyAlg),
                    aeadParams(suite, nonce));
            cipher.updateAAD(aad);
            return cipher.doFinal(ciphertext);
        } catch (GeneralSecurityException e) {
            throw new CryptoException("AEAD decryption failed (tampering, wrong key, or wrong AAD)", e);
        }
    }

    private static java.security.spec.AlgorithmParameterSpec aeadParams(AeadSuite suite, byte[] nonce) {
        return switch (suite) {
            case AES_256_GCM -> new GCMParameterSpec(AEAD_TAG_BITS, nonce);
            case CHACHA20_POLY1305 -> new IvParameterSpec(nonce);
        };
    }

    /** Constant-time byte-array equality (for defense in depth; JCA's own MAC/signature checks are already constant-time). */
    public static boolean constantTimeEquals(byte[] a, byte[] b) {
        return MessageDigest.isEqual(a, b);
    }
}
