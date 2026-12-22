package community.catalyst.linkkeys.localrp;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;

import community.catalyst.linkkeys.localrp.crypto.AeadSuite;
import community.catalyst.linkkeys.localrp.crypto.Crypto;
import community.catalyst.linkkeys.localrp.dns.Dns;
import community.catalyst.linkkeys.localrp.wire.Cbor;
import community.catalyst.linkkeys.localrp.wire.Codec;
import community.catalyst.linkkeys.localrp.wire.Types.LocalRpDescriptor;
import community.catalyst.linkkeys.localrp.wire.Types.SignedLocalRpDescriptor;

/**
 * {@code generate_local_rp_identity} and the raw-byte storage helpers
 * (design doc: "SDK API Shape", "Byte Storage Helpers").
 *
 * <p>A local RP identity is exactly one ML-DSA-65 signing keypair, one X-Wing
 * encryption keypair, and a self-signed {@link SignedLocalRpDescriptor}
 * binding them together. Each private key is a 32-byte seed. There is no
 * continuity story across rotation: generating a new identity means a new
 * fingerprint, full stop.
 *
 * <p><b>Re-key on upgrade</b> (docs/post-quantum-migration.md, D14): an
 * identity stored by an older SDK release is classical (Ed25519 signing,
 * X25519 encryption). The IDP refuses it. {@link #loadOrRekeyIdentity} and
 * {@link #loadOrCreateIdentityFile} detect such an identity and make a new
 * PQ identity in its place. The new identity has a new fingerprint, so the
 * operator approves it again at the IDP on the next login.
 *
 * <p>Security note (design doc, "Byte Storage Helpers"): the private key
 * fields in {@link LocalRpKeyMaterial} do not directly identify a user, but
 * they control this app's entire local RP identity &mdash; anyone holding
 * them can sign login requests and redeem claim tickets as this app. Store
 * them with ordinary application-secret care (the same care as a database
 * credential or API key), not merely as configuration.
 */
public final class Identity {
    private Identity() {}

    /** Default local RP key lifetime: 10 years (design doc: "Default lifetime: 10 years"). */
    public static final Duration DEFAULT_LIFETIME = Duration.ofDays(3650);

    /** Input to {@link #generateLocalRpIdentity}. Big-config, single class, per the design doc's "SDK API Shape". */
    public static final class GenerateLocalRpIdentityConfig {
        /** Display name shown on the IDP's consent screen. NOT identity &mdash; display/audit metadata only. */
        public String appName;
        /** Optional local domain/origin hint, also display/audit metadata. */
        public String localDomainHint;
        /** AEAD suites this app can decrypt callbacks with, preference order. Defaults to both registry suites. */
        public List<String> supportedSuites;
        /** Key/descriptor lifetime from {@code now}. Defaults to {@link #DEFAULT_LIFETIME}. */
        public Duration lifetime;
        /** The current time &mdash; never read from the system clock inside this class. */
        public final Instant now;

        public GenerateLocalRpIdentityConfig(String appName, Instant now) {
            this.appName = appName;
            this.now = now;
        }
    }

    /**
     * A local RP's full key material: signing keypair, encryption keypair,
     * the self-signed descriptor binding them (which also carries
     * {@code appName}, {@code localDomainHint}, {@code supportedSuites}, and
     * the created/expires timestamps), and the identity fingerprint.
     */
    public record LocalRpKeyMaterial(
            byte[] signingPrivateKey,
            byte[] signingPublicKey,
            byte[] encryptionPrivateKey,
            byte[] encryptionPublicKey,
            SignedLocalRpDescriptor descriptor,
            String fingerprint) {}

    /**
     * {@code generate_local_rp_identity(config) -> LocalRpKeyMaterial}
     * (design doc, "SDK API Shape"). Generates a fresh ML-DSA-65 signing
     * keypair and a *separate* X-Wing encryption keypair (never
     * algebraically derived), builds and self-signs the descriptor binding
     * them.
     */
    public static LocalRpKeyMaterial generateLocalRpIdentity(GenerateLocalRpIdentityConfig config) {
        if (config.appName == null || config.appName.isBlank()) {
            throw new SdkException(SdkException.Kind.INVALID_INPUT, "app_name must not be empty");
        }

        Crypto.MlDsa65KeyPair signing = Crypto.generateMlDsa65KeyPair();
        Crypto.XWingKeyPair encryption = Crypto.generateXWingKeyPair();

        List<String> suites = config.supportedSuites != null ? config.supportedSuites : AeadSuite.allSupported();
        if (suites.isEmpty()) {
            throw new SdkException(SdkException.Kind.INVALID_INPUT, "supported_suites must not be empty");
        }
        // Each suite becomes a CSIL number on the wire, so it must be a registry id.
        for (String suite : suites) {
            if (AeadSuite.parse(suite) == null) {
                throw new SdkException(SdkException.Kind.INVALID_INPUT, "unknown AEAD suite: " + suite);
            }
        }

        Duration lifetime = config.lifetime != null ? config.lifetime : DEFAULT_LIFETIME;
        Instant createdAt = config.now;
        Instant expiresAt = config.now.plus(lifetime);

        LocalRpDescriptor descriptor = LocalRp.buildLocalRpDescriptor(
                config.appName,
                config.localDomainHint,
                signing.publicKey(),
                encryption.publicKey(),
                suites,
                createdAt,
                expiresAt);
        String fingerprint = descriptor.fingerprint();
        SignedLocalRpDescriptor signedDescriptor = LocalRp.signLocalRpDescriptor(descriptor, signing.privateKeySeed());

        return new LocalRpKeyMaterial(
                signing.privateKeySeed(), signing.publicKey(), encryption.privateKeySeed(), encryption.publicKey(),
                signedDescriptor, fingerprint);
    }

    // -----------------------------------------------------------------
    // Byte storage helpers (design doc: "Byte Storage Helpers")
    // -----------------------------------------------------------------

    public static byte[] signingKeyToBytes(byte[] key) {
        return key.clone();
    }

    public static byte[] signingKeyFromBytes(byte[] bytes) {
        if (bytes.length != 32) {
            throw new SdkException(
                    SdkException.Kind.INVALID_INPUT, "signing key seed must be 32 bytes, got " + bytes.length);
        }
        return bytes.clone();
    }

    public static byte[] encryptionKeyToBytes(byte[] key) {
        return key.clone();
    }

    public static byte[] encryptionKeyFromBytes(byte[] bytes) {
        if (bytes.length != 32) {
            throw new SdkException(
                    SdkException.Kind.INVALID_INPUT, "encryption key seed must be 32 bytes, got " + bytes.length);
        }
        return bytes.clone();
    }

    /** The canonical fingerprint string form &mdash; a pass-through, since the fingerprint IS a hex string already. */
    public static String fingerprintToString(String fingerprint) {
        return fingerprint;
    }

    /** Parse/validate a fingerprint string: exactly 64 lowercase-normalized hex characters (a SHA-256 digest). */
    public static String fingerprintFromString(String s) {
        if (!Dns.isValidFingerprint(s)) {
            throw new SdkException(SdkException.Kind.INVALID_INPUT, "not a valid fingerprint (want 64 hex chars): " + s);
        }
        return s.toLowerCase(java.util.Locale.ROOT);
    }

    /**
     * Magic prefix for the identity-bundle byte format below. This is an
     * SDK-local storage convenience, NOT a protocol wire format &mdash;
     * nothing in the design doc's Wire Precision governs it, and no
     * conformance vector covers it. {@code LKI2} holds a PQ identity
     * (ML-DSA-65 + X-Wing seeds). {@code LKI1} is the classical format of
     * older releases (Ed25519 + X25519); this SDK only reads it to re-key.
     */
    private static final byte[] IDENTITY_BUNDLE_MAGIC = {'L', 'K', 'I', '2'};
    private static final byte[] CLASSICAL_BUNDLE_MAGIC = {'L', 'K', 'I', '1'};
    private static final int HEADER_LEN = 4 + 32 + 32 + 4;

    /**
     * {@code local_rp_identity_to_bytes(identity) -> bytes} (design doc,
     * "SDK API Shape" + "Byte Storage Helpers"). Layout:
     * {@code MAGIC(4) || signing_seed(32) || encryption_seed(32) || descriptor_len(4, BE) || descriptor_cbor}.
     */
    public static byte[] localRpIdentityToBytes(LocalRpKeyMaterial identity) {
        byte[] descriptorBytes = Codec.encodeSignedLocalRpDescriptor(identity.descriptor());
        ByteBuffer buf = ByteBuffer.allocate(HEADER_LEN + descriptorBytes.length);
        buf.put(IDENTITY_BUNDLE_MAGIC);
        buf.put(identity.signingPrivateKey());
        buf.put(identity.encryptionPrivateKey());
        buf.putInt(descriptorBytes.length);
        buf.put(descriptorBytes);
        return buf.array();
    }

    /**
     * True when {@code bytes} is a stored identity of an older, classical
     * release (Ed25519 signing, X25519 encryption). Such an identity must
     * be replaced: see {@link #loadOrRekeyIdentity}.
     */
    public static boolean isClassicalIdentity(byte[] bytes) {
        return bytes.length >= 4 && Arrays.equals(Arrays.copyOfRange(bytes, 0, 4), CLASSICAL_BUNDLE_MAGIC);
    }

    /**
     * {@code local_rp_identity_from_bytes(bytes) -> LocalRpIdentity} &mdash;
     * the inverse of {@link #localRpIdentityToBytes}. Public keys and the
     * fingerprint are read back out of the embedded descriptor and checked
     * against the seeds. Does no signature/expiry verification (that is
     * {@link LinkKeysLocalRp#checkExpirations}'s and the protocol
     * verification chain's job).
     *
     * @throws SdkException (kind {@link SdkException.Kind#INVALID_INPUT}) for
     *     malformed bytes, and for a classical identity (see
     *     {@link #isClassicalIdentity}).
     */
    public static LocalRpKeyMaterial localRpIdentityFromBytes(byte[] bytes) {
        if (isClassicalIdentity(bytes)) {
            throw new SdkException(
                    SdkException.Kind.INVALID_INPUT,
                    "identity bundle is a classical (Ed25519/X25519) identity; re-key it with loadOrRekeyIdentity");
        }
        if (bytes.length < HEADER_LEN) {
            throw new SdkException(SdkException.Kind.INVALID_INPUT, "identity bundle too short");
        }
        if (!Arrays.equals(Arrays.copyOfRange(bytes, 0, 4), IDENTITY_BUNDLE_MAGIC)) {
            throw new SdkException(SdkException.Kind.INVALID_INPUT, "identity bundle has an unrecognized magic prefix");
        }
        byte[] signingPrivateKey = Arrays.copyOfRange(bytes, 4, 36);
        byte[] encryptionPrivateKey = Arrays.copyOfRange(bytes, 36, 68);
        byte[] descriptorBytes = bundleDescriptor(bytes);

        SignedLocalRpDescriptor signedDescriptor;
        LocalRpDescriptor descriptor;
        try {
            signedDescriptor = Codec.decodeSignedLocalRpDescriptor(descriptorBytes);
            descriptor = Codec.decodeLocalRpDescriptor(signedDescriptor.descriptor());
        } catch (RuntimeException e) {
            throw new SdkException(SdkException.Kind.INVALID_INPUT, "identity bundle descriptor: " + e.getMessage(), e);
        }

        if (!LocalRp.LOCAL_RP_SIGNING_ALGORITHM.equals(descriptor.signingAlgorithm())
                || !LocalRp.LOCAL_RP_KEM.equals(descriptor.encryptionAlgorithm())) {
            throw new SdkException(SdkException.Kind.INVALID_INPUT, "identity bundle descriptor keys are not ml_dsa_65/x_wing");
        }
        // The seeds must be the keys the descriptor names; a mixed-up bundle
        // would sign with one key and advertise another.
        if (!Arrays.equals(Crypto.mlDsa65PublicKey(signingPrivateKey), descriptor.signingPublicKey())
                || !Arrays.equals(Crypto.xWingPublicKey(encryptionPrivateKey), descriptor.encryptionPublicKey())) {
            throw new SdkException(
                    SdkException.Kind.INVALID_INPUT, "identity bundle seeds do not match the descriptor public keys");
        }

        return new LocalRpKeyMaterial(
                signingPrivateKey,
                descriptor.signingPublicKey(),
                encryptionPrivateKey,
                descriptor.encryptionPublicKey(),
                signedDescriptor,
                descriptor.fingerprint());
    }

    private static byte[] bundleDescriptor(byte[] bytes) {
        if (bytes.length < HEADER_LEN) {
            throw new SdkException(SdkException.Kind.INVALID_INPUT, "identity bundle too short");
        }
        int descriptorLen = ByteBuffer.wrap(bytes, 68, 4).getInt();
        if (descriptorLen < 0 || HEADER_LEN + (long) descriptorLen > bytes.length) {
            throw new SdkException(
                    SdkException.Kind.INVALID_INPUT, "identity bundle descriptor length exceeds available bytes");
        }
        return Arrays.copyOfRange(bytes, HEADER_LEN, HEADER_LEN + descriptorLen);
    }

    // -----------------------------------------------------------------
    // Re-key on upgrade (docs/post-quantum-migration.md, D14)
    // -----------------------------------------------------------------

    /**
     * The result of {@link #loadOrRekeyIdentity} and
     * {@link #loadOrCreateIdentityFile}.
     *
     * @param identity the PQ identity to use
     * @param rekeyed {@code true} when the stored identity was classical and
     *     {@code identity} is a new one. The app must save
     *     {@link Identity#localRpIdentityToBytes} of it, and tell the operator
     *     that the IDP must approve the new fingerprint.
     * @param created {@code true} when there was no stored identity
     * @param previousFingerprint the fingerprint of the replaced classical
     *     identity when {@code rekeyed}, otherwise {@code null}. The operator
     *     can revoke it at the IDP.
     */
    public record LoadedIdentity(
            LocalRpKeyMaterial identity, boolean rekeyed, boolean created, String previousFingerprint) {}

    /**
     * Load a stored identity. When it is classical, make a new PQ identity in
     * its place. Fields of {@code config} that are {@code null} take their
     * values from the old descriptor ({@code appName},
     * {@code localDomainHint}, {@code supportedSuites}). This method does no
     * I/O: when {@link LoadedIdentity#rekeyed()} is {@code true}, save the new
     * identity, and only then remove the old bytes.
     */
    public static LoadedIdentity loadOrRekeyIdentity(byte[] stored, GenerateLocalRpIdentityConfig config) {
        if (!isClassicalIdentity(stored)) {
            return new LoadedIdentity(localRpIdentityFromBytes(stored), false, false, null);
        }
        // Read the display metadata of the old descriptor without the PQ
        // codec: its keys and fields are the classical shape.
        String previousFingerprint = null;
        GenerateLocalRpIdentityConfig effective = new GenerateLocalRpIdentityConfig(config.appName, config.now);
        effective.localDomainHint = config.localDomainHint;
        effective.supportedSuites = config.supportedSuites;
        effective.lifetime = config.lifetime;
        try {
            Cbor.Value signed = Cbor.decode(bundleDescriptor(stored));
            Cbor.Value old = Cbor.decode(Cbor.requireBytes(signed, "descriptor"));
            previousFingerprint = Cbor.optText(old, "fingerprint");
            if (effective.appName == null) {
                effective.appName = Cbor.optText(old, "app_name");
            }
            if (effective.localDomainHint == null) {
                effective.localDomainHint = Cbor.optText(old, "local_domain_hint");
            }
            Cbor.Value suites = Cbor.mapGet(old, "supported_suites");
            if (effective.supportedSuites == null && suites != null) {
                List<String> parsed = new java.util.ArrayList<>();
                for (Cbor.Value v : Cbor.asArray(suites)) {
                    parsed.add(Cbor.AEAD_SUITE.decode(v));
                }
                effective.supportedSuites = parsed.isEmpty() ? null : parsed;
            }
        } catch (RuntimeException e) {
            // A damaged old descriptor only loses display metadata; the
            // caller's config still names the app.
        }
        return new LoadedIdentity(generateLocalRpIdentity(effective), true, false, previousFingerprint);
    }

    /**
     * Load the identity in {@code path}, or make one. On first start (no
     * file) it makes a new identity and saves it. When the file holds a
     * classical identity, it makes a new PQ identity and replaces the file:
     * it writes the new identity to a temporary file in the same directory,
     * flushes it to disk, and then moves it over the old file in one atomic
     * step. Thus the old identity stays on disk until the new one is saved.
     * The file is made readable by its owner only, where the file system
     * supports POSIX permissions.
     */
    public static LoadedIdentity loadOrCreateIdentityFile(Path path, GenerateLocalRpIdentityConfig config) {
        try {
            if (!Files.exists(path)) {
                LocalRpKeyMaterial created = generateLocalRpIdentity(config);
                writeIdentityFile(path, localRpIdentityToBytes(created));
                return new LoadedIdentity(created, false, true, null);
            }
            LoadedIdentity loaded = loadOrRekeyIdentity(Files.readAllBytes(path), config);
            if (loaded.rekeyed()) {
                writeIdentityFile(path, localRpIdentityToBytes(loaded.identity()));
            }
            return loaded;
        } catch (IOException e) {
            throw new SdkException(SdkException.Kind.INVALID_INPUT, "identity file " + path + ": " + e.getMessage(), e);
        }
    }

    private static void writeIdentityFile(Path path, byte[] bytes) throws IOException {
        Path dir = path.toAbsolutePath().getParent();
        Path tmp = Files.createTempFile(dir, path.getFileName().toString(), ".new");
        try {
            try {
                Files.setPosixFilePermissions(tmp, PosixFilePermissions.fromString("rw-------"));
            } catch (UnsupportedOperationException ignored) {
                // Not a POSIX file system: keep the platform default.
            }
            try (FileChannel ch = FileChannel.open(tmp, StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
                ByteBuffer buf = ByteBuffer.wrap(bytes);
                while (buf.hasRemaining()) {
                    ch.write(buf);
                }
                ch.force(true);
            }
            Files.move(tmp, path, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } finally {
            Files.deleteIfExists(tmp);
        }
    }
}
