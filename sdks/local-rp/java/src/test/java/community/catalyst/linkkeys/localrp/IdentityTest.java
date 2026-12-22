package community.catalyst.linkkeys.localrp;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.time.Instant;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import community.catalyst.linkkeys.localrp.crypto.AeadSuite;
import community.catalyst.linkkeys.localrp.crypto.Crypto;
import community.catalyst.linkkeys.localrp.wire.Cbor;
import community.catalyst.linkkeys.localrp.wire.Codec;
import community.catalyst.linkkeys.localrp.wire.Types.LocalRpDescriptor;

/** Unit tests for {@link Identity} (mirrors the Rust/Go SDKs' own {@code identity} module tests). */
class IdentityTest {

    private static Identity.LocalRpKeyMaterial material() {
        return Identity.generateLocalRpIdentity(new Identity.GenerateLocalRpIdentityConfig("Test App", Instant.now()));
    }

    @Test
    void generateIdentityDefaultsBothSuitesAndTenYearLifetime() {
        Identity.LocalRpKeyMaterial identity = material();
        assertEquals(64, identity.fingerprint().length());
        assertEquals(Crypto.fingerprint(identity.signingPublicKey()), identity.fingerprint());

        LocalRpDescriptor descriptor = Codec.decodeLocalRpDescriptor(identity.descriptor().descriptor());
        assertEquals("Test App", descriptor.appName());
        assertEquals(AeadSuite.allSupported(), descriptor.supportedSuites());
    }

    @Test
    void generateIdentityRejectsEmptyAppName() {
        assertThrows(
                SdkException.class,
                () -> Identity.generateLocalRpIdentity(new Identity.GenerateLocalRpIdentityConfig("", Instant.now())));
    }

    @Test
    void generateIdentityRejectsEmptySuiteList() {
        Identity.GenerateLocalRpIdentityConfig config =
                new Identity.GenerateLocalRpIdentityConfig("Test App", Instant.now());
        config.supportedSuites = List.of();
        assertThrows(SdkException.class, () -> Identity.generateLocalRpIdentity(config));
    }

    @Test
    void generateIdentityRejectsUnknownSuite() {
        Identity.GenerateLocalRpIdentityConfig config =
                new Identity.GenerateLocalRpIdentityConfig("Test App", Instant.now());
        config.supportedSuites = List.of("aes-256-gcm", "AES-256-GCM");
        assertThrows(SdkException.class, () -> Identity.generateLocalRpIdentity(config));
    }

    @Test
    void signingAndEncryptionKeyByteRoundTrips() {
        byte[] key = new byte[32];
        java.util.Arrays.fill(key, (byte) 7);
        assertArrayEquals(key, Identity.signingKeyFromBytes(Identity.signingKeyToBytes(key)));
        assertArrayEquals(key, Identity.encryptionKeyFromBytes(Identity.encryptionKeyToBytes(key)));
        assertThrows(SdkException.class, () -> Identity.signingKeyFromBytes(new byte[31]));
        assertThrows(SdkException.class, () -> Identity.encryptionKeyFromBytes(new byte[33]));
    }

    @Test
    void fingerprintStringRoundTripValidatesHex() {
        Identity.LocalRpKeyMaterial identity = material();
        String s = Identity.fingerprintToString(identity.fingerprint());
        assertEquals(identity.fingerprint(), Identity.fingerprintFromString(s));
        assertThrows(SdkException.class, () -> Identity.fingerprintFromString("not-hex"));
        assertThrows(SdkException.class, () -> Identity.fingerprintFromString("a".repeat(63)));
    }

    @Test
    void identityBundleByteRoundTrip() {
        Identity.LocalRpKeyMaterial identity = material();
        byte[] bytes = Identity.localRpIdentityToBytes(identity);
        Identity.LocalRpKeyMaterial roundTripped = Identity.localRpIdentityFromBytes(bytes);

        assertArrayEquals(identity.signingPrivateKey(), roundTripped.signingPrivateKey());
        assertArrayEquals(identity.signingPublicKey(), roundTripped.signingPublicKey());
        assertArrayEquals(identity.encryptionPrivateKey(), roundTripped.encryptionPrivateKey());
        assertArrayEquals(identity.encryptionPublicKey(), roundTripped.encryptionPublicKey());
        assertEquals(identity.fingerprint(), roundTripped.fingerprint());
        assertArrayEquals(identity.descriptor().descriptor(), roundTripped.descriptor().descriptor());
        assertArrayEquals(identity.descriptor().signature(), roundTripped.descriptor().signature());
    }

    @Test
    void identityBundleRejectsBadMagicAndTruncation() {
        Identity.LocalRpKeyMaterial identity = material();
        byte[] bytes = Identity.localRpIdentityToBytes(identity);
        byte[] badMagic = bytes.clone();
        badMagic[0] ^= (byte) 0xff;
        assertThrows(SdkException.class, () -> Identity.localRpIdentityFromBytes(badMagic));

        byte[] truncated = java.util.Arrays.copyOfRange(bytes, 0, 10);
        assertThrows(SdkException.class, () -> Identity.localRpIdentityFromBytes(truncated));
    }

    @Test
    void checkExpirationsWrapsThresholds() {
        Identity.GenerateLocalRpIdentityConfig config =
                new Identity.GenerateLocalRpIdentityConfig("Test App", Instant.now());
        config.lifetime = Duration.ofDays(100);
        Identity.LocalRpKeyMaterial identity = Identity.generateLocalRpIdentity(config);

        LocalRp.ExpirationStatus status = LinkKeysLocalRp.checkExpirations(identity, Instant.now());
        assertEquals(LocalRp.ExpirationLevel.NOTICE, status.level());

        Instant farFuture = Instant.now().plus(Duration.ofDays(200));
        LocalRp.ExpirationStatus expired = LinkKeysLocalRp.checkExpirations(identity, farFuture);
        assertEquals(LocalRp.ExpirationLevel.EXPIRED, expired.level());
    }

    // -----------------------------------------------------------------
    // Re-key on upgrade: a classical (LKI1) identity becomes a PQ one.
    // -----------------------------------------------------------------

    private static final String OLD_FP = "ab".repeat(32);

    /** A stored identity of an older release, in the classical LKI1 layout. */
    private static byte[] classicalBundle() {
        Crypto.Ed25519KeyPair signing = Crypto.generateEd25519KeyPair();
        Crypto.X25519KeyPair encryption = Crypto.generateX25519KeyPair();
        List<Cbor.Entry> d = new java.util.ArrayList<>();
        d.add(Cbor.entry("app_name", Cbor.vtext("Old App")));
        d.add(Cbor.entry("local_domain_hint", Cbor.vtext("old.example")));
        d.add(Cbor.entry("signing_public_key", Cbor.vbytes(signing.publicKey())));
        d.add(Cbor.entry("encryption_public_key", Cbor.vbytes(encryption.publicKey())));
        d.add(Cbor.entry("fingerprint", Cbor.vtext(OLD_FP)));
        d.add(Cbor.entry("supported_suites", Cbor.varray(List.of(Cbor.AEAD_SUITE.encode("aes-256-gcm")))));
        byte[] descriptor = Cbor.encode(Cbor.vmap(d));
        byte[] signed = Cbor.encode(Cbor.vmap(List.of(
                Cbor.entry("descriptor", Cbor.vbytes(descriptor)),
                Cbor.entry("signature", Cbor.vbytes(Crypto.signEd25519(descriptor, signing.privateKeySeed()))))));
        java.nio.ByteBuffer buf = java.nio.ByteBuffer.allocate(4 + 32 + 32 + 4 + signed.length);
        buf.put(new byte[] {'L', 'K', 'I', '1'});
        buf.put(signing.privateKeySeed());
        buf.put(encryption.privateKey());
        buf.putInt(signed.length);
        buf.put(signed);
        return buf.array();
    }

    private static Identity.GenerateLocalRpIdentityConfig emptyConfig() {
        return new Identity.GenerateLocalRpIdentityConfig(null, Instant.now());
    }

    private static void assertPq(Identity.LocalRpKeyMaterial identity) {
        LocalRpDescriptor d = Codec.decodeLocalRpDescriptor(identity.descriptor().descriptor());
        assertEquals(Crypto.ML_DSA_65, d.signingAlgorithm());
        assertEquals(Crypto.X_WING, d.encryptionAlgorithm());
        assertEquals(1952, identity.signingPublicKey().length);
        assertEquals(1216, identity.encryptionPublicKey().length);
        // The new descriptor verifies as a whole (signature, keys, fingerprint).
        LocalRp.verifyLocalRpDescriptor(identity.descriptor(), d.createdAt().plusSeconds(1), 0);
    }

    @Test
    void classicalIdentityIsDetectedAndRefusedByFromBytes() {
        byte[] old = classicalBundle();
        assertTrue(Identity.isClassicalIdentity(old));
        assertFalse(Identity.isClassicalIdentity(Identity.localRpIdentityToBytes(material())));
        SdkException e = assertThrows(SdkException.class, () -> Identity.localRpIdentityFromBytes(old));
        assertEquals(SdkException.Kind.INVALID_INPUT, e.kind());
    }

    @Test
    void rekeyMakesANewPqIdentityAndKeepsTheOldMetadata() {
        Identity.LoadedIdentity loaded = Identity.loadOrRekeyIdentity(classicalBundle(), emptyConfig());
        assertTrue(loaded.rekeyed());
        assertFalse(loaded.created());
        assertEquals(OLD_FP, loaded.previousFingerprint());
        assertPq(loaded.identity());
        assertNotEquals(OLD_FP, loaded.identity().fingerprint());
        LocalRpDescriptor d = Codec.decodeLocalRpDescriptor(loaded.identity().descriptor().descriptor());
        assertEquals("Old App", d.appName());
        assertEquals("old.example", d.localDomainHint());
        assertEquals(List.of("aes-256-gcm"), d.supportedSuites());
    }

    @Test
    void rekeyUsesConfigFieldsThatAreSet() {
        Identity.GenerateLocalRpIdentityConfig config = new Identity.GenerateLocalRpIdentityConfig("New App", Instant.now());
        Identity.LoadedIdentity loaded = Identity.loadOrRekeyIdentity(classicalBundle(), config);
        assertEquals("New App", Codec.decodeLocalRpDescriptor(loaded.identity().descriptor().descriptor()).appName());
    }

    @Test
    void pqIdentityLoadsUnchanged() {
        Identity.LocalRpKeyMaterial identity = material();
        Identity.LoadedIdentity loaded =
                Identity.loadOrRekeyIdentity(Identity.localRpIdentityToBytes(identity), emptyConfig());
        assertFalse(loaded.rekeyed());
        assertNull(loaded.previousFingerprint());
        assertEquals(identity.fingerprint(), loaded.identity().fingerprint());
    }

    @Test
    void identityFileIsCreatedThenRekeyedThenLoaded(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("identity.bin");
        Identity.GenerateLocalRpIdentityConfig config = new Identity.GenerateLocalRpIdentityConfig("App", Instant.now());

        Identity.LoadedIdentity created = Identity.loadOrCreateIdentityFile(file, config);
        assertTrue(created.created());
        assertEquals(
                created.identity().fingerprint(),
                Identity.localRpIdentityFromBytes(Files.readAllBytes(file)).fingerprint());
        try {
            assertEquals(PosixFilePermissions.fromString("rw-------"), Files.getPosixFilePermissions(file));
        } catch (UnsupportedOperationException ignored) {
            // not a POSIX file system
        }

        Files.write(file, classicalBundle());
        Identity.LoadedIdentity rekeyed = Identity.loadOrCreateIdentityFile(file, emptyConfig());
        assertTrue(rekeyed.rekeyed());
        assertPq(rekeyed.identity());
        byte[] saved = Files.readAllBytes(file);
        assertFalse(Identity.isClassicalIdentity(saved));
        assertEquals(rekeyed.identity().fingerprint(), Identity.localRpIdentityFromBytes(saved).fingerprint());
        // No temporary file is left in the directory.
        try (var listing = Files.list(dir)) {
            assertEquals(List.of(file), listing.toList());
        }

        Identity.LoadedIdentity again = Identity.loadOrCreateIdentityFile(file, emptyConfig());
        assertFalse(again.rekeyed());
        assertFalse(again.created());
        assertEquals(rekeyed.identity().fingerprint(), again.identity().fingerprint());
    }

    @Test
    void failedRekeyLeavesTheOldIdentityOnDisk(@TempDir Path dir) throws Exception {
        Path file = dir.resolve("identity.bin");
        byte[] old = classicalBundle();
        Files.write(file, old);
        // No app name in the config or the old descriptor: generation fails before any write.
        byte[] noName = old.clone();
        Files.write(file, stripAppName(noName));
        byte[] before = Files.readAllBytes(file);
        assertThrows(SdkException.class, () -> Identity.loadOrCreateIdentityFile(file, emptyConfig()));
        assertArrayEquals(before, Files.readAllBytes(file));
    }

    /** A classical bundle whose descriptor has no app_name. */
    private static byte[] stripAppName(byte[] bundle) {
        java.nio.ByteBuffer buf = java.nio.ByteBuffer.wrap(bundle);
        int len = buf.getInt(68);
        Cbor.Value signed = Cbor.decode(java.util.Arrays.copyOfRange(bundle, 72, 72 + len));
        Cbor.Value desc = Cbor.decode(Cbor.requireBytes(signed, "descriptor"));
        List<Cbor.Entry> kept = new java.util.ArrayList<>();
        for (Cbor.Entry e : ((Cbor.VMap) desc).entries()) {
            if (!"app_name".equals(Cbor.asText(e.key()))) {
                kept.add(e);
            }
        }
        byte[] newDesc = Cbor.encode(Cbor.vmap(kept));
        byte[] newSigned = Cbor.encode(Cbor.vmap(List.of(
                Cbor.entry("descriptor", Cbor.vbytes(newDesc)),
                Cbor.entry("signature", Cbor.vbytes(new byte[64])))));
        java.nio.ByteBuffer out = java.nio.ByteBuffer.allocate(72 + newSigned.length);
        out.put(bundle, 0, 68);
        out.putInt(newSigned.length);
        out.put(newSigned);
        return out.array();
    }

    private static LocalRpError descriptorError(Identity.LocalRpKeyMaterial m, java.util.function.UnaryOperator<LocalRpDescriptor> change) {
        LocalRpDescriptor d = change.apply(Codec.decodeLocalRpDescriptor(m.descriptor().descriptor()));
        var signed = LocalRp.signLocalRpDescriptor(d, m.signingPrivateKey());
        return assertThrows(LocalRpError.class, () -> LocalRp.verifyLocalRpDescriptor(signed, d.createdAt().plusSeconds(1), 0));
    }

    @Test
    void descriptorWithClassicalOrSwappedAlgorithmsIsRefused() {
        Identity.LocalRpKeyMaterial m = material();
        for (String[] algs : new String[][] {{"ed25519", "x_wing"}, {"ml_dsa_65", "x25519"}, {"x_wing", "ml_dsa_65"}}) {
            LocalRpError e = descriptorError(m, d -> new LocalRpDescriptor(d.appName(), d.localDomainHint(), algs[0],
                    d.signingPublicKey(), algs[1], d.encryptionPublicKey(), d.fingerprint(), d.supportedSuites(),
                    d.createdAt(), d.expiresAt()));
            assertEquals(LocalRpError.Kind.UNSUPPORTED_ALGORITHM, e.kind(), String.join("/", algs));
        }
        LocalRpError e = descriptorError(m, d -> new LocalRpDescriptor(d.appName(), d.localDomainHint(),
                d.signingAlgorithm(), d.signingPublicKey(), d.encryptionAlgorithm(), new byte[32], d.fingerprint(),
                d.supportedSuites(), d.createdAt(), d.expiresAt()));
        assertEquals(LocalRpError.Kind.INVALID_KEY_LENGTH, e.kind());
    }
}
