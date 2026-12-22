//! `generate_local_rp_identity` and the raw-byte storage helpers (design
//! doc: "SDK API Shape", "Byte Storage Helpers"). Mirrors
//! `sdks/local-rp/rust/src/identity.rs` / `sdks/local-rp/go/identity.go`.
//!
//! A local RP identity is exactly one ML-DSA-65 signing keypair, one X-Wing
//! encryption keypair, and a self-signed `SignedLocalRpDescriptor` binding
//! them together. Each private key is a 32-byte seed. There is no
//! continuity story across rotation — generating a new identity means a new
//! fingerprint, full stop.
//!
//! Re-key on upgrade (docs/post-quantum-migration.md, D14): an identity
//! stored by an older SDK version is classical (Ed25519 + X25519).
//! `loadLocalRpIdentity` detects it, makes a new ML-DSA-65 + X-Wing
//! identity with the same app name, hint and suites, and tells the app to
//! save it. The new identity has a new fingerprint, so the operator must
//! approve it again at each LinkKeys domain.
//!
//! Security note (design doc, "Byte Storage Helpers"): the private key
//! fields in `LocalRpKeyMaterial` do not directly identify a user, but they
//! control this app's entire local RP identity — anyone holding them can
//! sign login requests and redeem claim tickets as this app. Store them with
//! ordinary application-secret care (the same care as a database credential
//! or API key), not merely as configuration.

const std = @import("std");
const types = @import("types.zig");
const xcrypto = @import("crypto.zig");
const local_rp = @import("local_rp.zig");
const cbor = @import("cbor.zig");

/// Default local RP key lifetime: 10 years (design doc, "One Signing Key
/// and One Encryption Key" — "Default lifetime: 10 years. Rotation is a
/// deliberate operator event.").
pub const default_lifetime_seconds: i64 = 3650 * 24 * 60 * 60;

pub const GenerateLocalRpIdentityConfig = struct {
    /// Display name shown on the IDP's consent screen. NOT identity — the
    /// design doc is explicit that approval keys on the fingerprint alone;
    /// this is audit/display metadata only.
    app_name: []const u8,
    /// Optional local domain/origin hint (e.g. "jukebox.lan"), also
    /// display/audit metadata, never an identity input.
    local_domain_hint: ?[]const u8 = null,
    /// AEAD suites this app can decrypt callbacks with, in preference
    /// order. Defaults to both registry suites (aes-256-gcm first,
    /// mandatory baseline; chacha20-poly1305 second, optional) when null.
    supported_suites: ?[]const []const u8 = null,
    /// Key/descriptor lifetime from `now`. Defaults to
    /// `default_lifetime_seconds` (10 years) when zero.
    lifetime_seconds: i64 = 0,
    /// Current time (Unix seconds) — never read from the system clock
    /// inside this package's pure logic, so callers control determinism.
    now: i64,
};

/// A local RP's full key material: signing keypair, encryption keypair, the
/// self-signed descriptor binding them (which also carries app_name,
/// local_domain_hint, supported_suites, and the created/expires
/// timestamps), and the identity fingerprint.
pub const LocalRpKeyMaterial = struct {
    /// ML-DSA-65 seed (xi).
    signing_private_key: [32]u8,
    /// ML-DSA-65 public key (1952 bytes).
    signing_public_key: []const u8,
    /// X-Wing seed.
    encryption_private_key: [32]u8,
    /// X-Wing public key (1216 bytes).
    encryption_public_key: []const u8,
    /// The self-signed envelope, reused as-is in every `beginLocalLogin`
    /// call rather than re-signed per login, so the identity's descriptor
    /// stays a single stable object for the key's whole lifetime.
    descriptor: types.SignedLocalRpDescriptor,
    /// `sha256(signing_public_key)` hex — the canonical identity anchor.
    fingerprint: []const u8,
};

const default_suite_ids = [_][]const u8{ "aes-256-gcm", "chacha20-poly1305" };

/// Implements `generate_local_rp_identity(config) -> LocalRpKeyMaterial`
/// (design doc, "SDK API Shape"). Generates a fresh ML-DSA-65 signing
/// keypair and a *separate* X-Wing encryption keypair (never algebraically
/// derived), builds and self-signs the `SignedLocalRpDescriptor` binding
/// them, and returns everything the app needs to persist.
pub fn generateLocalRpIdentity(allocator: std.mem.Allocator, config: GenerateLocalRpIdentityConfig) !LocalRpKeyMaterial {
    if (std.mem.trim(u8, config.app_name, " \t\r\n").len == 0) return error.InvalidInput;

    const signing = try xcrypto.generateMlDsa65KeyPair();
    const encryption = try xcrypto.generateXWingKeyPair();

    const suites = config.supported_suites orelse &default_suite_ids;
    if (suites.len == 0) return error.InvalidInput;

    const lifetime = if (config.lifetime_seconds == 0) default_lifetime_seconds else config.lifetime_seconds;

    var created_buf: [32]u8 = undefined;
    var expires_buf: [32]u8 = undefined;
    const created_at = try allocator.dupe(u8, try local_rp.formatTimestamp(&created_buf, config.now));
    const expires_at = try allocator.dupe(u8, try local_rp.formatTimestamp(&expires_buf, config.now + lifetime));

    const descriptor = try local_rp.buildLocalRpDescriptor(
        allocator,
        config.app_name,
        config.local_domain_hint,
        &signing.public_key,
        &encryption.public_key,
        suites,
        created_at,
        expires_at,
    );
    const fingerprint = try allocator.dupe(u8, descriptor.fingerprint);
    const signed_descriptor = try local_rp.signLocalRpDescriptor(allocator, descriptor, signing.seed);

    return .{
        .signing_private_key = signing.seed,
        .signing_public_key = descriptor.signing_public_key,
        .encryption_private_key = encryption.seed,
        .encryption_public_key = descriptor.encryption_public_key,
        .descriptor = signed_descriptor,
        .fingerprint = fingerprint,
    };
}

// ---------------------------------------------------------------------
// Byte storage helpers (design doc: "Byte Storage Helpers")
// ---------------------------------------------------------------------

pub fn signingKeyToBytes(key: [32]u8) [32]u8 {
    return key;
}
pub fn signingKeyFromBytes(b: []const u8) ![32]u8 {
    if (b.len != 32) return error.InvalidKeyLength;
    return b[0..32].*;
}
pub fn encryptionKeyToBytes(key: [32]u8) [32]u8 {
    return key;
}
pub fn encryptionKeyFromBytes(b: []const u8) ![32]u8 {
    if (b.len != 32) return error.InvalidKeyLength;
    return b[0..32].*;
}

/// The canonical fingerprint string form — a pass-through, since in this
/// SDK the fingerprint IS a hex string (design doc: "fingerprint: hex
/// string ... the existing LinkKeys fingerprint format, everywhere, with no
/// bytes variant").
pub fn fingerprintToString(fingerprint: []const u8) []const u8 {
    return fingerprint;
}

/// Parses/validates a fingerprint string: exactly 64 lowercase-normalized
/// hex characters (a SHA-256 digest). Rejects anything else so a malformed
/// value can never silently pass as a pin or an identity.
pub fn fingerprintFromString(allocator: std.mem.Allocator, s: []const u8) ![]u8 {
    const dns = @import("dns.zig");
    if (!dns.isValidFingerprint(s)) return error.InvalidInput;
    return std.ascii.allocLowerString(allocator, s);
}

/// Magic prefix for the identity-bundle byte format below. This is an
/// SDK-local storage convenience, NOT a protocol wire format — nothing in
/// dns-less-local-rp-design.md's Wire Precision governs it, and no
/// conformance vector covers it. `LKI2` holds an ML-DSA-65 + X-Wing
/// identity. `LKI1` is the classical (Ed25519 + X25519) layout that older
/// SDK versions wrote; `loadLocalRpIdentity` re-keys it.
const identity_bundle_magic = "LKI2";
const classical_identity_bundle_magic = "LKI1";
const bundle_header_len = 4 + 32 + 32 + 4;

/// Implements `local_rp_identity_to_bytes(identity) -> bytes` (design doc,
/// "SDK API Shape" + "Byte Storage Helpers": "identity bundle"). Packs both
/// private keys (32-byte seeds) and the signed descriptor (which already
/// carries both public keys, app_name, local_domain_hint, supported_suites,
/// and the created/expires timestamps) into one opaque blob an app can
/// store as a single secret/config value. Layout: `MAGIC(4) ||
/// signing_seed(32) || encryption_seed(32) || descriptor_len(4, BE) ||
/// descriptor_cbor`.
pub fn localRpIdentityToBytes(allocator: std.mem.Allocator, identity: LocalRpKeyMaterial) ![]u8 {
    const descriptor_bytes = try types.encodeSignedLocalRpDescriptor(allocator, identity.descriptor);
    var out = try std.ArrayList(u8).initCapacity(allocator, bundle_header_len + descriptor_bytes.len);
    try out.appendSlice(identity_bundle_magic);
    try out.appendSlice(&identity.signing_private_key);
    try out.appendSlice(&identity.encryption_private_key);
    var len_buf: [4]u8 = undefined;
    std.mem.writeInt(u32, &len_buf, @intCast(descriptor_bytes.len), .big);
    try out.appendSlice(&len_buf);
    try out.appendSlice(descriptor_bytes);
    return out.toOwnedSlice();
}

const SplitBundle = struct { signing_seed: [32]u8, encryption_seed: [32]u8, descriptor_bytes: []const u8 };

fn splitBundle(b: []const u8, magic: []const u8) !SplitBundle {
    if (b.len < bundle_header_len) return error.InvalidInput;
    if (!std.mem.eql(u8, b[0..4], magic)) return error.InvalidInput;
    const desc_len = std.mem.readInt(u32, b[68..72], .big);
    if (@as(u64, bundle_header_len) + @as(u64, desc_len) > b.len) return error.InvalidInput;
    return .{ .signing_seed = b[4..36].*, .encryption_seed = b[36..68].*, .descriptor_bytes = b[bundle_header_len .. bundle_header_len + desc_len] };
}

/// True when `b` is an identity bundle in the classical layout that an older
/// SDK version wrote. `loadLocalRpIdentity` re-keys such an identity.
pub fn isClassicalIdentityBytes(b: []const u8) bool {
    return b.len >= 4 and std.mem.eql(u8, b[0..4], classical_identity_bundle_magic);
}

/// Inverse of `localRpIdentityToBytes`. Public keys and the fingerprint are
/// read back out of the embedded descriptor; the stored seeds must derive
/// exactly those public keys, so a damaged or mixed-up bundle fails here and
/// not at the first login. This function does no signature/expiry
/// verification (that is `checkExpirations`'s and the protocol verification
/// chain's job). A classical bundle (`isClassicalIdentityBytes`) is
/// `error.ClassicalIdentity`: use `loadLocalRpIdentity` to re-key it.
pub fn localRpIdentityFromBytes(allocator: std.mem.Allocator, b: []const u8) !LocalRpKeyMaterial {
    if (isClassicalIdentityBytes(b)) return error.ClassicalIdentity;
    const parts = try splitBundle(b, identity_bundle_magic);

    const signed_descriptor = try types.decodeSignedLocalRpDescriptor(allocator, parts.descriptor_bytes);
    const descriptor = try types.decodeLocalRpDescriptor(allocator, signed_descriptor.descriptor);

    if (!std.mem.eql(u8, descriptor.signing_algorithm, local_rp.local_rp_signing_algorithm) or
        !std.mem.eql(u8, descriptor.encryption_algorithm, local_rp.local_rp_encryption_algorithm))
    {
        return error.ClassicalIdentity;
    }
    const signing = try xcrypto.mlDsa65KeyPairFromSeed(parts.signing_seed);
    const encryption = try xcrypto.xWingKeyPairFromSeed(parts.encryption_seed);
    if (!std.mem.eql(u8, &signing.public_key, descriptor.signing_public_key) or
        !std.mem.eql(u8, &encryption.public_key, descriptor.encryption_public_key))
    {
        return error.InvalidInput;
    }

    return .{
        .signing_private_key = parts.signing_seed,
        .signing_public_key = descriptor.signing_public_key,
        .encryption_private_key = parts.encryption_seed,
        .encryption_public_key = descriptor.encryption_public_key,
        .descriptor = signed_descriptor,
        .fingerprint = descriptor.fingerprint,
    };
}

pub const LoadLocalRpIdentityConfig = struct {
    /// Current time (Unix seconds). Used only when a re-key happens.
    now: i64,
    /// Lifetime of a re-keyed identity. Defaults to
    /// `default_lifetime_seconds` when zero.
    lifetime_seconds: i64 = 0,
};

pub const LoadedLocalRpIdentity = struct {
    identity: LocalRpKeyMaterial,
    /// True when the stored identity was classical and this call made a new
    /// ML-DSA-65 + X-Wing identity. Then the app must:
    ///   1. save `stored_bytes` (the new identity) durably,
    ///   2. only after that, delete the old identity,
    ///   3. register the new descriptor again (the operator approves it again
    ///      at each LinkKeys domain; the fingerprint is new).
    rekeyed: bool,
    /// The bytes to store. Equal to the input when `rekeyed` is false.
    stored_bytes: []const u8,
    /// The old (classical) fingerprint when `rekeyed` is true, for the app's
    /// audit log and for the operator, who revokes the old approval.
    previous_fingerprint: ?[]const u8 = null,
};

/// Loads a stored identity bundle, and re-keys a classical one (D14). A
/// classical bundle keeps its app_name, local_domain_hint and
/// supported_suites; everything else is new. This function never deletes
/// anything: the app keeps the old bytes until it has saved
/// `stored_bytes`.
pub fn loadLocalRpIdentity(allocator: std.mem.Allocator, stored: []const u8, config: LoadLocalRpIdentityConfig) !LoadedLocalRpIdentity {
    if (!isClassicalIdentityBytes(stored)) {
        return .{ .identity = try localRpIdentityFromBytes(allocator, stored), .rekeyed = false, .stored_bytes = stored };
    }

    // The classical descriptor has no algorithm fields and 32-byte keys, so
    // the current decoder refuses it. Read only the display fields this
    // re-key keeps.
    const parts = try splitBundle(stored, classical_identity_bundle_magic);
    const signed_descriptor = try types.decodeSignedLocalRpDescriptor(allocator, parts.descriptor_bytes);
    const legacy = try cbor.decode(allocator, signed_descriptor.descriptor);
    const app_name = try cbor.asText(try cbor.require(legacy, "app_name"));
    const hint: ?[]const u8 = if (cbor.mapGet(legacy, "local_domain_hint")) |h| try cbor.asText(h) else null;
    const previous_fingerprint: ?[]const u8 = if (cbor.mapGet(legacy, "fingerprint")) |f| try cbor.asText(f) else null;
    var suites = std.ArrayList([]const u8).init(allocator);
    if (cbor.mapGet(legacy, "supported_suites")) |v| {
        for (try cbor.asArray(v)) |item| {
            const label = types.aeadSuiteFromValue(item) catch continue;
            try suites.append(label);
        }
    }

    const fresh = try generateLocalRpIdentity(allocator, .{
        .app_name = app_name,
        .local_domain_hint = hint,
        .supported_suites = if (suites.items.len > 0) suites.items else null,
        .lifetime_seconds = config.lifetime_seconds,
        .now = config.now,
    });
    return .{
        .identity = fresh,
        .rekeyed = true,
        .stored_bytes = try localRpIdentityToBytes(allocator, fresh),
        .previous_fingerprint = previous_fingerprint,
    };
}

/// Implements `check_expirations(identity, now) -> ExpirationStatus`
/// (design doc, "SDK API Shape" / "Expiration Helper"). Thin wrapper over
/// `local_rp.checkExpirationsAt`, taking the identity's descriptor
/// `expires_at` directly. The SDK reports facts; the app decides whether to
/// warn admins, warn users, block login, renew, or ignore.
pub fn checkExpirations(allocator: std.mem.Allocator, identity: LocalRpKeyMaterial, now: i64) !local_rp.ExpirationStatus {
    const descriptor = try types.decodeLocalRpDescriptor(allocator, identity.descriptor.descriptor);
    return local_rp.checkExpirationsAt(descriptor.expires_at, now);
}

test "generateLocalRpIdentity then identity bundle round trip" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const now: i64 = try local_rp.parseTimestamp("2026-01-01T00:00:00Z");
    const identity = try generateLocalRpIdentity(a, .{ .app_name = "Round Trip App", .now = now });

    const bundle = try localRpIdentityToBytes(a, identity);
    const restored = try localRpIdentityFromBytes(a, bundle);

    try std.testing.expectEqualSlices(u8, &identity.signing_private_key, &restored.signing_private_key);
    try std.testing.expectEqualSlices(u8, &identity.encryption_private_key, &restored.encryption_private_key);
    try std.testing.expectEqualSlices(u8, identity.signing_public_key, restored.signing_public_key);
    try std.testing.expectEqualSlices(u8, identity.encryption_public_key, restored.encryption_public_key);
    try std.testing.expectEqual(@as(usize, xcrypto.ml_dsa_65_public_key_length), restored.signing_public_key.len);
    try std.testing.expectEqual(@as(usize, xcrypto.x_wing_public_key_length), restored.encryption_public_key.len);

    // A current bundle loads as-is: no re-key.
    const loaded = try loadLocalRpIdentity(a, bundle, .{ .now = now });
    try std.testing.expect(!loaded.rekeyed);
    try std.testing.expectEqualStrings(identity.fingerprint, loaded.identity.fingerprint);

    // A bundle whose seed does not derive the descriptor key is refused.
    const damaged = try a.dupe(u8, bundle);
    damaged[4] ^= 1;
    try std.testing.expectError(error.InvalidInput, localRpIdentityFromBytes(a, damaged));
    try std.testing.expectEqualStrings(identity.fingerprint, restored.fingerprint);

    const status = try checkExpirations(a, restored, now);
    try std.testing.expectEqual(local_rp.ExpirationLevel.ok, status.level);
}

test "generateLocalRpIdentity rejects empty app_name" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    try std.testing.expectError(error.InvalidInput, generateLocalRpIdentity(arena.allocator(), .{ .app_name = "   ", .now = 0 }));
}

test "fingerprintFromString rejects non-fingerprint strings" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    try std.testing.expectError(error.InvalidInput, fingerprintFromString(arena.allocator(), "deadbeef"));
}

/// Builds a classical (`LKI1`) bundle exactly as the previous SDK version
/// wrote it: Ed25519 + X25519 keys, a descriptor without algorithm fields.
fn legacyClassicalBundle(a: std.mem.Allocator) ![]u8 {
    const sign_seed = [_]u8{1} ** 32;
    const enc_seed = [_]u8{2} ** 32;
    const ed = try xcrypto.Ed25519.KeyPair.generateDeterministic(sign_seed);
    const ed_pub = ed.public_key.toBytes();
    const x_pub = try xcrypto.X25519.recoverPublicKey(enc_seed);
    const fp = xcrypto.fingerprintHex(&ed_pub);
    const suites = [_]cbor.Value{cbor.uint(2)};
    const created = cbor.text("2025-01-01T00:00:00Z");
    const expires = cbor.text("2035-01-01T00:00:00Z");
    const entries = [_]cbor.Entry{
        .{ .key = cbor.text("app_name"), .value = cbor.text("Old Jukebox") },
        .{ .key = cbor.text("local_domain_hint"), .value = cbor.text("jukebox.lan") },
        .{ .key = cbor.text("signing_public_key"), .value = cbor.bytesVal(&ed_pub) },
        .{ .key = cbor.text("encryption_public_key"), .value = cbor.bytesVal(&x_pub) },
        .{ .key = cbor.text("fingerprint"), .value = cbor.text(&fp) },
        .{ .key = cbor.text("supported_suites"), .value = cbor.arrayVal(&suites) },
        .{ .key = cbor.text("created_at"), .value = cbor.tagVal(0, &created) },
        .{ .key = cbor.text("expires_at"), .value = cbor.tagVal(0, &expires) },
    };
    const descriptor = try cbor.encodeAlloc(a, cbor.mapVal(&entries));
    const sig_input = try local_rp.envelopeSignatureInput(a, local_rp.ctx_local_rp_descriptor, descriptor);
    const sig = try xcrypto.signEd25519(sign_seed, sig_input);
    const signed = try types.encodeSignedLocalRpDescriptor(a, .{ .descriptor = descriptor, .signature = &sig });

    var out = std.ArrayList(u8).init(a);
    try out.appendSlice("LKI1");
    try out.appendSlice(&sign_seed);
    try out.appendSlice(&enc_seed);
    var len_buf: [4]u8 = undefined;
    std.mem.writeInt(u32, &len_buf, @intCast(signed.len), .big);
    try out.appendSlice(&len_buf);
    try out.appendSlice(signed);
    return out.toOwnedSlice();
}

test "a classical identity is re-keyed to ML-DSA-65 + X-Wing on load" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const old = try legacyClassicalBundle(a);
    try std.testing.expect(isClassicalIdentityBytes(old));
    try std.testing.expectError(error.ClassicalIdentity, localRpIdentityFromBytes(a, old));

    const now: i64 = try local_rp.parseTimestamp("2026-12-21T00:00:00Z");
    const loaded = try loadLocalRpIdentity(a, old, .{ .now = now });
    try std.testing.expect(loaded.rekeyed);
    const old_fp = xcrypto.fingerprintHex(&(try xcrypto.Ed25519.KeyPair.generateDeterministic([_]u8{1} ** 32)).public_key.toBytes());
    try std.testing.expectEqualStrings(&old_fp, loaded.previous_fingerprint.?);
    try std.testing.expect(!std.mem.eql(u8, &old_fp, loaded.identity.fingerprint));

    // The new descriptor is PQ, verifies, and keeps the display fields.
    const d = try local_rp.verifyLocalRpDescriptor(a, loaded.identity.descriptor, now, local_rp.default_clock_skew_seconds);
    try std.testing.expectEqualStrings("ml_dsa_65", d.signing_algorithm);
    try std.testing.expectEqualStrings("x_wing", d.encryption_algorithm);
    try std.testing.expectEqualStrings("Old Jukebox", d.app_name);
    try std.testing.expectEqualStrings("jukebox.lan", d.local_domain_hint.?);
    try std.testing.expectEqual(@as(usize, 1), d.supported_suites.len);
    try std.testing.expectEqualStrings("chacha20-poly1305", d.supported_suites[0]);

    // The bytes to save are a current bundle that loads with no re-key.
    try std.testing.expect(!isClassicalIdentityBytes(loaded.stored_bytes));
    const again = try loadLocalRpIdentity(a, loaded.stored_bytes, .{ .now = now });
    try std.testing.expect(!again.rekeyed);
    try std.testing.expectEqualStrings(loaded.identity.fingerprint, again.identity.fingerprint);
}
