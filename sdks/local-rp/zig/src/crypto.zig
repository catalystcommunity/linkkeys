//! Crypto primitives for the DNS-less local RP protocol. Mirrors
//! `crates/liblinkkeys/src/crypto.rs`.
//!
//!   - ML-DSA-65 (FIPS 204, pure, empty context): the system OpenSSL
//!     (3.5 or later) through `ossl.zig`. Zig 0.14.1's `std.crypto` has no
//!     ML-DSA. The private key is the 32-byte seed (xi); the key pair is
//!     derived from it. Production signing is hedged (random `rnd`).
//!   - X-Wing KEM (draft-connolly-cfrg-xwing-kem-06): built here from
//!     OpenSSL ML-KEM-768, `std.crypto.dh.X25519`, and std SHA3-256 /
//!     SHAKE256, exactly per the draft. (The Zig 0.14.1 std ML-KEM key
//!     generation does not give the FIPS 203 keys, so it is not used.) The
//!     X-Wing test vectors in `crates/liblinkkeys/tests/data/pq_known_answers.json`
//!     prove it (`tests/conformance.zig`).
//!   - Ed25519: verification only, and only before `classical_sunset_unix`
//!     (`std.crypto.sign.Ed25519`). Test fixtures can still sign with it.
//!   - AES-256-GCM, ChaCha20-Poly1305 (IETF 12-byte nonce, 16-byte tag),
//!     HKDF-SHA256, SHA-256: `std.crypto`.

const std = @import("std");
const crypto = std.crypto;
const ossl = @import("ossl.zig");
const c = ossl.c;

pub const Ed25519 = crypto.sign.Ed25519;
pub const X25519 = crypto.dh.X25519;
/// ML-KEM-768 sizes (FIPS 203). The ML-KEM operations use OpenSSL: the
/// Zig 0.14.1 std ML-KEM key generation does not match FIPS 203 (it hashes
/// `k || d` in place of `d || k`), so its keys fail the X-Wing vectors.
pub const ml_kem_768_public_key_length = 1184;
pub const ml_kem_768_ciphertext_length = 1088;
pub const Sha3_256 = crypto.hash.sha3.Sha3_256;
pub const Shake256 = crypto.hash.sha3.Shake256;
pub const Aes256Gcm = crypto.aead.aes_gcm.Aes256Gcm;
pub const ChaCha20Poly1305 = crypto.aead.chacha_poly.ChaCha20Poly1305;
pub const HkdfSha256 = crypto.kdf.hkdf.HkdfSha256;
pub const Sha256 = crypto.hash.sha2.Sha256;

pub fn randomBytes(buf: []u8) void {
    crypto.random.bytes(buf);
}

/// `sha256(public_key_bytes)`, lowercase hex — the canonical LinkKeys
/// fingerprint format used everywhere (DNS `fp=` records, channel-binding keys,
/// local RP identity). Matches `liblinkkeys::crypto::fingerprint` exactly.
pub fn fingerprintHex(public_key_bytes: []const u8) [64]u8 {
    var digest: [32]u8 = undefined;
    Sha256.hash(public_key_bytes, &digest, .{});
    return std.fmt.bytesToHex(digest, .lower);
}

pub fn hexEncode(allocator: std.mem.Allocator, bytes: []const u8) ![]u8 {
    const out = try allocator.alloc(u8, bytes.len * 2);
    const alphabet = "0123456789abcdef";
    for (bytes, 0..) |b, i| {
        out[i * 2] = alphabet[b >> 4];
        out[i * 2 + 1] = alphabet[b & 0x0f];
    }
    return out;
}

pub fn hexDecodeFixed(comptime n: usize, hex: []const u8) ![n]u8 {
    if (hex.len != n * 2) return error.InvalidKeyLength;
    var out: [n]u8 = undefined;
    _ = try std.fmt.hexToBytes(&out, hex);
    return out;
}

pub fn hexDecodeAlloc(allocator: std.mem.Allocator, hex: []const u8) ![]u8 {
    if (hex.len % 2 != 0) return error.InvalidHex;
    const out = try allocator.alloc(u8, hex.len / 2);
    _ = try std.fmt.hexToBytes(out, hex);
    return out;
}

// ---------------------------------------------------------------------
// Algorithm labels and sizes (KeyAlgorithm text ids — exact strings, bound
// into KDF contexts)
// ---------------------------------------------------------------------

pub const alg_ed25519 = "ed25519";
pub const alg_x25519 = "x25519";
pub const alg_ml_dsa_65 = "ml_dsa_65";
pub const alg_x_wing = "x_wing";

pub const seed_length = 32;
pub const ml_dsa_65_public_key_length = 1952;
pub const ml_dsa_65_signature_length = 3309;
pub const x_wing_public_key_length = ml_kem_768_public_key_length + X25519.public_length;
pub const x_wing_ciphertext_length = ml_kem_768_ciphertext_length + X25519.public_length;
pub const x_wing_shared_secret_length = 32;

comptime {
    std.debug.assert(x_wing_public_key_length == 1216);
    std.debug.assert(x_wing_ciphertext_length == 1120);
}

/// End of the classical migration window, 2027-01-21T00:00:00Z. From this
/// instant no verifier accepts an Ed25519 signature
/// (`liblinkkeys::crypto::CLASSICAL_SUNSET_UNIX`).
pub const classical_sunset_unix: i64 = 1_800_489_600;

pub fn classicalAcceptedAt(now: i64) bool {
    return now < classical_sunset_unix;
}

/// True for a key algorithm that can sign (`ml_dsa_65`, `ed25519`).
pub fn isSigningAlgorithm(label: []const u8) bool {
    return std.mem.eql(u8, label, alg_ml_dsa_65) or std.mem.eql(u8, label, alg_ed25519);
}

/// The expected public-key length of a key algorithm, or null for an
/// unknown label.
pub fn publicKeyLength(label: []const u8) ?usize {
    if (std.mem.eql(u8, label, alg_ml_dsa_65)) return ml_dsa_65_public_key_length;
    if (std.mem.eql(u8, label, alg_x_wing)) return x_wing_public_key_length;
    if (std.mem.eql(u8, label, alg_ed25519) or std.mem.eql(u8, label, alg_x25519)) return 32;
    return null;
}

// ---------------------------------------------------------------------
// ML-DSA-65 (OpenSSL)
// ---------------------------------------------------------------------

pub const MlDsa65KeyPair = struct {
    /// The 32-byte FIPS 204 seed (xi): the private key.
    seed: [seed_length]u8,
    public_key: [ml_dsa_65_public_key_length]u8,
};

fn mlDsaKeyFromSeed(seed: *const [seed_length]u8) !*c.EVP_PKEY {
    ossl.clearErrors();
    const ctx = c.EVP_PKEY_CTX_new_from_name(null, "ML-DSA-65", null) orelse return error.MlDsaUnavailable;
    defer c.EVP_PKEY_CTX_free(ctx);
    if (c.EVP_PKEY_fromdata_init(ctx) != 1) return error.MlDsaUnavailable;
    var seed_copy = seed.*;
    defer std.crypto.secureZero(u8, &seed_copy);
    var params = [_]c.OSSL_PARAM{
        c.OSSL_PARAM_construct_octet_string(c.OSSL_PKEY_PARAM_ML_DSA_SEED, &seed_copy, seed_copy.len),
        c.OSSL_PARAM_construct_end(),
    };
    var pkey: ?*c.EVP_PKEY = null;
    if (c.EVP_PKEY_fromdata(ctx, &pkey, c.EVP_PKEY_KEYPAIR, &params) != 1) return error.MlDsaKeyInvalid;
    return pkey orelse error.MlDsaKeyInvalid;
}

fn mlDsaKeyFromPublic(public_key: []const u8) !*c.EVP_PKEY {
    if (public_key.len != ml_dsa_65_public_key_length) return error.InvalidKeyLength;
    ossl.clearErrors();
    const ctx = c.EVP_PKEY_CTX_new_from_name(null, "ML-DSA-65", null) orelse return error.MlDsaUnavailable;
    defer c.EVP_PKEY_CTX_free(ctx);
    if (c.EVP_PKEY_fromdata_init(ctx) != 1) return error.MlDsaUnavailable;
    var params = [_]c.OSSL_PARAM{
        c.OSSL_PARAM_construct_octet_string(c.OSSL_PKEY_PARAM_PUB_KEY, @constCast(public_key.ptr), public_key.len),
        c.OSSL_PARAM_construct_end(),
    };
    var pkey: ?*c.EVP_PKEY = null;
    if (c.EVP_PKEY_fromdata(ctx, &pkey, c.EVP_PKEY_PUBLIC_KEY, &params) != 1) return error.MlDsaKeyInvalid;
    return pkey orelse error.MlDsaKeyInvalid;
}

/// Derives the ML-DSA-65 key pair of a 32-byte seed. Deterministic.
pub fn mlDsa65KeyPairFromSeed(seed: [seed_length]u8) !MlDsa65KeyPair {
    const pkey = try mlDsaKeyFromSeed(&seed);
    defer c.EVP_PKEY_free(pkey);
    var out = MlDsa65KeyPair{ .seed = seed, .public_key = undefined };
    var len: usize = 0;
    if (c.EVP_PKEY_get_octet_string_param(pkey, c.OSSL_PKEY_PARAM_PUB_KEY, &out.public_key, out.public_key.len, &len) != 1 or len != ml_dsa_65_public_key_length) {
        return error.MlDsaKeyInvalid;
    }
    return out;
}

/// A new ML-DSA-65 key pair from OS randomness.
pub fn generateMlDsa65KeyPair() !MlDsa65KeyPair {
    var seed: [seed_length]u8 = undefined;
    randomBytes(&seed);
    defer std.crypto.secureZero(u8, &seed);
    return mlDsa65KeyPairFromSeed(seed);
}

fn mlDsaSign(seed: [seed_length]u8, message: []const u8, deterministic: bool) ![ml_dsa_65_signature_length]u8 {
    const pkey = try mlDsaKeyFromSeed(&seed);
    defer c.EVP_PKEY_free(pkey);
    const mctx = c.EVP_MD_CTX_new() orelse return error.OutOfMemory;
    defer c.EVP_MD_CTX_free(mctx);
    var det: c_int = if (deterministic) 1 else 0;
    var params = [_]c.OSSL_PARAM{
        c.OSSL_PARAM_construct_int(c.OSSL_SIGNATURE_PARAM_DETERMINISTIC, &det),
        c.OSSL_PARAM_construct_end(),
    };
    if (c.EVP_DigestSignInit_ex(mctx, null, null, null, null, pkey, &params) != 1) return error.SigningFailed;
    var sig: [ml_dsa_65_signature_length]u8 = undefined;
    var sig_len: usize = sig.len;
    if (c.EVP_DigestSign(mctx, &sig, &sig_len, message.ptr, message.len) != 1 or sig_len != sig.len) return error.SigningFailed;
    return sig;
}

/// ML-DSA-65 sign, hedged (fresh randomness), empty context: what every
/// production signature of this SDK uses.
pub fn signMlDsa65(seed: [seed_length]u8, message: []const u8) ![ml_dsa_65_signature_length]u8 {
    return mlDsaSign(seed, message, false);
}

/// ML-DSA-65 sign, FIPS 204 deterministic variant (`rnd` = 32 zero bytes).
/// Tests only: the conformance vectors are made this way, so a test can
/// compare bytes. Production code uses `signMlDsa65`.
pub fn signMlDsa65Deterministic(seed: [seed_length]u8, message: []const u8) ![ml_dsa_65_signature_length]u8 {
    return mlDsaSign(seed, message, true);
}

/// ML-DSA-65 verify (pure, empty context). Returns `false` (never an error)
/// for a malformed key or signature.
pub fn verifyMlDsa65(public_key: []const u8, message: []const u8, signature: []const u8) bool {
    return verifyMlDsa65WithContext(public_key, message, "", signature);
}

/// ML-DSA-65 verify with a FIPS 204 context string. The protocol always
/// uses the empty context (`verifyMlDsa65`); this exists so the NIST ACVP
/// sigver vectors, which carry contexts, can test the verifier.
pub fn verifyMlDsa65WithContext(public_key: []const u8, message: []const u8, context: []const u8, signature: []const u8) bool {
    if (signature.len != ml_dsa_65_signature_length or context.len > 255) return false;
    const pkey = mlDsaKeyFromPublic(public_key) catch return false;
    defer c.EVP_PKEY_free(pkey);
    const mctx = c.EVP_MD_CTX_new() orelse return false;
    defer c.EVP_MD_CTX_free(mctx);
    var params = [_]c.OSSL_PARAM{
        c.OSSL_PARAM_construct_octet_string(c.OSSL_SIGNATURE_PARAM_CONTEXT_STRING, @constCast(context.ptr), context.len),
        c.OSSL_PARAM_construct_end(),
    };
    if (c.EVP_DigestVerifyInit_ex(mctx, null, null, null, null, pkey, &params) != 1) {
        ossl.clearErrors();
        return false;
    }
    const ok = c.EVP_DigestVerify(mctx, signature.ptr, signature.len, message.ptr, message.len) == 1;
    if (!ok) ossl.clearErrors();
    return ok;
}

// ---------------------------------------------------------------------
// Ed25519 (classical: verify before the sunset; test fixtures sign)
// ---------------------------------------------------------------------

/// Ed25519 sign. Test fixtures only (an IDP domain key from before the
/// migration). This SDK never makes an Ed25519 key.
pub fn signEd25519(seed: [32]u8, message: []const u8) ![64]u8 {
    const kp = try Ed25519.KeyPair.generateDeterministic(seed);
    const sig = try kp.sign(message, null);
    return sig.toBytes();
}

/// Ed25519 verify, with no sunset check. Use `resolveAndVerify`, which
/// applies the sunset.
pub fn verifyEd25519(pub_key: []const u8, message: []const u8, sig: []const u8) bool {
    if (pub_key.len != 32 or sig.len != 64) return false;
    const pk = Ed25519.PublicKey.fromBytes(pub_key[0..32].*) catch return false;
    const signature = Ed25519.Signature.fromBytes(sig[0..64].*);
    signature.verify(message, pk) catch return false;
    return true;
}

/// Resolves a wire algorithm label and verifies a signature at the current
/// wall-clock instant (as `liblinkkeys::crypto::resolve_and_verify`). An
/// algorithm that cannot sign, and Ed25519 after the classical sunset, are
/// `error.UnsupportedAlgorithm`.
pub fn resolveAndVerify(algorithm: []const u8, message: []const u8, sig: []const u8, pub_key: []const u8) !void {
    return resolveAndVerifyAt(algorithm, message, sig, pub_key, std.time.timestamp());
}

/// `resolveAndVerify` at an explicit instant `now`.
pub fn resolveAndVerifyAt(algorithm: []const u8, message: []const u8, sig: []const u8, pub_key: []const u8, now: i64) !void {
    if (std.mem.eql(u8, algorithm, alg_ml_dsa_65)) {
        if (!verifyMlDsa65(pub_key, message, sig)) return error.SignatureInvalid;
        return;
    }
    if (std.mem.eql(u8, algorithm, alg_ed25519)) {
        if (!classicalAcceptedAt(now)) return error.UnsupportedAlgorithm;
        if (!verifyEd25519(pub_key, message, sig)) return error.SignatureInvalid;
        return;
    }
    return error.UnsupportedAlgorithm;
}

// ---------------------------------------------------------------------
// X-Wing KEM (draft-connolly-cfrg-xwing-kem-06)
// ---------------------------------------------------------------------

/// The X-Wing combiner label `\.//^\`.
const x_wing_label = [_]u8{ 0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c };

pub const XWingKeyPair = struct {
    /// The 32-byte X-Wing decapsulation seed: the private key.
    seed: [seed_length]u8,
    public_key: [x_wing_public_key_length]u8,
};

const XWingExpanded = struct {
    /// The OpenSSL ML-KEM-768 key pair of `expanded[0..64]` (d || z).
    mlkem: *c.EVP_PKEY,
    pk_m: [ml_kem_768_public_key_length]u8,
    sk_x: [32]u8,
    pk_x: [32]u8,

    fn deinit(self: *XWingExpanded) void {
        std.crypto.secureZero(u8, &self.sk_x);
        c.EVP_PKEY_free(self.mlkem);
    }

    fn publicKey(self: *const XWingExpanded) [x_wing_public_key_length]u8 {
        var pk: [x_wing_public_key_length]u8 = undefined;
        @memcpy(pk[0..ml_kem_768_public_key_length], &self.pk_m);
        @memcpy(pk[ml_kem_768_public_key_length..], &self.pk_x);
        return pk;
    }
};

fn mlKemFromData(param_name: [*c]const u8, bytes: []const u8, selection: c_int) !*c.EVP_PKEY {
    ossl.clearErrors();
    const ctx = c.EVP_PKEY_CTX_new_from_name(null, "ML-KEM-768", null) orelse return error.MlKemUnavailable;
    defer c.EVP_PKEY_CTX_free(ctx);
    if (c.EVP_PKEY_fromdata_init(ctx) != 1) return error.MlKemUnavailable;
    var params = [_]c.OSSL_PARAM{
        c.OSSL_PARAM_construct_octet_string(param_name, @constCast(bytes.ptr), bytes.len),
        c.OSSL_PARAM_construct_end(),
    };
    var pkey: ?*c.EVP_PKEY = null;
    if (c.EVP_PKEY_fromdata(ctx, &pkey, selection, &params) != 1) return error.KemKeyInvalid;
    return pkey orelse error.KemKeyInvalid;
}

fn xWingExpand(seed: [seed_length]u8) !XWingExpanded {
    var expanded: [96]u8 = undefined;
    defer std.crypto.secureZero(u8, &expanded);
    Shake256.hash(&seed, &expanded, .{});
    // ML-KEM-768.KeyGen_internal(d = expanded[0..32], z = expanded[32..64]);
    // the OpenSSL ML-KEM seed parameter is d || z.
    const mlkem = try mlKemFromData(c.OSSL_PKEY_PARAM_ML_KEM_SEED, expanded[0..64], c.EVP_PKEY_KEYPAIR);
    errdefer c.EVP_PKEY_free(mlkem);
    var pk_m: [ml_kem_768_public_key_length]u8 = undefined;
    var len: usize = 0;
    if (c.EVP_PKEY_get_octet_string_param(mlkem, c.OSSL_PKEY_PARAM_PUB_KEY, &pk_m, pk_m.len, &len) != 1 or len != pk_m.len) {
        return error.KemKeyInvalid;
    }
    const sk_x: [32]u8 = expanded[64..96].*;
    const pk_x = X25519.recoverPublicKey(sk_x) catch return error.KemKeyInvalid;
    return .{ .mlkem = mlkem, .pk_m = pk_m, .sk_x = sk_x, .pk_x = pk_x };
}

/// ML-KEM-768 encapsulation with 32 bytes of caller randomness `m`
/// (FIPS 203 ML-KEM.Encaps_internal), through the OpenSSL `ikme` parameter.
const MlKemEncapsulation = struct { ciphertext: [ml_kem_768_ciphertext_length]u8, shared_secret: [32]u8 };

fn mlKemEncapsulateDerand(pk_m: []const u8, m: [32]u8) !MlKemEncapsulation {
    const pkey = try mlKemFromData(c.OSSL_PKEY_PARAM_PUB_KEY, pk_m, c.EVP_PKEY_PUBLIC_KEY);
    defer c.EVP_PKEY_free(pkey);
    const ctx = c.EVP_PKEY_CTX_new_from_pkey(null, pkey, null) orelse return error.OutOfMemory;
    defer c.EVP_PKEY_CTX_free(ctx);
    var m_copy = m;
    defer std.crypto.secureZero(u8, &m_copy);
    var params = [_]c.OSSL_PARAM{
        c.OSSL_PARAM_construct_octet_string(c.OSSL_KEM_PARAM_IKME, &m_copy, m_copy.len),
        c.OSSL_PARAM_construct_end(),
    };
    if (c.EVP_PKEY_encapsulate_init(ctx, &params) != 1) return error.KemEncapsulateFailed;
    var out: MlKemEncapsulation = undefined;
    var ct_len: usize = out.ciphertext.len;
    var ss_len: usize = out.shared_secret.len;
    if (c.EVP_PKEY_encapsulate(ctx, &out.ciphertext, &ct_len, &out.shared_secret, &ss_len) != 1 or
        ct_len != out.ciphertext.len or ss_len != out.shared_secret.len) return error.KemEncapsulateFailed;
    return out;
}

/// ML-KEM-768 decapsulation (implicit rejection: a bad ciphertext gives a
/// pseudorandom secret, so the AEAD step fails).
fn mlKemDecapsulate(key: *c.EVP_PKEY, ct_m: []const u8) ![32]u8 {
    ossl.clearErrors();
    const ctx = c.EVP_PKEY_CTX_new_from_pkey(null, key, null) orelse return error.OutOfMemory;
    defer c.EVP_PKEY_CTX_free(ctx);
    if (c.EVP_PKEY_decapsulate_init(ctx, null) != 1) return error.DecryptFailed;
    var ss: [32]u8 = undefined;
    var ss_len: usize = ss.len;
    if (c.EVP_PKEY_decapsulate(ctx, &ss, &ss_len, ct_m.ptr, ct_m.len) != 1 or ss_len != ss.len) return error.DecryptFailed;
    return ss;
}

fn xWingCombiner(ss_m: [32]u8, ss_x: [32]u8, ct_x: [32]u8, pk_x: [32]u8) [32]u8 {
    var h = Sha3_256.init(.{});
    h.update(&ss_m);
    h.update(&ss_x);
    h.update(&ct_x);
    h.update(&pk_x);
    h.update(&x_wing_label);
    var out: [32]u8 = undefined;
    h.final(&out);
    return out;
}

/// Derives the X-Wing key pair of a 32-byte seed. Deterministic.
pub fn xWingKeyPairFromSeed(seed: [seed_length]u8) !XWingKeyPair {
    var ex = try xWingExpand(seed);
    defer ex.deinit();
    return .{ .seed = seed, .public_key = ex.publicKey() };
}

/// A new X-Wing key pair from OS randomness. A dedicated encryption key,
/// never derived from a signing key.
pub fn generateXWingKeyPair() !XWingKeyPair {
    var seed: [seed_length]u8 = undefined;
    randomBytes(&seed);
    defer std.crypto.secureZero(u8, &seed);
    return xWingKeyPairFromSeed(seed);
}

pub const KemEncapsulation = struct {
    ciphertext: [x_wing_ciphertext_length]u8,
    shared_secret: [x_wing_shared_secret_length]u8,
};

/// X-Wing EncapsulateDerand with 64 bytes of caller randomness (`eseed`).
/// Tests and fake IDPs use fixed bytes; `xWingEncapsulate` uses OS
/// randomness.
pub fn xWingEncapsulateDerand(public_key: []const u8, eseed: [64]u8) !KemEncapsulation {
    if (public_key.len != x_wing_public_key_length) return error.InvalidKeyLength;
    const pk_x: [32]u8 = public_key[ml_kem_768_public_key_length..][0..32].*;
    const ek_x: [32]u8 = eseed[32..64].*;
    const ct_x = X25519.recoverPublicKey(ek_x) catch return error.NonContributoryKey;
    const ss_x = X25519.scalarmult(ek_x, pk_x) catch return error.NonContributoryKey;
    const enc = try mlKemEncapsulateDerand(public_key[0..ml_kem_768_public_key_length], eseed[0..32].*);
    var out = KemEncapsulation{ .ciphertext = undefined, .shared_secret = xWingCombiner(enc.shared_secret, ss_x, ct_x, pk_x) };
    @memcpy(out.ciphertext[0..ml_kem_768_ciphertext_length], &enc.ciphertext);
    @memcpy(out.ciphertext[ml_kem_768_ciphertext_length..], &ct_x);
    return out;
}

/// X-Wing encapsulation with OS randomness.
pub fn xWingEncapsulate(public_key: []const u8) !KemEncapsulation {
    var eseed: [64]u8 = undefined;
    randomBytes(&eseed);
    defer std.crypto.secureZero(u8, &eseed);
    return xWingEncapsulateDerand(public_key, eseed);
}

/// X-Wing decapsulation. Returns the shared secret and the recipient public
/// key (both go into the KDF context). Rejects a ciphertext of the wrong
/// length before any work, and a non-contributory X25519 part (an all-zero
/// X25519 shared secret), as `liblinkkeys` does.
pub fn xWingDecapsulate(seed: [seed_length]u8, ciphertext: []const u8) !struct { shared_secret: [32]u8, public_key: [x_wing_public_key_length]u8 } {
    if (ciphertext.len != x_wing_ciphertext_length) return error.InvalidKemCiphertext;
    var ex = try xWingExpand(seed);
    defer ex.deinit();
    const ct_x: [32]u8 = ciphertext[ml_kem_768_ciphertext_length..][0..32].*;
    const ss_x = X25519.scalarmult(ex.sk_x, ct_x) catch return error.NonContributoryKey;
    var ss_m = try mlKemDecapsulate(ex.mlkem, ciphertext[0..ml_kem_768_ciphertext_length]);
    defer std.crypto.secureZero(u8, &ss_m);
    return .{ .shared_secret = xWingCombiner(ss_m, ss_x, ct_x, ex.pk_x), .public_key = ex.publicKey() };
}
// ---------------------------------------------------------------------
// AEAD suite registry (Wire Precision: "AEAD suite registry")
// ---------------------------------------------------------------------

/// Exact, case-sensitive strings from a closed registry — never "close
/// enough", never case-folded. Mirrors `liblinkkeys::crypto::AeadSuite`.
pub const AeadSuite = enum {
    aes_256_gcm,
    chacha20_poly1305,

    pub fn wireId(self: AeadSuite) []const u8 {
        return switch (self) {
            .aes_256_gcm => "aes-256-gcm",
            .chacha20_poly1305 => "chacha20-poly1305",
        };
    }
};

pub fn parseAeadSuite(s: []const u8) ?AeadSuite {
    if (std.mem.eql(u8, s, "aes-256-gcm")) return .aes_256_gcm;
    if (std.mem.eql(u8, s, "chacha20-poly1305")) return .chacha20_poly1305;
    return null;
}

/// Every registry suite id, in preference order (baseline first).
pub const all_supported_suites = [_]AeadSuite{ .aes_256_gcm, .chacha20_poly1305 };

/// Picks the first suite in `advertised` (preference order) that this
/// implementation supports. Never returns a suite outside `advertised`, even
/// if this implementation also supports it.
pub fn selectSupportedSuite(advertised: []const []const u8) ?AeadSuite {
    for (advertised) |s| {
        if (parseAeadSuite(s)) |suite| return suite;
    }
    return null;
}

pub fn containsSuite(suites: []const AeadSuite, target: AeadSuite) bool {
    for (suites) |s| {
        if (s == target) return true;
    }
    return false;
}

// ---------------------------------------------------------------------
// AEAD encrypt/decrypt dispatch
// ---------------------------------------------------------------------

pub const tag_length = 16;
pub const nonce_length = 12;

/// Encrypts under `suite`, returning `ciphertext || tag` (the combined form
/// every conformance vector's `ciphertext_hex` uses, matching Go's
/// `cipher.AEAD.Seal` / Rust's `aes-gcm`/`chacha20poly1305` crate output).
pub fn aeadEncrypt(allocator: std.mem.Allocator, suite: AeadSuite, key: [32]u8, nonce: [nonce_length]u8, aad: []const u8, plaintext: []const u8) ![]u8 {
    const out = try allocator.alloc(u8, plaintext.len + tag_length);
    var tag: [tag_length]u8 = undefined;
    switch (suite) {
        .aes_256_gcm => Aes256Gcm.encrypt(out[0..plaintext.len], &tag, plaintext, aad, nonce, key),
        .chacha20_poly1305 => ChaCha20Poly1305.encrypt(out[0..plaintext.len], &tag, plaintext, aad, nonce, key),
    }
    @memcpy(out[plaintext.len..], &tag);
    return out;
}

/// Decrypts `ciphertext` (`ciphertext || tag` combined form) under `suite`.
pub fn aeadDecrypt(allocator: std.mem.Allocator, suite: AeadSuite, key: [32]u8, nonce: [nonce_length]u8, aad: []const u8, ciphertext: []const u8) ![]u8 {
    if (ciphertext.len < tag_length) return error.DecryptFailed;
    const body_len = ciphertext.len - tag_length;
    const tag: [tag_length]u8 = ciphertext[body_len..][0..tag_length].*;
    const out = try allocator.alloc(u8, body_len);
    errdefer allocator.free(out);
    switch (suite) {
        .aes_256_gcm => Aes256Gcm.decrypt(out, ciphertext[0..body_len], tag, aad, nonce, key) catch return error.DecryptFailed,
        .chacha20_poly1305 => ChaCha20Poly1305.decrypt(out, ciphertext[0..body_len], tag, aad, nonce, key) catch return error.DecryptFailed,
    }
    return out;
}

// ---------------------------------------------------------------------
// KEM box KDF (`liblinkkeys::crypto::kem_box_kdf`)
// ---------------------------------------------------------------------

/// Domain-separation tag of the local-RP callback box.
pub const local_rp_callback_box_tag = "linkkeys-local-rp-callback-box-v1alpha";

/// Derives the AEAD key of a KEM box via HKDF-SHA256 (no salt) and returns
/// the context bytes (owned by `allocator`), which are also the AEAD AAD
/// prefix. Layout: `tag || suite_id_utf8 || kem_id_utf8 || kem_ciphertext
/// || recipient_public` — raw concatenation. `kem_label` is the
/// `KeyAlgorithm` text id (`x_wing`), not its number.
pub fn kemBoxKdf(
    allocator: std.mem.Allocator,
    tag: []const u8,
    suite: AeadSuite,
    kem_label: []const u8,
    kem_ciphertext: []const u8,
    recipient_public: []const u8,
    shared_secret: [32]u8,
) !struct { key: [32]u8, context: []u8 } {
    const suite_id = suite.wireId();
    var context = try std.ArrayList(u8).initCapacity(allocator, tag.len + suite_id.len + kem_label.len + kem_ciphertext.len + recipient_public.len);
    context.appendSliceAssumeCapacity(tag);
    context.appendSliceAssumeCapacity(suite_id);
    context.appendSliceAssumeCapacity(kem_label);
    context.appendSliceAssumeCapacity(kem_ciphertext);
    context.appendSliceAssumeCapacity(recipient_public);
    const context_bytes = try context.toOwnedSlice();

    // HKDF-SHA256(salt = none): an empty salt and RFC 5869's default
    // (HashLen zero bytes) give the same HMAC key, so `&.{}` matches Rust's
    // `Hkdf::new(None, ...)`.
    var prk = HkdfSha256.extract(&.{}, &shared_secret);
    defer std.crypto.secureZero(u8, &prk);
    var key: [32]u8 = undefined;
    HkdfSha256.expand(&key, context_bytes, prk);
    return .{ .key = key, .context = context_bytes };
}

test "fingerprint matches a known sha256 hex vector" {
    // sha256("abc")
    const fp = fingerprintHex("abc");
    try std.testing.expectEqualStrings("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", &fp);
}

test "ml-dsa-65 sign/verify round trip, hedged and deterministic" {
    const kp = try mlDsa65KeyPairFromSeed([_]u8{1} ** 32);
    const msg = "hello world";
    const sig = try signMlDsa65(kp.seed, msg);
    try std.testing.expect(verifyMlDsa65(&kp.public_key, msg, &sig));
    try std.testing.expect(!verifyMlDsa65(&kp.public_key, "tampered", &sig));
    const d1 = try signMlDsa65Deterministic(kp.seed, msg);
    const d2 = try signMlDsa65Deterministic(kp.seed, msg);
    try std.testing.expectEqualSlices(u8, &d1, &d2);
    try std.testing.expect(verifyMlDsa65(&kp.public_key, msg, &d1));
    // Hedged signatures differ between runs.
    const h2 = try signMlDsa65(kp.seed, msg);
    try std.testing.expect(!std.mem.eql(u8, &sig, &h2));
    // A malformed key or signature is a plain false.
    try std.testing.expect(!verifyMlDsa65(kp.public_key[0..100], msg, &sig));
    try std.testing.expect(!verifyMlDsa65(&kp.public_key, msg, sig[0..100]));
}

test "resolveAndVerifyAt: ed25519 only before the classical sunset; KEM labels refused" {
    const seed = [_]u8{1} ** 32;
    const kp = try Ed25519.KeyPair.generateDeterministic(seed);
    const pub_bytes = kp.public_key.toBytes();
    const sig = try signEd25519(seed, "m");
    try resolveAndVerifyAt(alg_ed25519, "m", &sig, &pub_bytes, classical_sunset_unix - 1);
    try std.testing.expectError(error.UnsupportedAlgorithm, resolveAndVerifyAt(alg_ed25519, "m", &sig, &pub_bytes, classical_sunset_unix));
    try std.testing.expectError(error.UnsupportedAlgorithm, resolveAndVerifyAt(alg_x_wing, "m", &sig, &pub_bytes, 0));
    try std.testing.expectError(error.UnsupportedAlgorithm, resolveAndVerifyAt(alg_x25519, "m", &sig, &pub_bytes, 0));
}

test "x-wing encapsulate/decapsulate round trip; wrong key gives another secret" {
    const kp = try xWingKeyPairFromSeed([_]u8{2} ** 32);
    const enc = try xWingEncapsulate(&kp.public_key);
    const dec = try xWingDecapsulate(kp.seed, &enc.ciphertext);
    try std.testing.expectEqualSlices(u8, &enc.shared_secret, &dec.shared_secret);
    try std.testing.expectEqualSlices(u8, &kp.public_key, &dec.public_key);
    const other = try xWingDecapsulate([_]u8{9} ** 32, &enc.ciphertext);
    try std.testing.expect(!std.mem.eql(u8, &enc.shared_secret, &other.shared_secret));
    try std.testing.expectError(error.InvalidKemCiphertext, xWingDecapsulate(kp.seed, enc.ciphertext[0..1119]));
}

test "x-wing rejects a non-contributory X25519 part" {
    const kp = try xWingKeyPairFromSeed([_]u8{2} ** 32);
    var enc = try xWingEncapsulate(&kp.public_key);
    @memset(enc.ciphertext[ml_kem_768_ciphertext_length..], 0);
    try std.testing.expectError(error.NonContributoryKey, xWingDecapsulate(kp.seed, &enc.ciphertext));
}

test "aead round trip both suites" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const key = [_]u8{9} ** 32;
    const nonce = [_]u8{3} ** 12;
    const aad = "associated-data";
    const plaintext = "the quick brown fox";

    inline for (.{ AeadSuite.aes_256_gcm, AeadSuite.chacha20_poly1305 }) |suite| {
        const ct = try aeadEncrypt(a, suite, key, nonce, aad, plaintext);
        const pt = try aeadDecrypt(a, suite, key, nonce, aad, ct);
        try std.testing.expectEqualStrings(plaintext, pt);
        try std.testing.expectError(error.DecryptFailed, aeadDecrypt(a, suite, key, nonce, "wrong-aad", ct));
    }
}
