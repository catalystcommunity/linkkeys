//! TCP channel binding, client side. Mirrors
//! `crates/liblinkkeys/src/channel_binding.rs` and
//! `crates/linkkeys-rpc-client/src/binding.rs`.
//!
//! The server's TLS certificate is a throwaway: it carries no trust, and
//! this SDK does not pin it. After the TLS 1.3 handshake, both sides export
//! 32 bytes of keying material (label `EXPORTER-linkkeys-binding`, no
//! context). The server signs that value with one of its domain's
//! DNS-pinned signing keys. A man in the middle has two TLS sessions with
//! two different exporter values, so it cannot relay the proof.
//!
//! This module is pure: the caller reads the exporter value from its TLS
//! library (`tls.zig`) and passes it in.

const std = @import("std");
const cbor = @import("cbor.zig");
const types = @import("types.zig");
const xcrypto = @import("crypto.zig");

/// Domain-separation tag of a channel binding signature.
pub const tag = "linkkeys-tls-binding-v1alpha";

/// TLS exporter label (RFC 8446 §7.5). There is no context.
pub const exporter_label = "EXPORTER-linkkeys-binding";

/// Bytes of exporter output that a proof covers.
pub const exporter_length = 32;

/// Service and operation of the first frame on every connection.
pub const bind_service = "Handshake";
pub const bind_op = "bind";

pub const role_server = "server";
pub const role_client = "client";

fn roleNumber(role: []const u8) !u64 {
    if (std.mem.eql(u8, role, role_server)) return 1;
    if (std.mem.eql(u8, role, role_client)) return 2;
    return error.UnknownEnumLabel;
}

/// The canonical bytes a binding signature covers: the deterministic CBOR
/// array `[tag, domain, role_number, bstr(exporter)]`.
pub fn bindingPayload(allocator: std.mem.Allocator, domain: []const u8, role: []const u8, exporter: *const [exporter_length]u8) ![]u8 {
    const items = [_]cbor.Value{
        cbor.text(tag),
        cbor.text(domain),
        cbor.uint(try roleNumber(role)),
        cbor.bytesVal(exporter),
    };
    return cbor.encodeTuple(allocator, &items);
}

/// Verifies the server's proof over this session's `exporter`. The order
/// follows `liblinkkeys::channel_binding::verify_proof`:
///
///  1. the role is `server` (a client proof sent back is refused),
///  2. the fingerprint, RECOMPUTED from `proof.public_key`, is in
///     `pinned_fingerprints` (the DNS `fp=` set of the domain the caller
///     connected to),
///  3. the algorithm can sign (ML-DSA-65; Ed25519 only before the classical
///     sunset),
///  4. the signature verifies over `bindingPayload(proof.domain, server,
///     exporter)`.
///
/// Returns the proven domain.
pub fn verifyServerProof(allocator: std.mem.Allocator, proof: types.ChannelBindingProof, exporter: *const [exporter_length]u8, pinned_fingerprints: []const []const u8) ![]const u8 {
    if (!std.mem.eql(u8, proof.role, role_server)) return error.BindingWrongRole;

    const fp = xcrypto.fingerprintHex(proof.public_key);
    var pinned = false;
    for (pinned_fingerprints) |p| {
        if (std.ascii.eqlIgnoreCase(p, &fp)) {
            pinned = true;
            break;
        }
    }
    if (!pinned) return error.BindingKeyNotPinned;

    if (!xcrypto.isSigningAlgorithm(proof.algorithm)) return error.BindingUnsupportedAlgorithm;
    const payload = try bindingPayload(allocator, proof.domain, role_server, exporter);
    defer allocator.free(payload);
    xcrypto.resolveAndVerify(proof.algorithm, payload, proof.signature, proof.public_key) catch |err| switch (err) {
        error.UnsupportedAlgorithm => return error.BindingUnsupportedAlgorithm,
        else => return error.BindingBadSignature,
    };
    return proof.domain;
}

/// Makes a server proof with an ML-DSA-65 domain key. Server side only:
/// this SDK's own test fixtures (fake IDPs) use it; the SDK never proves a
/// domain.
pub fn makeServerProof(allocator: std.mem.Allocator, domain: []const u8, exporter: *const [exporter_length]u8, signing_seed: [32]u8) !types.ChannelBindingProof {
    const kp = try xcrypto.mlDsa65KeyPairFromSeed(signing_seed);
    const payload = try bindingPayload(allocator, domain, role_server, exporter);
    const sig = try xcrypto.signMlDsa65(signing_seed, payload);
    return .{
        .domain = domain,
        .role = role_server,
        .algorithm = xcrypto.alg_ml_dsa_65,
        .public_key = try allocator.dupe(u8, &kp.public_key),
        .signature = try allocator.dupe(u8, &sig),
    };
}

test "a server proof verifies over its own exporter only" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    const seed = [_]u8{4} ** 32;
    const exporter = [_]u8{7} ** 32;
    const proof = try makeServerProof(a, "d.example", &exporter, seed);
    const fp = xcrypto.fingerprintHex(proof.public_key);
    const pinned = [_][]const u8{&fp};
    try std.testing.expectEqualStrings("d.example", try verifyServerProof(a, proof, &exporter, &pinned));

    // Relayed: the attacker's session has another exporter value.
    try std.testing.expectError(error.BindingBadSignature, verifyServerProof(a, proof, &([_]u8{8} ** 32), &pinned));

    // Wrong role.
    var client_role = proof;
    client_role.role = role_client;
    try std.testing.expectError(error.BindingWrongRole, verifyServerProof(a, client_role, &exporter, &pinned));

    // Key not in the DNS set.
    const other = [_][]const u8{"00" ** 32};
    try std.testing.expectError(error.BindingKeyNotPinned, verifyServerProof(a, proof, &exporter, &other));

    // A KEM algorithm cannot sign.
    var kem = proof;
    kem.algorithm = xcrypto.alg_x_wing;
    try std.testing.expectError(error.BindingUnsupportedAlgorithm, verifyServerProof(a, kem, &exporter, &pinned));
}
