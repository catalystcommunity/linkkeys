//! Test support shared by `tests/flow.zig` and `tests/act_as.zig`: a
//! plaintext `rpc.Channel` with a fixed exporter value, and the server side
//! of the `Handshake/bind` frame for fake IDPs.
//!
//! The flow tests run the full protocol (channel binding included) over a
//! plaintext loopback socket. The fixed exporter stands in for the TLS
//! exporter; `tests/tls.zig` covers the real OpenSSL TLS path, where the
//! exporter comes from the handshake.

const std = @import("std");
const lrp = @import("linkkeys_local_rp");

/// The exporter value both sides of a plaintext test channel use.
pub const test_exporter = [_]u8{0x5a} ** 32;

const PlainConn = struct {
    allocator: std.mem.Allocator,
    stream: std.net.Stream,

    fn read(ptr: *anyopaque, buf: []u8) anyerror!usize {
        const self: *PlainConn = @ptrCast(@alignCast(ptr));
        return self.stream.read(buf);
    }
    fn writeAll(ptr: *anyopaque, bytes: []const u8) anyerror!void {
        const self: *PlainConn = @ptrCast(@alignCast(ptr));
        return self.stream.writeAll(bytes);
    }
    fn close(ptr: *anyopaque) void {
        const self: *PlainConn = @ptrCast(@alignCast(ptr));
        self.stream.close();
        self.allocator.destroy(self);
    }
    const vtable = lrp.rpc.Channel.VTable{ .read = read, .writeAll = writeAll, .close = close };
};

/// A `SecureDial` with no TLS: it dials the raw transport and reports
/// `test_exporter` as the session's exporter. Channel binding still runs on
/// top of it (`rpc.call` always binds).
pub fn plaintextSecureDial(transport: lrp.Transport, allocator: std.mem.Allocator, endpoint: lrp.rpc.DomainEndpoint) anyerror!lrp.rpc.Channel {
    const stream = try transport.dial(endpoint.tcp_addr);
    errdefer stream.close();
    const conn = try allocator.create(PlainConn);
    conn.* = .{ .allocator = allocator, .stream = stream };
    return .{ .ptr = conn, .vtable = &PlainConn.vtable, .exporter = test_exporter };
}

/// How a fake IDP answers the bind frame. The defaults are an honest server.
pub const BindBehavior = struct {
    domain: []const u8,
    /// The ML-DSA-65 seed of the key the server proves with.
    signing_seed: [32]u8,
    /// The exporter value the server signs. Another value than the client's
    /// is a relayed proof (a man in the middle has another TLS session).
    signed_exporter: [32]u8 = test_exporter,
    /// The role in the proof; `client` is the wrong role.
    role: []const u8 = lrp.channel_binding.role_server,
    /// A client domain the server claims to have verified; an anonymous SDK
    /// client must refuse any.
    client_domain: ?[]const u8 = null,
};

/// Reads the first frame on `stream`, requires `Handshake/bind` with no
/// client proof, and answers with a proof per `behavior`. Returns false if
/// the first frame is not a valid bind request.
pub fn serveBind(a: std.mem.Allocator, stream: std.net.Stream, behavior: BindBehavior) !bool {
    const frame = (try lrp.rpc.readLengthPrefixed(a, stream, lrp.rpc.max_frame_size)) orelse return false;
    const req = try lrp.rpc.decodeRpcRequest(a, frame);
    if (!std.mem.eql(u8, req.service, "Handshake") or !std.mem.eql(u8, req.op, "bind")) return false;
    const bind_req = try lrp.types.decodeChannelBindRequest(a, req.payload);
    if (bind_req.client_proof != null) return false;

    var proof = try lrp.channel_binding.makeServerProof(a, behavior.domain, &behavior.signed_exporter, behavior.signing_seed);
    if (!std.mem.eql(u8, behavior.role, proof.role)) {
        // Re-sign under the other role so only the role check can fail.
        proof.role = behavior.role;
        const payload = try lrp.channel_binding.bindingPayload(a, behavior.domain, behavior.role, &behavior.signed_exporter);
        const sig = try lrp.crypto.signMlDsa65(behavior.signing_seed, payload);
        proof.signature = try a.dupe(u8, &sig);
    }
    const payload = try lrp.types.encodeChannelBindResponse(a, .{ .server_proof = proof, .client_domain = behavior.client_domain });
    try lrp.rpc.writeLengthPrefixed(stream, try lrp.rpc.encodeRpcResponseOk(a, "ChannelBindResponse", payload));
    return true;
}
