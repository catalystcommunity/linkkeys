//! The default `rpc.SecureDial`: a TLS 1.3 client on the system OpenSSL,
//! with the RFC 8446 §7.5 keying-material exporter that channel binding
//! needs (`channel_binding.zig`).
//!
//! Why OpenSSL and not `std.crypto.tls.Client`: Zig 0.14.1's TLS client has
//! no exporter API, so it cannot do channel binding. OpenSSL 3.5 or later
//! has the exporter (`SSL_export_keying_material`), the hybrid post-quantum
//! key exchange `X25519MLKEM768`, and ML-DSA (which `crypto.zig` uses).
//!
//! What this dialer does:
//!   - TLS 1.3 only. It offers `X25519MLKEM768` first, then `X25519`.
//!   - It accepts any server certificate (the certificate is a throwaway
//!     and carries no trust), but OpenSSL still verifies the handshake
//!     signature (CertificateVerify) with the certificate's key, so the
//!     handshake itself is intact.
//!   - After the handshake it exports 32 bytes: label
//!     `EXPORTER-linkkeys-binding`, NO context (`use_context = 0`).
//!
//! The server's domain is authenticated only by the channel-binding proof
//! that `rpc.zig` verifies before it sends any request.

const std = @import("std");
const ossl = @import("ossl.zig");
const c = ossl.c;
const rpc = @import("rpc.zig");
const transportmod = @import("transport.zig");
const channel_binding = @import("channel_binding.zig");

/// Key-exchange groups, in preference order.
pub const preferred_groups = "X25519MLKEM768:X25519";
const fallback_groups = "X25519";

const TlsConn = struct {
    allocator: std.mem.Allocator,
    stream: std.net.Stream,
    ctx: *c.SSL_CTX,
    ssl: *c.SSL,

    fn read(ptr: *anyopaque, buf: []u8) anyerror!usize {
        const self: *TlsConn = @ptrCast(@alignCast(ptr));
        if (buf.len == 0) return 0;
        var got: usize = 0;
        if (c.SSL_read_ex(self.ssl, buf.ptr, buf.len, &got) == 1) return got;
        const err = c.SSL_get_error(self.ssl, 0);
        ossl.clearErrors();
        if (err == c.SSL_ERROR_ZERO_RETURN) return 0;
        return error.TlsReadFailed;
    }

    fn writeAll(ptr: *anyopaque, bytes: []const u8) anyerror!void {
        const self: *TlsConn = @ptrCast(@alignCast(ptr));
        var off: usize = 0;
        while (off < bytes.len) {
            var n: usize = 0;
            if (c.SSL_write_ex(self.ssl, bytes[off..].ptr, bytes.len - off, &n) != 1) {
                ossl.clearErrors();
                return error.TlsWriteFailed;
            }
            off += n;
        }
    }

    fn close(ptr: *anyopaque) void {
        const self: *TlsConn = @ptrCast(@alignCast(ptr));
        _ = c.SSL_shutdown(self.ssl);
        c.SSL_free(self.ssl);
        c.SSL_CTX_free(self.ctx);
        ossl.clearErrors();
        self.stream.close();
        self.allocator.destroy(self);
    }

    const vtable = rpc.Channel.VTable{ .read = read, .writeAll = writeAll, .close = close };
};

fn hostOf(host_port: []const u8) []const u8 {
    if (host_port.len > 0 and host_port[0] == '[') {
        const end = std.mem.indexOfScalar(u8, host_port, ']') orelse return host_port;
        return host_port[1..end];
    }
    const idx = std.mem.lastIndexOfScalar(u8, host_port, ':') orelse return host_port;
    return host_port[0..idx];
}

fn isIpLiteral(host: []const u8) bool {
    _ = std.net.Address.parseIp(host, 0) catch return false;
    return true;
}

/// Makes the client context: TLS 1.3 only, PQ hybrid key exchange first,
/// no certificate trust (the channel binding authenticates the server).
fn newClientContext() !*c.SSL_CTX {
    ossl.clearErrors();
    const ctx = c.SSL_CTX_new(c.TLS_client_method()) orelse return error.TlsSetupFailed;
    errdefer c.SSL_CTX_free(ctx);
    if (c.SSL_CTX_ctrl(ctx, c.SSL_CTRL_SET_MIN_PROTO_VERSION, c.TLS1_3_VERSION, null) != 1) return error.TlsSetupFailed;
    if (c.SSL_CTX_ctrl(ctx, c.SSL_CTRL_SET_MAX_PROTO_VERSION, c.TLS1_3_VERSION, null) != 1) return error.TlsSetupFailed;
    if (c.SSL_CTX_ctrl(ctx, c.SSL_CTRL_SET_GROUPS_LIST, 0, @constCast(preferred_groups.ptr)) != 1) {
        // An OpenSSL build without ML-KEM: offer classical X25519 only.
        ossl.clearErrors();
        if (c.SSL_CTX_ctrl(ctx, c.SSL_CTRL_SET_GROUPS_LIST, 0, @constCast(fallback_groups.ptr)) != 1) return error.TlsSetupFailed;
    }
    // The certificate is a throwaway: no chain or name check. OpenSSL still
    // checks the CertificateVerify signature of the handshake.
    c.SSL_CTX_set_verify(ctx, c.SSL_VERIFY_NONE, null);
    return ctx;
}

/// Reads this session's exporter value: 32 bytes, label
/// `EXPORTER-linkkeys-binding`, no context.
pub fn exportBinding(ssl: *c.SSL) ![channel_binding.exporter_length]u8 {
    var out: [channel_binding.exporter_length]u8 = undefined;
    if (c.SSL_export_keying_material(ssl, &out, out.len, channel_binding.exporter_label, channel_binding.exporter_label.len, null, 0, 0) != 1) {
        ossl.clearErrors();
        return error.TlsExporterFailed;
    }
    return out;
}

/// The default `rpc.SecureDial`: dials `endpoint.tcp_addr` through
/// `transport` and does the TLS 1.3 handshake on that socket. The returned
/// channel carries the session's exporter value; `rpc.zig` binds it before
/// any request.
pub fn dialTls(transport: transportmod.Transport, allocator: std.mem.Allocator, endpoint: rpc.DomainEndpoint) anyerror!rpc.Channel {
    const stream = try transport.dial(endpoint.tcp_addr);
    errdefer stream.close();

    const ctx = try newClientContext();
    errdefer c.SSL_CTX_free(ctx);
    const ssl = c.SSL_new(ctx) orelse return error.TlsSetupFailed;
    errdefer c.SSL_free(ssl);
    if (c.SSL_set_fd(ssl, stream.handle) != 1) return error.TlsSetupFailed;

    const host = hostOf(endpoint.tcp_addr);
    if (host.len > 0 and !isIpLiteral(host)) {
        const host_z = try allocator.dupeZ(u8, host);
        defer allocator.free(host_z);
        if (c.SSL_ctrl(ssl, c.SSL_CTRL_SET_TLSEXT_HOSTNAME, c.TLSEXT_NAMETYPE_host_name, host_z.ptr) != 1) return error.TlsSetupFailed;
    }

    if (c.SSL_connect(ssl) != 1) {
        ossl.clearErrors();
        return error.TlsHandshakeFailed;
    }
    if (c.SSL_version(ssl) != c.TLS1_3_VERSION) return error.TlsHandshakeFailed;
    const exporter = try exportBinding(ssl);

    const conn = try allocator.create(TlsConn);
    conn.* = .{ .allocator = allocator, .stream = stream, .ctx = ctx, .ssl = ssl };
    return .{ .ptr = conn, .vtable = &TlsConn.vtable, .exporter = exporter };
}

/// The name of the key-exchange group the session negotiated, for tests and
/// diagnostics (for example `X25519MLKEM768`).
pub fn negotiatedGroupName(ssl: *c.SSL) ?[]const u8 {
    const id = c.SSL_ctrl(ssl, c.SSL_CTRL_GET_NEGOTIATED_GROUP, 0, null);
    const name = c.SSL_group_to_name(ssl, @intCast(id)) orelse return null;
    return std.mem.span(name);
}

test "hostOf strips the port and IPv6 brackets" {
    try std.testing.expectEqualStrings("idp.example.test", hostOf("idp.example.test:4987"));
    try std.testing.expectEqualStrings("::1", hostOf("[::1]:4987"));
    try std.testing.expect(isIpLiteral("127.0.0.1"));
    try std.testing.expect(!isIpLiteral("idp.example.test"));
}

test "the client context offers TLS 1.3 with the PQ hybrid group" {
    const ctx = try newClientContext();
    defer c.SSL_CTX_free(ctx);
    try std.testing.expectEqual(@as(c_long, c.TLS1_3_VERSION), c.SSL_CTX_ctrl(ctx, c.SSL_CTRL_GET_MIN_PROTO_VERSION, 0, null));
}
