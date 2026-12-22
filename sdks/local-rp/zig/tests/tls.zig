//! The real TLS path: `rpc.defaultSecureDial` (OpenSSL TLS 1.3 client,
//! `src/tls.zig`) against a local OpenSSL TLS 1.3 server with a throwaway
//! self-signed certificate, as a LinkKeys IDP has. No fixed exporter here:
//! both sides read it from the handshake.
//!
//! Checks: the dialer accepts the unpinned certificate; both sides get the
//! same exporter value (label `EXPORTER-linkkeys-binding`, no context); the
//! key exchange is the PQ hybrid `X25519MLKEM768`; a full bound call
//! (`Handshake/bind`, then `DomainKeys/get-domain-keys`) works; a server
//! that proves over another exporter (a relay) gets no request.

const std = @import("std");
const lrp = @import("linkkeys_local_rp");
const c = lrp.ossl.c;

const domain = "tls.example.test";
const domain_seed = [_]u8{0x44} ** 32;

/// A throwaway self-signed Ed25519 certificate and its key, as the IDP
/// makes one per start.
fn makeServerContext() !*c.SSL_CTX {
    const pkey = c.EVP_PKEY_Q_keygen(null, null, "ED25519") orelse return error.KeygenFailed;
    defer c.EVP_PKEY_free(pkey);
    const x509 = c.X509_new() orelse return error.CertFailed;
    defer c.X509_free(x509);
    if (c.X509_set_version(x509, 2) != 1) return error.CertFailed;
    _ = c.ASN1_INTEGER_set(c.X509_get_serialNumber(x509), 1);
    _ = c.X509_gmtime_adj(c.X509_getm_notBefore(x509), 0);
    _ = c.X509_gmtime_adj(c.X509_getm_notAfter(x509), 3600);
    if (c.X509_set_pubkey(x509, pkey) != 1) return error.CertFailed;
    const name = @constCast(c.X509_get_subject_name(x509));
    _ = c.X509_NAME_add_entry_by_txt(name, "CN", c.MBSTRING_ASC, "throwaway", -1, -1, 0);
    if (c.X509_set_issuer_name(x509, name) != 1) return error.CertFailed;
    if (c.X509_sign(x509, pkey, null) <= 0) return error.CertFailed;

    const ctx = c.SSL_CTX_new(c.TLS_server_method()) orelse return error.TlsSetupFailed;
    errdefer c.SSL_CTX_free(ctx);
    if (c.SSL_CTX_ctrl(ctx, c.SSL_CTRL_SET_MIN_PROTO_VERSION, c.TLS1_3_VERSION, null) != 1) return error.TlsSetupFailed;
    if (c.SSL_CTX_use_certificate(ctx, x509) != 1) return error.TlsSetupFailed;
    if (c.SSL_CTX_use_PrivateKey(ctx, pkey) != 1) return error.TlsSetupFailed;
    return ctx;
}

const ServerConn = struct {
    ssl: *c.SSL,
    pub fn readAll(self: ServerConn, buf: []u8) !usize {
        var off: usize = 0;
        while (off < buf.len) {
            var n: usize = 0;
            if (c.SSL_read_ex(self.ssl, buf[off..].ptr, buf.len - off, &n) != 1) break;
            off += n;
        }
        return off;
    }
    pub fn writeAll(self: ServerConn, bytes: []const u8) !void {
        var n: usize = 0;
        if (c.SSL_write_ex(self.ssl, bytes.ptr, bytes.len, &n) != 1 or n != bytes.len) return error.TlsWriteFailed;
    }
};

const TlsIdp = struct {
    server: std.net.Server,
    /// Signs the proof over another exporter than the session's (a relay).
    relay: bool = false,
    // Written by the server thread, read after join.
    server_exporter: [32]u8 = undefined,
    group: [32]u8 = undefined,
    group_len: usize = 0,
    requests_seen: usize = 0,
    handshake_ok: bool = false,
};

fn serveTls(ctx: *TlsIdp) void {
    serveTlsInner(ctx) catch {};
}

fn serveTlsInner(ctx: *TlsIdp) !void {
    const conn = try ctx.server.accept();
    defer conn.stream.close();
    const sctx = try makeServerContext();
    defer c.SSL_CTX_free(sctx);
    const ssl = c.SSL_new(sctx) orelse return error.TlsSetupFailed;
    defer c.SSL_free(ssl);
    _ = c.SSL_set_fd(ssl, conn.stream.handle);
    if (c.SSL_accept(ssl) != 1) return error.TlsHandshakeFailed;
    ctx.handshake_ok = true;
    ctx.server_exporter = try lrp.tls.exportBinding(ssl);
    if (lrp.tls.negotiatedGroupName(ssl)) |g| {
        ctx.group_len = @min(g.len, ctx.group.len);
        @memcpy(ctx.group[0..ctx.group_len], g[0..ctx.group_len]);
    }

    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const a = arena.allocator();
    const sc = ServerConn{ .ssl = ssl };

    // First frame: Handshake/bind.
    const frame = (try lrp.rpc.readLengthPrefixed(a, sc, lrp.rpc.max_frame_size)) orelse return;
    const req = try lrp.rpc.decodeRpcRequest(a, frame);
    if (!std.mem.eql(u8, req.service, "Handshake") or !std.mem.eql(u8, req.op, "bind")) return;
    var signed_exporter = ctx.server_exporter;
    if (ctx.relay) signed_exporter[0] ^= 0xff;
    const proof = try lrp.channel_binding.makeServerProof(a, domain, &signed_exporter, domain_seed);
    const bind_payload = try lrp.types.encodeChannelBindResponse(a, .{ .server_proof = proof });
    try lrp.rpc.writeLengthPrefixed(sc, try lrp.rpc.encodeRpcResponseOk(a, "ChannelBindResponse", bind_payload));

    // Then at most one request.
    const frame2 = (lrp.rpc.readLengthPrefixed(a, sc, lrp.rpc.max_frame_size) catch return) orelse return;
    const req2 = try lrp.rpc.decodeRpcRequest(a, frame2);
    ctx.requests_seen += 1;
    if (!std.mem.eql(u8, req2.service, "DomainKeys")) return;
    const empty = lrp.cbor.arrayVal(&.{});
    const entries = [_]lrp.cbor.Entry{
        .{ .key = lrp.cbor.text("domain"), .value = lrp.cbor.text(domain) },
        .{ .key = lrp.cbor.text("keys"), .value = empty },
    };
    const payload = try lrp.cbor.encodeAlloc(a, lrp.cbor.mapVal(&entries));
    try lrp.rpc.writeLengthPrefixed(sc, try lrp.rpc.encodeRpcResponseOk(a, "GetDomainKeysResponse", payload));
    _ = c.SSL_shutdown(ssl);
}

const OneDomainDns = struct {
    linkkeys_txt: []const u8,
    apis_txt: []const u8,
    fn resolver(self: *OneDomainDns) lrp.DnsResolver {
        return .{ .ptr = self, .txtLookupFn = lookup };
    }
    fn lookup(ptr: *anyopaque, allocator: std.mem.Allocator, name: []const u8) anyerror![]const []const u8 {
        const self: *OneDomainDns = @ptrCast(@alignCast(ptr));
        const out = try allocator.alloc([]const u8, 1);
        if (std.mem.eql(u8, name, "_linkkeys." ++ domain)) {
            out[0] = self.linkkeys_txt;
        } else if (std.mem.eql(u8, name, "_linkkeys_apis." ++ domain)) {
            out[0] = self.apis_txt;
        } else return error.NoFakeRecordForName;
        return out;
    }
};

fn startIdp(relay: bool) !TlsIdp {
    const addr = try std.net.Address.parseIp("127.0.0.1", 0);
    return .{ .server = try addr.listen(.{ .reuse_address = true }), .relay = relay };
}

test "real TLS: exporter agreement, PQ key exchange, bind, then one request" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var idp = try startIdp(false);
    const thread = try std.Thread.spawn(.{}, serveTls, .{&idp});

    const endpoint_addr = try std.fmt.allocPrint(a, "{}", .{idp.server.listen_address});
    const kp = try lrp.crypto.mlDsa65KeyPairFromSeed(domain_seed);
    const fp = lrp.crypto.fingerprintHex(&kp.public_key);
    const pinned = [_][]const u8{&fp};
    var st = lrp.StdTransport{};

    const channel = try lrp.rpc.defaultSecureDial(st.transport(), a, .{ .fingerprints = &pinned, .tcp_addr = endpoint_addr });
    const proven = try lrp.rpc.bindChannel(a, channel, &pinned);
    try std.testing.expectEqualStrings(domain, proven);
    const req = try lrp.rpc.encodeRpcRequest(a, "DomainKeys", "get-domain-keys", try lrp.types.encodeEmptyRequest(a));
    try lrp.rpc.writeLengthPrefixed(channel, req);
    const resp_bytes = (try lrp.rpc.readLengthPrefixed(a, channel, lrp.rpc.max_frame_size)).?;
    const resp = try lrp.rpc.decodeRpcResponse(a, resp_bytes);
    try std.testing.expectEqual(@as(i64, 0), resp.status);
    const client_exporter = channel.exporter;
    channel.close();
    idp.server.deinit();
    thread.join();

    try std.testing.expect(idp.handshake_ok);
    try std.testing.expectEqualSlices(u8, &idp.server_exporter, &client_exporter);
    try std.testing.expectEqualStrings("X25519MLKEM768", idp.group[0..idp.group_len]);
    try std.testing.expectEqual(@as(usize, 1), idp.requests_seen);
}

test "real TLS: a relayed proof fails the call and the server gets no request" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const a = arena.allocator();

    var idp = try startIdp(true);
    const thread = try std.Thread.spawn(.{}, serveTls, .{&idp});

    const kp = try lrp.crypto.mlDsa65KeyPairFromSeed(domain_seed);
    const fp = lrp.crypto.fingerprintHex(&kp.public_key);
    var dns = OneDomainDns{
        .linkkeys_txt = try std.fmt.allocPrint(a, "v=lk1 fp={s}", .{&fp}),
        .apis_txt = try std.fmt.allocPrint(a, "v=lk1 tcp={}", .{idp.server.listen_address}),
    };
    var st = lrp.StdTransport{};
    // The whole SDK path: DNS discovery, default TLS dialer, bind, request.
    const result = lrp.rpc.fetchDomainKeys(a, st.transport(), lrp.rpc.defaultSecureDial, dns.resolver(), domain);
    idp.server.deinit();
    thread.join();

    try std.testing.expectError(error.BindingBadSignature, result);
    try std.testing.expect(idp.handshake_ok);
    try std.testing.expectEqual(@as(usize, 0), idp.requests_seen);
}
