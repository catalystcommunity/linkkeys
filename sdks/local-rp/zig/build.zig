const std = @import("std");

// Zig SDK for LinkKeys' DNS-less local RP identity mode. See README.md and
// dns-less-local-rp-design.md (repo root) for the protocol; this file only
// wires the module + test binaries.
//
// `zig build test` runs:
//   - in-source unit tests across every src/*.zig file (module-internal
//     coverage: CBOR canonicalization, crypto primitive mappings, DNS TXT
//     parsing, X-Wing/ML-DSA round trips, channel binding, etc.)
//   - tests/conformance.zig: every vector in sdks/local-rp/conformance/,
//     positive and negative cases
//   - tests/flow.zig: end-to-end begin/complete against a fake IDP at the
//     SecureDial seam (plaintext stream with a fixed exporter), channel
//     binding failures included
//   - tests/tls.zig: the real OpenSSL TLS 1.3 dialer against a local
//     OpenSSL server: exporter agreement, PQ key exchange, channel binding
//   - tests/act_as.zig: act-as grantee vectors
//     (sdks/regular-rp/conformance/act_as_grantee_signing.json), begin URL
//     discovery, and refresh against a fake IDP at the same seam

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const mod = b.addModule("linkkeys_local_rp", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    // System OpenSSL 3.5 or later: ML-DSA-65 (Zig 0.14.1's std.crypto has
    // none) and the TLS 1.3 client with the RFC 8446 exporter that channel
    // binding needs (std.crypto.tls.Client has no exporter). See src/ossl.zig.
    mod.linkSystemLibrary("ssl", .{});
    mod.linkSystemLibrary("crypto", .{});

    const test_step = b.step("test", "Run unit + conformance + flow tests");

    // In-source unit tests (every src/*.zig `test { ... }` block reachable
    // from root.zig).
    const mod_tests = b.addTest(.{
        .root_module = mod,
    });
    test_step.dependOn(&b.addRunArtifact(mod_tests).step);

    // The conformance vectors live one level up, outside this package's
    // root (sdks/local-rp/conformance/, shared by every SDK) — @embedFile
    // cannot reach outside the package, so tests/conformance.zig reads them
    // at runtime instead. Resolve an absolute path at build time (robust
    // regardless of the cwd `zig build test` happens to run with) and pass
    // it in via a build-options module.
    const conformance_dir = b.pathResolve(&.{ b.build_root.path orelse ".", "..", "conformance" });
    const options = b.addOptions();
    options.addOption([]const u8, "conformance_dir", conformance_dir);
    // Act-as grantee vectors are shared with the regular-RP SDKs.
    const regular_rp_conformance_dir = b.pathResolve(&.{ b.build_root.path orelse ".", "..", "..", "regular-rp", "conformance" });
    options.addOption([]const u8, "regular_rp_conformance_dir", regular_rp_conformance_dir);
    // ML-DSA-65 (NIST ACVP) and X-Wing (draft) known answers, shared with
    // liblinkkeys: they prove the X-Wing construction built in crypto.zig.
    const pq_known_answers = b.pathResolve(&.{ b.build_root.path orelse ".", "..", "..", "..", "crates", "liblinkkeys", "tests", "data", "pq_known_answers.json" });
    options.addOption([]const u8, "pq_known_answers", pq_known_answers);

    // Out-of-module test binaries: each imports the module by name, exactly
    // as an app dependency would.
    inline for (.{
        "tests/conformance.zig",
        "tests/flow.zig",
        "tests/act_as.zig",
        "tests/tls.zig",
    }) |test_file| {
        const t_mod = b.createModule(.{
            .root_source_file = b.path(test_file),
            .target = target,
            .optimize = optimize,
        });
        t_mod.addImport("linkkeys_local_rp", mod);
        t_mod.addOptions("build_options", options);
        const t = b.addTest(.{ .root_module = t_mod });
        test_step.dependOn(&b.addRunArtifact(t).step);
    }
}
