//! The OpenSSL C API, as this SDK uses it.
//!
//! Zig 0.14.1's `std.crypto` has no ML-DSA, and its TLS client has no
//! RFC 8446 §7.5 exporter. This SDK links the system OpenSSL (3.5 or
//! later) for exactly these two things: ML-DSA-65 sign/verify
//! (`crypto.zig`) and the TLS 1.3 client with the keying-material exporter
//! (`tls.zig`). Everything else stays on `std.crypto`.

pub const c = @cImport({
    @cInclude("openssl/evp.h");
    @cInclude("openssl/core_names.h");
    @cInclude("openssl/params.h");
    @cInclude("openssl/err.h");
    @cInclude("openssl/ssl.h");
    @cInclude("openssl/tls1.h");
    @cInclude("openssl/x509.h");
    @cInclude("openssl/opensslv.h");
});

/// Drops every queued OpenSSL error of this thread, so one failure cannot
/// show up as the cause of a later one.
pub fn clearErrors() void {
    c.ERR_clear_error();
}
