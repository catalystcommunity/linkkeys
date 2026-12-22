// TLS 1.3 over a dart:io [Socket], on OpenSSL libssl through memory BIOs.
//
// `dart:io` `SecureSocket` has no TLS exporter API, and the TCP channel
// binding needs the exporter (docs/post-quantum-migration.md §2.1). Thus
// this file runs the TLS state machine in OpenSSL and moves the record
// bytes between two memory BIOs and the socket:
//
//   socket --> rbio --> SSL_do_handshake / SSL_read --> plaintext stream
//   write() --> SSL_write --> wbio --> socket
//
// Client settings: TLS 1.3 only; key exchange groups X25519MLKEM768, then
// X25519; no certificate check (SSL_VERIFY_NONE). The certificate is a
// throwaway and carries no trust. OpenSSL still verifies the
// CertificateVerify handshake signature with the certificate key, so the
// handshake itself is intact. The trust comes from the channel binding
// proof that the caller verifies over [OsslTlsConnection.exportKeyingMaterial]
// (`../rpc/channel_binding.dart`).
//
// [OsslTlsConnection.accept] is the server side. Only this package's tests
// (a fake LinkKeys server) use it.
library;

import 'dart:async';
import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import 'native.dart';

/// A TLS failure (handshake, record layer, or exporter).
class TlsFailure implements Exception {
  final String message;
  const TlsFailure(this.message);
  @override
  String toString() => 'TlsFailure: $message';
}

const int _tls13Version = 0x0304;
const int _ctrlSetMinProtoVersion = 123;
const int _ctrlSetMaxProtoVersion = 124;
const int _ctrlSetGroupsList = 92;
const int _ctrlSetTlsextHostname = 55;
const int _sslErrorWantRead = 2;
const int _sslErrorWantWrite = 3;
const int _sslErrorZeroReturn = 6;
const int _sslFiletypePem = 1;

/// The key exchange groups, in preference order.
const String tlsGroups = 'X25519MLKEM768:X25519';

OpenSsl get _o => OpenSsl.instance;

Pointer<Void> _newCtx(bool server) {
  final ctx = _o.sslCtxNew(
    server ? _o.tlsServerMethod() : _o.tlsClientMethod(),
  );
  if (ctx == nullptr) throw const TlsFailure('SSL_CTX_new failed');
  try {
    if (_o.sslCtxCtrl(ctx, _ctrlSetMinProtoVersion, _tls13Version, nullptr) !=
            1 ||
        _o.sslCtxCtrl(ctx, _ctrlSetMaxProtoVersion, _tls13Version, nullptr) !=
            1) {
      throw const TlsFailure('cannot restrict TLS to 1.3');
    }
    using((a) {
      final groups = tlsGroups.toNativeUtf8(allocator: a);
      if (_o.sslCtxCtrl(ctx, _ctrlSetGroupsList, 0, groups.cast()) != 1) {
        throw const TlsFailure('cannot set the TLS key exchange groups');
      }
    });
    // SSL_VERIFY_NONE: the certificate carries no trust (see the file docs).
    _o.sslCtxSetVerify(ctx, 0, nullptr);
    return ctx;
  } catch (_) {
    _o.errClearError();
    _o.sslCtxFree(ctx);
    rethrow;
  }
}

/// A server certificate and key, loaded once. Test fixtures only.
class TlsServerCredentials {
  final Pointer<Void> _ctx;
  TlsServerCredentials._(this._ctx);

  /// Load a PEM certificate chain and a PEM private key.
  factory TlsServerCredentials.fromPemFiles(String certPath, String keyPath) {
    final ctx = _newCtx(true);
    final ok = using(
      (a) =>
          _o.sslCtxUseCertificateChainFile(
                ctx,
                certPath.toNativeUtf8(allocator: a).cast(),
              ) ==
              1 &&
          _o.sslCtxUsePrivateKeyFile(
                ctx,
                keyPath.toNativeUtf8(allocator: a).cast(),
                _sslFiletypePem,
              ) ==
              1,
    );
    if (!ok) {
      _o.errClearError();
      _o.sslCtxFree(ctx);
      throw TlsFailure('cannot load $certPath / $keyPath');
    }
    return TlsServerCredentials._(ctx);
  }

  void dispose() => _o.sslCtxFree(_ctx);
}

/// One TLS 1.3 connection over a [Socket].
class OsslTlsConnection {
  final Socket _raw;
  final Pointer<Void>? _ownedCtx;
  final Pointer<Void> _ssl;
  final Pointer<Void> _rbio;
  final Pointer<Void> _wbio;
  final StreamIterator<Uint8List> _in;
  final StreamController<List<int>> _plain = StreamController<List<int>>();
  bool _closed = false;

  OsslTlsConnection._(
    this._raw,
    this._ownedCtx,
    this._ssl,
    this._rbio,
    this._wbio,
  ) : _in = StreamIterator(_raw);

  static OsslTlsConnection _create(
    Socket raw,
    Pointer<Void> ctx,
    Pointer<Void>? owned,
  ) {
    final ssl = _o.sslNew(ctx);
    if (ssl == nullptr) {
      if (owned != null) _o.sslCtxFree(owned);
      throw const TlsFailure('SSL_new failed');
    }
    final rbio = _o.bioNew(_o.bioSMem());
    final wbio = _o.bioNew(_o.bioSMem());
    _o.sslSetBio(ssl, rbio, wbio);
    return OsslTlsConnection._(raw, owned, ssl, rbio, wbio);
  }

  /// Do the client handshake on [raw]. [serverName] is sent as SNI when it
  /// is a host name (not an IP address). Closes [raw] on failure.
  static Future<OsslTlsConnection> connect(
    Socket raw, {
    String? serverName,
  }) async {
    final ctx = _newCtx(false);
    final conn = _create(raw, ctx, ctx);
    if (serverName != null &&
        serverName.isNotEmpty &&
        InternetAddress.tryParse(serverName) == null) {
      using(
        (a) => _o.sslCtrl(
          conn._ssl,
          _ctrlSetTlsextHostname,
          0,
          serverName.toNativeUtf8(allocator: a).cast(),
        ),
      );
    }
    _o.sslSetConnectState(conn._ssl);
    await conn._handshake();
    return conn;
  }

  /// Do the server handshake on [raw]. Test fixtures only.
  static Future<OsslTlsConnection> accept(
    Socket raw,
    TlsServerCredentials credentials,
  ) async {
    final conn = _create(raw, credentials._ctx, null);
    _o.sslSetAcceptState(conn._ssl);
    await conn._handshake();
    return conn;
  }

  Future<void> _handshake() async {
    try {
      while (true) {
        _o.errClearError();
        final r = _o.sslDoHandshake(_ssl);
        await _flushOut();
        if (r == 1) break;
        final err = _o.sslGetError(_ssl, r);
        if (err == _sslErrorWantRead) {
          if (!await _in.moveNext()) {
            throw const TlsFailure('connection closed during the handshake');
          }
          _feed(_in.current);
        } else if (err != _sslErrorWantWrite) {
          throw TlsFailure('TLS handshake failed (SSL error $err)');
        }
      }
      if (_o.sslVersion(_ssl) != _tls13Version) {
        throw const TlsFailure('peer did not negotiate TLS 1.3');
      }
    } catch (_) {
      _o.errClearError();
      await close();
      rethrow;
    }
    unawaited(_pump());
  }

  void _feed(List<int> chunk) {
    using((a) {
      final p = a<Uint8>(chunk.length);
      p.asTypedList(chunk.length).setAll(0, chunk);
      var off = 0;
      while (off < chunk.length) {
        final n = _o.bioWrite(_rbio, p + off, chunk.length - off);
        if (n <= 0) throw const TlsFailure('BIO_write failed');
        off += n;
      }
    });
  }

  Future<void> _flushOut() async {
    final pending = _o.bioCtrlPending(_wbio);
    if (pending == 0 || _closed) return;
    final out = using((a) {
      final p = a<Uint8>(pending);
      final n = _o.bioRead(_wbio, p, pending);
      return n > 0 ? Uint8List.fromList(p.asTypedList(n)) : Uint8List(0);
    });
    if (out.isNotEmpty) {
      _raw.add(out);
      await _raw.flush();
    }
  }

  /// Move received records into the plaintext stream until the peer closes.
  Future<void> _pump() async {
    try {
      // Records that arrived with the last handshake flight.
      await _drain();
      while (!_closed && await _in.moveNext()) {
        if (_closed) break;
        _feed(_in.current);
        if (!await _drain()) break;
      }
    } catch (e) {
      if (!_closed && !_plain.isClosed) _plain.addError(e);
    } finally {
      // Not awaited: the future of close() waits for a listener.
      if (!_plain.isClosed) unawaited(_plain.close());
    }
  }

  /// Returns false when the peer sent close_notify.
  Future<bool> _drain() async {
    const bufLen = 16384;
    while (!_closed) {
      final (n, err) = using((a) {
        final p = a<Uint8>(bufLen);
        _o.errClearError();
        final r = _o.sslRead(_ssl, p, bufLen);
        if (r > 0) {
          _plain.add(Uint8List.fromList(p.asTypedList(r)));
          return (r, 0);
        }
        return (r, _o.sslGetError(_ssl, r));
      });
      await _flushOut();
      if (n > 0) continue;
      if (err == _sslErrorWantRead) return true;
      if (err == _sslErrorZeroReturn) return false;
      _o.errClearError();
      throw TlsFailure('TLS read failed (SSL error $err)');
    }
    return false;
  }

  /// The decrypted bytes from the peer.
  Stream<List<int>> get stream => _plain.stream;

  /// Encrypt and send [data].
  Future<void> write(List<int> data) async {
    if (_closed) throw const TlsFailure('connection is closed');
    using((a) {
      final p = a<Uint8>(data.isEmpty ? 1 : data.length);
      p.asTypedList(data.length).setAll(0, data);
      var off = 0;
      while (off < data.length) {
        _o.errClearError();
        final n = _o.sslWrite(_ssl, p + off, data.length - off);
        if (n <= 0) throw const TlsFailure('TLS write failed');
        off += n;
      }
    });
    await _flushOut();
  }

  /// RFC 8446 §7.5 exporter with NO context (`use_context = 0`).
  Uint8List exportKeyingMaterial(String label, int length) {
    if (_closed) throw const TlsFailure('connection is closed');
    return using((a) {
      final out = a<Uint8>(length);
      final l = label.toNativeUtf8(allocator: a);
      if (_o.sslExportKeyingMaterial(
            _ssl,
            out,
            length,
            l.cast(),
            l.length,
            nullptr,
            0,
            0,
          ) !=
          1) {
        _o.errClearError();
        throw const TlsFailure('TLS exporter failed');
      }
      return Uint8List.fromList(out.asTypedList(length));
    });
  }

  /// The negotiated key exchange group (e.g. `X25519MLKEM768`), if known.
  String? get negotiatedGroup {
    if (_closed) return null;
    try {
      final p = _o.sslGet0GroupName(_ssl);
      return p == nullptr ? null : p.cast<Utf8>().toDartString();
    } on ArgumentError {
      return null; // OpenSSL without SSL_get0_group_name
    }
  }

  /// Send close_notify (best effort), close the socket, and free the
  /// OpenSSL objects. Safe to call more than once.
  Future<void> close() async {
    if (_closed) return;
    try {
      _o.sslShutdown(_ssl);
      await _flushOut();
    } catch (_) {
      // best effort
    }
    _closed = true;
    _o.errClearError();
    _raw.destroy();
    await _in.cancel();
    _o.sslFree(_ssl); // also frees both BIOs
    if (_ownedCtx != null) _o.sslCtxFree(_ownedCtx);
    if (!_plain.isClosed) unawaited(_plain.close());
  }
}
