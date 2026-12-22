// A fake LinkKeys TCP server for tests: real TLS 1.3 (OpenSSL through
// `src/ossl/ossl_tls.dart`), the `Handshake/bind` channel binding, then
// CSIL-RPC requests on the same connection.
//
// The server certificate is a throwaway, made once per test process with
// the `openssl` command-line tool (`openssl req -x509`). It carries no
// trust; the bind proof does.
library;

import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:linkkeys_local_rp/src/crypto/crypto.dart';
import 'package:linkkeys_local_rp/src/ossl/ossl_tls.dart';
import 'package:linkkeys_local_rp/src/rpc/channel_binding.dart';
import 'package:linkkeys_local_rp/src/rpc/rpc_envelope.dart';
import 'package:linkkeys_local_rp/src/rpc/stream_framing.dart';
import 'package:linkkeys_local_rp/src/wire/codec.dart';
import 'package:linkkeys_local_rp/src/wire/types.dart';

typedef Dispatch =
    RpcResponse Function(String service, String op, Uint8List payload);

/// Makes the server proof for one session. The default signs the real
/// payload; tests replace it to send a bad proof.
typedef ProofMaker = Future<ChannelBindingProof> Function(Uint8List exporter);

/// A signing identity that the fake server proves.
class FakeDomainIdentity {
  final String domain;
  final SigningKeyPair key;
  const FakeDomainIdentity(this.domain, this.key);

  static Future<FakeDomainIdentity> generate(String domain) async =>
      FakeDomainIdentity(domain, await Crypto.generateMlDsa65KeyPair());

  Future<String> get fingerprint => Crypto.fingerprint(key.publicKey);

  /// The proof for [role] over [exporter].
  Future<ChannelBindingProof> prove(
    ChannelBindingRole role,
    List<int> exporter,
  ) async {
    return ChannelBindingProof(
      domain: domain,
      role: role,
      algorithm: key.algorithm,
      publicKey: key.publicKey,
      signature: await Crypto.signMlDsa65(
        bindingPayload(domain, role, exporter),
        key.privateKeySeed,
      ),
    );
  }
}

String? _certDir;
final Map<String, TlsServerCredentials> _credentials = {};

/// Throwaway server credentials of key type [keyType] (`ed25519` or
/// `mldsa65`).
TlsServerCredentials throwawayCredentials({String keyType = 'ed25519'}) {
  return _credentials.putIfAbsent(keyType, () {
    _certDir ??= Directory.systemTemp.createTempSync('lk-dart-tls-').path;
    final key = '$_certDir/$keyType.key.pem';
    final cert = '$_certDir/$keyType.cert.pem';
    final r = Process.runSync('openssl', [
      'req', '-x509', '-newkey', keyType, '-nodes', '-keyout', key, //
      '-out', cert, '-days', '1', '-subj', '/CN=throwaway',
    ]);
    if (r.exitCode != 0) {
      throw StateError('openssl req failed: ${r.stderr}');
    }
    final c = TlsServerCredentials.fromPemFiles(cert, key);
    // The PEM files are loaded; delete them at once.
    Directory(_certDir!).deleteSync(recursive: true);
    _certDir = null;
    return c;
  });
}

/// A running fake server.
class FakeServer {
  final ServerSocket _socket;

  /// `service/op` of every request after the bind, in order.
  final List<String> requests = [];

  /// The envelope `auth` field of every request after the bind, in order.
  final List<String?> auths = [];

  /// Number of accepted TCP connections.
  int connections = 0;

  /// The negotiated key exchange group of the last connection.
  String? lastGroup;

  FakeServer._(this._socket);

  String get address => '127.0.0.1:${_socket.port}';

  Future<void> close() => _socket.close();

  /// Start a server on a loopback port. Each connection: TLS, then the
  /// first frame must be `Handshake/bind`, answered with [proofMaker] (by
  /// default [identity]'s real proof), then [dispatch] answers requests
  /// until the client closes. [bindStatus] non-zero answers the bind with
  /// that RPC error status instead.
  static Future<FakeServer> start({
    required FakeDomainIdentity identity,
    required Dispatch dispatch,
    ProofMaker? proofMaker,
    String? clientDomainInReply,
    int bindStatus = RpcStatus.ok,
    String keyType = 'ed25519',
  }) async {
    final creds = throwawayCredentials(keyType: keyType);
    final socket = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
    final server = FakeServer._(socket);
    final makeProof =
        proofMaker ??
        (exporter) => identity.prove(ChannelBindingRole.server, exporter);
    socket.listen((raw) async {
      server.connections++;
      OsslTlsConnection? tls;
      try {
        tls = await OsslTlsConnection.accept(raw, creds);
        server.lastGroup = tls.negotiatedGroup;
        final reader = FrameReader(tls.stream);
        final bind = RpcRequest.decode(await reader.readFrame());
        if (bind.service != bindService || bind.op != bindOp) {
          throw StateError('first frame is ${bind.service}/${bind.op}');
        }
        Codec.decodeChannelBindRequest(bind.payload);
        if (bindStatus != RpcStatus.ok) {
          await tls.write(
            encodeFrame(
              RpcResponse.transportError(bindStatus, 'bind refused').encode(),
            ),
          );
          return;
        }
        final exporter = tls.exportKeyingMaterial(exporterLabel, exporterLen);
        final response = ChannelBindResponse(
          serverProof: await makeProof(exporter),
          clientDomain: clientDomainInReply,
        );
        await tls.write(
          encodeFrame(
            RpcResponse.ok(
              'ChannelBindResponse',
              Codec.encodeChannelBindResponse(response),
            ).encode(),
          ),
        );
        while (true) {
          final Uint8List frame;
          try {
            frame = await reader.readFrame();
          } catch (_) {
            break; // the client closed
          }
          RpcResponse resp;
          try {
            final req = RpcRequest.decode(frame);
            server.requests.add('${req.service}/${req.op}');
            server.auths.add(req.auth);
            resp = dispatch(req.service, req.op, req.payload);
          } catch (e) {
            resp = RpcResponse.transportError(
              RpcStatus.malformedEnvelope,
              '$e',
            );
          }
          await tls.write(encodeFrame(resp.encode()));
        }
      } catch (_) {
        // A deliberately bad test connection may drop early.
      } finally {
        await tls?.close();
        raw.destroy();
      }
    });
    return server;
  }
}
