// TCP channel binding: the channel_binding.json conformance vector, and
// live tests against a real TLS 1.3 fake server (`testutil/fake_server.dart`).
// A refused proof must close the connection before any request goes out.
import 'dart:typed_data';

import 'package:linkkeys_local_rp/linkkeys_local_rp.dart';
import 'package:linkkeys_local_rp/src/crypto/crypto.dart';
import 'package:linkkeys_local_rp/src/crypto/hex.dart';
import 'package:linkkeys_local_rp/src/rpc/channel_binding.dart';
import 'package:linkkeys_local_rp/src/rpc/rpc_client.dart' as rpc;
import 'package:linkkeys_local_rp/src/rpc/rpc_envelope.dart';
import 'package:linkkeys_local_rp/src/wire/codec.dart';
import 'package:test/test.dart';

import 'testutil/fake_server.dart';
import 'testutil/fixtures.dart';

const _domain = 'bind.example';

RpcResponse _echo(String service, String op, Uint8List payload) =>
    RpcResponse.ok('Echo', payload);

Matcher _sdkError(SdkExceptionKind kind) =>
    throwsA(isA<SdkException>().having((e) => e.kind, 'kind', kind));

void main() {
  group('channel_binding.json conformance', () {
    final d = loadJson('channel_binding.json') as Map<String, dynamic>;
    final exporter = hex(d['exporter_hex'] as String);
    final other = hex(
      (d['negative'] as Map<String, dynamic>)['other_exporter_hex'] as String,
    );
    final pub = hex(d['server_public_key_hex'] as String);
    final sig = hex(d['server_signature_hex'] as String);
    final fp = d['server_fingerprint'] as String;
    final domain = d['domain'] as String;

    test('constants and payload bytes', () {
      expect(d['tag'], channelBindingTag);
      expect(
        String.fromCharCodes((d['exporter_label'] as List).cast<int>()),
        exporterLabel,
      );
      expect(d['exporter_len'], exporterLen);
      expect(d['exporter_context'], isNull);
      final roles = d['roles'] as Map<String, dynamic>;
      expect(roles['server'], ChannelBindingRole.server.number);
      expect(roles['client'], ChannelBindingRole.client.number);
      expect(
        Hex.encode(bindingPayload(domain, ChannelBindingRole.server, exporter)),
        d['server_payload_hex'],
      );
      expect(
        Hex.encode(bindingPayload(domain, ChannelBindingRole.client, exporter)),
        d['client_payload_hex'],
      );
    });

    test('bind request and response codec', () {
      expect(
        Hex.encode(Codec.encodeChannelBindRequest(const ChannelBindRequest())),
        d['bind_request_cbor_hex'],
      );
      final resp = Codec.decodeChannelBindResponse(
        hex(d['bind_response_cbor_hex'] as String),
      );
      expect(resp.clientDomain, isNull);
      expect(resp.serverProof.domain, domain);
      expect(resp.serverProof.role, ChannelBindingRole.server);
      expect(resp.serverProof.algorithm, KeyAlgorithm.mlDsa65);
      expect(resp.serverProof.publicKey, pub);
      expect(resp.serverProof.signature, sig);
      expect(
        Hex.encode(Codec.encodeChannelBindResponse(resp)),
        d['bind_response_cbor_hex'],
      );
    });

    ChannelBindingProof proof({
      ChannelBindingRole role = ChannelBindingRole.server,
    }) => ChannelBindingProof(
      domain: domain,
      role: role,
      algorithm: KeyAlgorithm.mlDsa65,
      publicKey: pub,
      signature: sig,
    );

    test('the server proof verifies', () async {
      expect(
        await verifyChannelBindingProof(
          proof(),
          ChannelBindingRole.server,
          exporter,
          [fp],
        ),
        domain,
      );
    });

    test('negative: another exporter (a relayed session)', () async {
      await expectLater(
        verifyChannelBindingProof(proof(), ChannelBindingRole.server, other, [
          fp,
        ]),
        _sdkError(SdkExceptionKind.channelBinding),
      );
    });

    test('negative: the client role payload', () async {
      // The same signature presented as a client proof: wrong role for a
      // server proof, and it does not verify over the client payload.
      await expectLater(
        verifyChannelBindingProof(
          proof(role: ChannelBindingRole.client),
          ChannelBindingRole.server,
          exporter,
          [fp],
        ),
        _sdkError(SdkExceptionKind.channelBinding),
      );
      expect(
        await Crypto.verifyMlDsa65(
          hex(d['client_payload_hex'] as String),
          sig,
          pub,
        ),
        isFalse,
      );
    });

    test('negative: fingerprint not in the DNS set', () async {
      await expectLater(
        verifyChannelBindingProof(
          proof(),
          ChannelBindingRole.server,
          exporter,
          ['00' * 32],
        ),
        _sdkError(SdkExceptionKind.channelBinding),
      );
    });
  });

  group('live channel binding', () {
    late FakeDomainIdentity identity;
    setUpAll(() async {
      identity = await FakeDomainIdentity.generate(_domain);
    });

    Future<(FakeServer, rpc.DomainEndpoint)> start({
      ProofMaker? proofMaker,
      List<String>? fingerprints,
      String? clientDomain,
      int bindStatus = RpcStatus.ok,
      String keyType = 'ed25519',
    }) async {
      final server = await FakeServer.start(
        identity: identity,
        dispatch: _echo,
        proofMaker: proofMaker,
        clientDomainInReply: clientDomain,
        bindStatus: bindStatus,
        keyType: keyType,
      );
      addTearDown(server.close);
      final fps = fingerprints ?? [await identity.fingerprint];
      return (server, rpc.DomainEndpoint(fps, server.address));
    }

    Future<Uint8List> callEcho(rpc.DomainEndpoint endpoint) => rpc.call(
      StdTransport(),
      endpoint,
      'Echo',
      'echo',
      Uint8List.fromList([1, 2, 3]),
    );

    test('a good proof binds the session; the request goes out', () async {
      final (server, endpoint) = await start();
      expect(await callEcho(endpoint), equals([1, 2, 3]));
      expect(server.requests, ['Echo/echo']);
      expect(server.lastGroup, 'X25519MLKEM768');
    });

    test('an ML-DSA-65 throwaway certificate works too', () async {
      final (server, endpoint) = await start(keyType: 'mldsa65');
      expect(await callEcho(endpoint), equals([1, 2, 3]));
      expect(server.requests, ['Echo/echo']);
    });

    test('several requests on one bound connection', () async {
      final (server, endpoint) = await start();
      final conn = await rpc.BoundConnection.open(StdTransport(), endpoint);
      expect(conn.serverDomain, _domain);
      expect(await conn.call('A', 'one', Uint8List.fromList([1])), [1]);
      expect(await conn.call('B', 'two', Uint8List.fromList([2])), [2]);
      await conn.close();
      expect(server.requests, ['A/one', 'B/two']);
      expect(server.connections, 1);
    });

    test('send carries auth and returns the full reply', () async {
      final (server, endpoint) = await start();
      final conn = await rpc.BoundConnection.open(StdTransport(), endpoint);
      final reply = await conn.send(
        'Rp',
        'sign-request',
        Uint8List.fromList([7]),
        auth: 'api-key',
      );
      await conn.close();
      expect(reply.status, 0);
      expect(reply.payload, [7]);
      expect(server.auths, ['api-key']);
    });

    test('a proof over another exporter (relayed) sends no request', () async {
      final (server, endpoint) = await start(
        proofMaker:
            (exporter) => identity.prove(
              ChannelBindingRole.server,
              Uint8List.fromList(exporter.map((b) => b ^ 1).toList()),
            ),
      );
      await expectLater(
        callEcho(endpoint),
        _sdkError(SdkExceptionKind.channelBinding),
      );
      expect(server.requests, isEmpty);
    });

    test('a client-role proof sends no request', () async {
      final (server, endpoint) = await start(
        proofMaker:
            (exporter) => identity.prove(ChannelBindingRole.client, exporter),
      );
      await expectLater(
        callEcho(endpoint),
        _sdkError(SdkExceptionKind.channelBinding),
      );
      expect(server.requests, isEmpty);
    });

    test('a key outside the DNS fp= set sends no request', () async {
      final other = await FakeDomainIdentity.generate(_domain);
      final (server, endpoint) = await start(
        fingerprints: [await other.fingerprint],
      );
      await expectLater(
        callEcho(endpoint),
        _sdkError(SdkExceptionKind.channelBinding),
      );
      expect(server.requests, isEmpty);
    });

    test('a bad signature sends no request', () async {
      final (server, endpoint) = await start(
        proofMaker: (exporter) async {
          final p = await identity.prove(ChannelBindingRole.server, exporter);
          final s = Uint8List.fromList(p.signature)..[0] ^= 1;
          return ChannelBindingProof(
            domain: p.domain,
            role: p.role,
            algorithm: p.algorithm,
            publicKey: p.publicKey,
            signature: s,
          );
        },
      );
      await expectLater(
        callEcho(endpoint),
        _sdkError(SdkExceptionKind.channelBinding),
      );
      expect(server.requests, isEmpty);
    });

    test(
      'a confirmed client domain that was never proved is refused',
      () async {
        final (server, endpoint) = await start(clientDomain: 'evil.example');
        await expectLater(
          callEcho(endpoint),
          _sdkError(SdkExceptionKind.channelBinding),
        );
        expect(server.requests, isEmpty);
      },
    );

    test('a bind error status sends no request', () async {
      final (server, endpoint) = await start(
        bindStatus: RpcStatus.unauthenticated,
      );
      await expectLater(callEcho(endpoint), _sdkError(SdkExceptionKind.server));
      expect(server.requests, isEmpty);
    });

    test('no pinned fingerprints: no connection at all', () async {
      final (server, endpoint) = await start(fingerprints: const []);
      await expectLater(
        callEcho(endpoint),
        _sdkError(SdkExceptionKind.channelBinding),
      );
      expect(server.connections, 0);
    });
  });
}
