import 'dart:typed_data';

import 'package:linkkeys_local_rp/linkkeys_local_rp.dart';
import 'package:linkkeys_local_rp/src/crypto/crypto.dart';
import 'package:linkkeys_local_rp/src/wire/codec.dart';
import 'package:test/test.dart';

import '../testutil/fixtures.dart';

/// verify_key_hex -> seed, for the keys of keys.json.
Map<String, String> _seeds() {
  final k = loadJson('keys.json') as Map<String, dynamic>;
  final nodes = [
    (k['local_rp'] as Map<String, dynamic>)['signing'] as Map<String, dynamic>,
    k['domain_signing_key'] as Map<String, dynamic>,
  ];
  return {
    for (final n in nodes)
      n['public_key_hex'] as String: n['seed_hex'] as String,
  };
}

Future<void> _checkCase(Map<String, dynamic> c, bool expectValid) async {
  final context = c['context'] as String;
  final payload = hex(c['payload_cbor_hex'] as String);
  final expectedSigInput = hex(c['signature_input_cbor_hex'] as String);
  final signature = hex(c['signature_hex'] as String);
  final verifyKey = hex(c['verify_key_hex'] as String);

  final computedSigInput = LocalRp.envelopeSignatureInput(context, payload);
  expect(
    computedSigInput,
    equals(expectedSigInput),
    reason: 'signature_input_cbor_hex mismatch',
  );

  final valid = await Crypto.verifyMlDsa65(
    computedSigInput,
    signature,
    verifyKey,
  );
  expect(valid, equals(expectValid), reason: 'verify result mismatch');

  if (expectValid) {
    // The vectors are FIPS 204 deterministic signatures: this SDK's signer
    // in the deterministic variant must give the same bytes, and its hedged
    // signature must verify.
    final seed = hex(_seeds()[c['verify_key_hex']]!);
    expect(
      await Crypto.signMlDsa65(computedSigInput, seed, deterministic: true),
      equals(signature),
    );
    final hedged = await Crypto.signMlDsa65(computedSigInput, seed);
    expect(
      await Crypto.verifyMlDsa65(computedSigInput, hedged, verifyKey),
      isTrue,
    );
  }
}

void main() {
  group('envelopes.json conformance', () {
    test('positive cases verify', () async {
      final d = loadJson('envelopes.json') as Map<String, dynamic>;
      final cases = (d['cases'] as List).cast<Map<String, dynamic>>();
      expect(cases.length, equals(4));
      for (final c in cases) {
        expect(c['expected_valid'], isTrue);
        await _checkCase(c, true);
      }
    });

    test('negative cases fail', () async {
      final d = loadJson('envelopes.json') as Map<String, dynamic>;
      final cases = (d['negative_cases'] as List).cast<Map<String, dynamic>>();
      expect(cases.length, equals(20));
      for (final c in cases) {
        expect(c['expected_valid'], isFalse);
        await _checkCase(c, false);
      }
    });

    test('payloads decode and re-encode byte-identically', () {
      final d = loadJson('envelopes.json') as Map<String, dynamic>;
      for (final c in (d['cases'] as List).cast<Map<String, dynamic>>()) {
        final payload = hex(c['payload_cbor_hex'] as String);
        final Uint8List again = switch (c['structure'] as String) {
          'descriptor' => Codec.encodeLocalRpDescriptor(
            Codec.decodeLocalRpDescriptor(payload),
          ),
          'login_request' => Codec.encodeLocalRpLoginRequest(
            Codec.decodeLocalRpLoginRequest(payload),
          ),
          'callback_payload' => Codec.encodeLocalRpCallbackPayload(
            Codec.decodeLocalRpCallbackPayload(payload),
          ),
          'ticket_redemption' => Codec.encodeLocalRpTicketRedemptionRequest(
            Codec.decodeLocalRpTicketRedemptionRequest(payload),
          ),
          final other => throw StateError('unknown structure $other'),
        };
        expect(again, equals(payload), reason: c['structure'] as String);
      }
    });

    test('the descriptor names ml_dsa_65 and x_wing', () {
      final d = loadJson('envelopes.json') as Map<String, dynamic>;
      final c = (d['cases'] as List).cast<Map<String, dynamic>>().firstWhere(
        (c) => c['structure'] == 'descriptor',
      );
      final desc = Codec.decodeLocalRpDescriptor(
        hex(c['payload_cbor_hex'] as String),
      );
      expect(desc.signingAlgorithm, KeyAlgorithm.mlDsa65);
      expect(desc.encryptionAlgorithm, KeyAlgorithm.xWing);
      expect(desc.signingPublicKey, equals(hex(c['verify_key_hex'] as String)));
    });

    test('context strings match the four constants', () {
      final d = loadJson('envelopes.json') as Map<String, dynamic>;
      final ctx = d['context_strings'] as Map<String, dynamic>;
      expect(ctx['descriptor'], equals(LocalRp.ctxLocalRpDescriptor));
      expect(ctx['login_request'], equals(LocalRp.ctxLocalRpLoginRequest));
      expect(ctx['callback_payload'], equals(LocalRp.ctxLocalRpCallback));
      expect(
        ctx['ticket_redemption'],
        equals(LocalRp.ctxLocalRpTicketRedemption),
      );
    });
  });
}
