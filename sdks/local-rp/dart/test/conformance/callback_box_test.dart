import 'dart:typed_data';

import 'package:linkkeys_local_rp/linkkeys_local_rp.dart';
import 'package:linkkeys_local_rp/src/crypto/crypto.dart';
import 'package:linkkeys_local_rp/src/wire/codec.dart';
import 'package:test/test.dart';

import '../testutil/fixtures.dart';

List<AeadSuite> _parseAllowedSuites(Map<String, dynamic> c) {
  final out = <AeadSuite>[];
  for (final s in (c['allowed_suites'] as List).cast<String>()) {
    final suite = AeadSuite.parse(s);
    if (suite == null) {
      throw StateError('unregistered suite id in fixture: $s');
    }
    out.add(suite);
  }
  return out;
}

void main() {
  group('callback_box.json conformance', () {
    test('positive cases open via SDK dependency', () async {
      final d = loadJson('callback_box.json') as Map<String, dynamic>;
      final cases = (d['positive_cases'] as List).cast<Map<String, dynamic>>();
      expect(cases.length, equals(2));

      for (final c in cases) {
        final headerBytes = hex(c['header_cbor_hex'] as String);
        final ciphertext = hex(c['ciphertext_hex'] as String);
        final decryptKey = hex(c['decrypt_private_key_hex'] as String);
        final allowed = _parseAllowedSuites(c);

        final encrypted = LocalRpEncryptedCallback(
          header: headerBytes,
          ciphertext: ciphertext,
        );
        final opened = await LocalRp.openLocalRpCallback(
          encrypted,
          decryptKey,
          allowed,
        );

        expect(opened.header.suite.wireId, equals(c['suite']));
        expect(opened.header.suite.number, equals(c['suite_number']));
        expect(opened.header.fingerprint, equals(c['fingerprint']));
        expect(opened.header.nonce, equals(hex(c['nonce_hex'] as String)));
        expect(opened.header.state, equals(hex(c['state_hex'] as String)));
        expect(opened.header.issuedAt, equals(ts(c['issued_at'] as String)));
        expect(opened.header.expiresAt, equals(ts(c['expires_at'] as String)));

        expect(opened.header.kem.label, equals(c['kem']));
        expect(opened.header.kem.number, equals(c['kem_number']));
        expect(
          opened.header.kemCiphertext,
          equals(hex(c['kem_ciphertext_hex'] as String)),
        );
        expect(
          opened.header.aeadNonce,
          equals(hex(c['aead_nonce_hex'] as String)),
        );

        final plaintext = Codec.encodeSignedLocalRpCallbackPayload(
          opened.signedPayload,
        );
        expect(plaintext, equals(hex(c['plaintext_cbor_hex'] as String)));
      }
    });

    test(
      'KEM, KDF context and AAD match; a re-seal gives the same bytes',
      () async {
        final d = loadJson('callback_box.json') as Map<String, dynamic>;
        for (final c
            in (d['positive_cases'] as List).cast<Map<String, dynamic>>()) {
          final recipient = hex(c['recipient_public_key_hex'] as String);
          final kemRandomness = hex(c['kem_randomness_hex'] as String);
          final (kemCt, secret) = await Crypto.xWingEncapsulate(
            recipient,
            randomness: kemRandomness,
          );
          expect(kemCt, equals(hex(c['kem_ciphertext_hex'] as String)));
          expect(secret, equals(hex(c['kem_shared_secret_hex'] as String)));
          final (secret2, ownPublic) = await Crypto.xWingDecapsulate(
            hex(c['decrypt_private_key_hex'] as String),
            kemCt,
          );
          expect(secret2, equals(secret));
          expect(ownPublic, equals(recipient));

          final context = Uint8List.fromList([
            ...'linkkeys-local-rp-callback-box-v1alpha'.codeUnits,
            ...(c['suite'] as String).codeUnits,
            ...(c['kem'] as String).codeUnits,
            ...kemCt,
            ...recipient,
          ]);
          expect(context, equals(hex(c['kdf_context_hex'] as String)));
          expect([
            ...context,
            ...hex(c['header_cbor_hex'] as String),
          ], equals(hex(c['aad_hex'] as String)));

          final signed = Codec.decodeSignedLocalRpCallbackPayload(
            hex(c['plaintext_cbor_hex'] as String),
          );
          final sealed = await LocalRp.sealLocalRpCallbackWithRandomness(
            signed,
            AeadSuite.parse(c['suite'] as String)!,
            recipient,
            c['fingerprint'] as String,
            hex(c['nonce_hex'] as String),
            hex(c['state_hex'] as String),
            ts(c['issued_at'] as String),
            ts(c['expires_at'] as String),
            kemRandomness,
            hex(c['aead_nonce_hex'] as String),
          );
          expect(sealed.header, equals(hex(c['header_cbor_hex'] as String)));
          expect(sealed.ciphertext, equals(hex(c['ciphertext_hex'] as String)));
        }
      },
    );

    test('negative cases fail', () async {
      final d = loadJson('callback_box.json') as Map<String, dynamic>;
      final cases = (d['negative_cases'] as List).cast<Map<String, dynamic>>();
      expect(cases.length, equals(17));

      for (final c in cases) {
        final headerBytes = hex(c['header_cbor_hex'] as String);
        final ciphertext = hex(c['ciphertext_hex'] as String);
        final decryptKey = hex(c['decrypt_private_key_hex'] as String);
        final allowed = _parseAllowedSuites(c);

        final encrypted = LocalRpEncryptedCallback(
          header: headerBytes,
          ciphertext: ciphertext,
        );
        await expectLater(
          LocalRp.openLocalRpCallback(encrypted, decryptKey, allowed),
          throwsA(isA<LocalRpError>()),
          reason: 'negative case unexpectedly opened: ${c['name']}',
        );
      }
    });
  });
}
