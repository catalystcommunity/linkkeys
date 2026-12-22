import 'dart:convert';

import 'package:linkkeys_local_rp/linkkeys_local_rp.dart';
import 'package:linkkeys_local_rp/src/crypto/crypto.dart';
import 'package:test/test.dart';

import '../testutil/fixtures.dart';

void main() {
  group('keys.json conformance', () {
    test('fingerprints round trip through SDK fingerprint helpers', () async {
      final d = loadJson('keys.json') as Map<String, dynamic>;
      final nodes = [
        (d['local_rp'] as Map<String, dynamic>)['signing']
            as Map<String, dynamic>,
        d['domain_signing_key'] as Map<String, dynamic>,
      ];

      for (final node in nodes) {
        final seed = hex(node['seed_hex'] as String);
        final expectedPublic = hex(node['public_key_hex'] as String);
        final expectedFp = node['fingerprint_hex'] as String;

        expect(node['algorithm'], 'ml_dsa_65');
        final kp = await Crypto.mlDsa65KeyPairFromSeed(seed);
        expect(kp.publicKey, equals(expectedPublic));
        if (node.containsKey('private_key_hex')) {
          expect(node['private_key_hex'], node['seed_hex']);
        }

        final message = utf8.encode('conformance-check');
        final sig = await Crypto.signMlDsa65(message, seed);
        expect(
          await Crypto.verifyMlDsa65(message, sig, expectedPublic),
          isTrue,
        );

        final computed = await Crypto.fingerprint(expectedPublic);
        expect(computed, equals(expectedFp));

        final s = fingerprintToString(computed);
        expect(fingerprintFromString(s), equals(expectedFp));

        expect(seed.length, equals(32));
      }

      expect(
        () => fingerprintFromString('deadbeef'),
        throwsA(isA<SdkException>()),
      );
    });

    test('X-Wing public keys derive from private seeds', () async {
      final d = loadJson('keys.json') as Map<String, dynamic>;
      final nodes = [
        (d['local_rp'] as Map<String, dynamic>)['encryption']
            as Map<String, dynamic>,
        d['domain_encryption_recipient'] as Map<String, dynamic>,
      ];
      for (final node in nodes) {
        final priv = hex(node['private_key_hex'] as String);
        final expectedPublic = hex(node['public_key_hex'] as String);
        expect(node['algorithm'], 'x_wing');
        final got = await Crypto.xWingKeyPairFromSeed(priv);
        expect(got.publicKey, equals(expectedPublic));
        expect(expectedPublic.length, xWingPublicKeyLen);
      }
    });
  });
}
