// Known-answer tests for the OpenSSL-backed PQ primitives: the NIST ACVP
// ML-DSA-65 keygen and sigVer vectors, and the X-Wing draft vectors, from
// crates/liblinkkeys/tests/data/pq_known_answers.json.
import 'dart:convert';
import 'dart:io';

import 'package:linkkeys_local_rp/src/crypto/hex.dart';
import 'package:linkkeys_local_rp/src/crypto/x_wing.dart';
import 'package:linkkeys_local_rp/src/ossl/ossl_crypto.dart' as ossl;
import 'package:test/test.dart';

Map<String, dynamic> _load() {
  final f = File(
    '../../../crates/liblinkkeys/tests/data/pq_known_answers.json',
  );
  return jsonDecode(f.readAsStringSync()) as Map<String, dynamic>;
}

List<int> _h(String s) => Hex.decode(s.toLowerCase());

void main() {
  final d = _load();

  test('ML-DSA-65 keygen (ACVP)', () {
    final cases = (d['ml_dsa_65_keygen'] as Map)['cases'] as List;
    expect(cases, isNotEmpty);
    for (final c in cases.cast<Map<String, dynamic>>()) {
      expect(
        ossl.mlDsa65PublicKey(_h(c['seed'] as String)),
        equals(_h(c['pk'] as String)),
        reason: 'tcId ${c['tcId']}',
      );
    }
  });

  test('ML-DSA-65 sigVer (ACVP)', () {
    final cases = (d['ml_dsa_65_sigver'] as Map)['cases'] as List;
    expect(cases, isNotEmpty);
    for (final c in cases.cast<Map<String, dynamic>>()) {
      expect(
        ossl.mlDsa65Verify(
          _h(c['pk'] as String),
          _h(c['message'] as String),
          _h(c['signature'] as String),
          context: _h(c['context'] as String),
        ),
        c['testPassed'] as bool,
        reason: 'tcId ${c['tcId']}: ${c['reason']}',
      );
    }
  });

  test('ML-DSA-65 sign/verify round trip, hedged and deterministic', () {
    final seed = List<int>.filled(32, 7);
    final pk = ossl.mlDsa65PublicKey(seed);
    final msg = utf8.encode('message');
    final s1 = ossl.mlDsa65Sign(seed, msg);
    final s2 = ossl.mlDsa65Sign(seed, msg);
    expect(s1.length, ossl.mlDsa65SignatureLen);
    expect(s1, isNot(equals(s2)), reason: 'hedged signatures differ');
    expect(ossl.mlDsa65Verify(pk, msg, s1), isTrue);
    expect(ossl.mlDsa65Verify(pk, utf8.encode('other'), s1), isFalse);
    final d1 = ossl.mlDsa65Sign(seed, msg, deterministic: true);
    final d2 = ossl.mlDsa65Sign(seed, msg, deterministic: true);
    expect(d1, equals(d2));
    expect(ossl.mlDsa65Verify(pk, msg, d1), isTrue);
  });

  test('X-Wing draft vectors', () {
    final cases = (d['x_wing'] as Map)['cases'] as List;
    expect(cases, isNotEmpty);
    for (final c in cases.cast<Map<String, dynamic>>()) {
      final seed = _h(c['seed'] as String);
      final pk = _h(c['pk'] as String);
      expect(xWingPublicKey(seed), equals(pk));
      final (ct, ss) = xWingEncapsulate(pk, _h(c['eseed'] as String));
      expect(ct, equals(_h(c['ct'] as String)));
      expect(ss, equals(_h(c['ss'] as String)));
      final (ss2, pk2) = xWingDecapsulate(seed, ct);
      expect(ss2, equals(ss));
      expect(pk2, equals(pk));
    }
  });

  test('X-Wing rejects an all-zero X25519 ciphertext part', () {
    final c = ((d['x_wing'] as Map)['cases'] as List).first as Map;
    final ct = _h(c['ct'] as String).toList();
    for (var i = ct.length - 32; i < ct.length; i++) {
      ct[i] = 0;
    }
    expect(
      () => xWingDecapsulate(_h(c['seed'] as String), ct),
      throwsA(isA<ossl.OsslError>()),
    );
  });

  test('AEAD and HKDF round trip', () {
    final key = List<int>.filled(32, 1);
    final nonce = List<int>.filled(12, 2);
    for (final name in ['AES-256-GCM', 'ChaCha20-Poly1305']) {
      final ct = ossl.aeadSeal(name, key, nonce, [9, 9], [1, 2, 3]);
      expect(ct.length, 3 + 16);
      expect(ossl.aeadOpen(name, key, nonce, [9, 9], ct), equals([1, 2, 3]));
      expect(
        () => ossl.aeadOpen(name, key, nonce, [9, 8], ct),
        throwsA(isA<ossl.OsslError>()),
      );
    }
    // RFC 5869 test case 3 (no salt, no info).
    final okm = ossl.hkdfSha256(List<int>.filled(22, 0x0b), const [], 42);
    expect(
      Hex.encode(okm),
      '8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d9d201395faa4b61a96c8',
    );
  });
}
