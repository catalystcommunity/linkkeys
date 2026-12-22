// X-Wing hybrid KEM (draft-connolly-cfrg-xwing-kem-06; byte-identical to
// -11), built from ML-KEM-768, X25519 and SHA3-256/SHAKE256 in OpenSSL.
//
// OpenSSL has no X-Wing, so this file composes it exactly as the draft
// specifies. The X-Wing vectors in
// crates/liblinkkeys/tests/data/pq_known_answers.json prove it
// (test/crypto/x_wing_test.dart).
//
//   expand(seed)  = SHAKE256(seed, 96) = d(32) || z(32) || sk_X(32)
//   pk            = ML-KEM-768.pk(d, z) (1184) || X25519(sk_X, G) (32)
//   encaps(eseed) : m = eseed[0:32], ek_X = eseed[32:64]
//                   (ct_M, ss_M) = ML-KEM-768.Encaps(pk_M, m)
//                   ct_X = X25519(ek_X, G); ss_X = X25519(ek_X, pk_X)
//   ss            = SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel)
//   ct            = ct_M (1088) || ct_X (32)
//
// Decapsulation rejects an all-zero X25519 shared secret (a
// non-contributory X25519 part), like liblinkkeys
// (`DecapsulationKeyRejectNonContrib`).
library;

import 'dart:typed_data';

import '../ossl/ossl_crypto.dart' as ossl;

const int xWingSeedLen = 32;
const int xWingPublicKeyLen = 1216;
const int xWingCiphertextLen = 1120;
const int xWingEncapsulationSeedLen = 64;

/// The draft's `XWingLabel`: ASCII `\.//^\`.
final Uint8List _label = Uint8List.fromList([
  0x5c,
  0x2e,
  0x2f,
  0x2f,
  0x5e,
  0x5c,
]);

class _Expanded {
  final Uint8List mlKemSeed; // d || z
  final Uint8List x25519Private;
  _Expanded(this.mlKemSeed, this.x25519Private);
}

_Expanded _expand(List<int> seed) {
  if (seed.length != xWingSeedLen) {
    throw const ossl.OsslError('X-Wing seed must be 32 bytes');
  }
  final e = ossl.shake256(seed, 96);
  return _Expanded(
    Uint8List.sublistView(e, 0, 64),
    Uint8List.sublistView(e, 64, 96),
  );
}

Uint8List _combine(List<int> ssM, List<int> ssX, List<int> ctX, List<int> pkX) {
  return ossl.sha3_256([...ssM, ...ssX, ...ctX, ...pkX, ..._label]);
}

/// The 1216-byte X-Wing public key of a 32-byte seed.
Uint8List xWingPublicKey(List<int> seed) {
  final e = _expand(seed);
  final pkM = ossl.mlKem768PublicKey(e.mlKemSeed);
  final pkX = ossl.x25519PublicKey(e.x25519Private);
  return Uint8List.fromList([...pkM, ...pkX]);
}

/// Encapsulate to [publicKey] with 64 bytes of [eseed] (fresh randomness in
/// production, fixed in tests). Returns (ciphertext 1120 B, secret 32 B).
(Uint8List, Uint8List) xWingEncapsulate(List<int> publicKey, List<int> eseed) {
  if (publicKey.length != xWingPublicKeyLen) {
    throw const ossl.OsslError('X-Wing public key must be 1216 bytes');
  }
  if (eseed.length != xWingEncapsulationSeedLen) {
    throw const ossl.OsslError('X-Wing encapsulation seed must be 64 bytes');
  }
  final pkM = publicKey.sublist(0, ossl.mlKem768PublicKeyLen);
  final pkX = publicKey.sublist(ossl.mlKem768PublicKeyLen);
  final ekX = eseed.sublist(32, 64);
  final ctX = ossl.x25519PublicKey(ekX);
  final ssX = ossl.x25519(ekX, pkX);
  final (ctM, ssM) = ossl.mlKem768Encapsulate(pkM, m: eseed.sublist(0, 32));
  return (Uint8List.fromList([...ctM, ...ctX]), _combine(ssM, ssX, ctX, pkX));
}

/// Decapsulate [ciphertext] with the 32-byte [seed]. Returns
/// (shared secret, own public key). Throws for a wrong ciphertext length or
/// a non-contributory X25519 part. A wrong key gives a different secret
/// (ML-KEM implicit rejection), so the AEAD step fails after it.
(Uint8List, Uint8List) xWingDecapsulate(List<int> seed, List<int> ciphertext) {
  if (ciphertext.length != xWingCiphertextLen) {
    throw const ossl.OsslError('X-Wing ciphertext must be 1120 bytes');
  }
  final e = _expand(seed);
  final ctM = ciphertext.sublist(0, ossl.mlKem768CiphertextLen);
  final ctX = ciphertext.sublist(ossl.mlKem768CiphertextLen);
  final pkM = ossl.mlKem768PublicKey(e.mlKemSeed);
  final pkX = ossl.x25519PublicKey(e.x25519Private);
  final ssM = ossl.mlKem768Decapsulate(e.mlKemSeed, ctM);
  final ssX = ossl.x25519(e.x25519Private, ctX);
  return (_combine(ssM, ssX, ctX, pkX), Uint8List.fromList([...pkM, ...pkX]));
}
