// The crypto primitives this SDK needs, on the system OpenSSL 3.5+ through
// dart:ffi (`../ossl/`):
//
//   * ML-DSA-65 (FIPS 204, pure, empty context) for every signature. A
//     private key is the 32-byte seed (xi). Signing is hedged (randomized);
//     the deterministic variant is for tests only.
//   * X-Wing (ML-KEM-768 + X25519) for every encryption (`x_wing.dart`). A
//     private key is the 32-byte seed.
//   * Ed25519 verification, only for domain signatures before the classical
//     sunset ([classicalSunsetUnix]), as liblinkkeys `resolve_and_verify`
//     does. A domain that has not edited its DNS yet still signs with
//     Ed25519 until then.
//   * AES-256-GCM / ChaCha20-Poly1305, HKDF-SHA256, SHA-256.
//
// The OpenSSL calls are synchronous. The methods keep their `Future` return
// types so that callers do not change when a primitive moves.
library;

import 'dart:math';
import 'dart:typed_data';

import '../errors.dart';
import '../ossl/ossl_crypto.dart' as ossl;
import '../wire/types.dart';
import 'aead_suite.dart';
import 'hex.dart';
import 'x_wing.dart' as xw;

/// A signing key pair: public key and 32-byte private seed.
class SigningKeyPair {
  final KeyAlgorithm algorithm;
  final Uint8List publicKey;
  final Uint8List privateKeySeed;
  const SigningKeyPair(this.algorithm, this.publicKey, this.privateKeySeed);
}

/// A KEM key pair: public key and 32-byte private seed.
class KemKeyPair {
  final KeyAlgorithm algorithm;
  final Uint8List publicKey;
  final Uint8List privateKey;
  const KemKeyPair(this.algorithm, this.publicKey, this.privateKey);
}

/// Ed25519 verification stops at this instant (2027-01-21T00:00:00Z),
/// liblinkkeys `CLASSICAL_SUNSET_UNIX`.
const int classicalSunsetUnix = 1800489600;

/// Whether a classical (Ed25519) signature is still accepted at [now].
bool classicalAcceptedAt(DateTime now) =>
    now.toUtc().millisecondsSinceEpoch ~/ 1000 < classicalSunsetUnix;

/// The X-Wing sizes.
const int xWingPublicKeyLen = xw.xWingPublicKeyLen;
const int xWingCiphertextLen = xw.xWingCiphertextLen;

/// The ML-DSA-65 sizes.
const int mlDsa65PublicKeyLen = ossl.mlDsa65PublicKeyLen;
const int mlDsa65SignatureLen = ossl.mlDsa65SignatureLen;

/// The public-key length of [algorithm].
int publicKeyLen(KeyAlgorithm algorithm) => switch (algorithm) {
  KeyAlgorithm.ed25519 || KeyAlgorithm.x25519 => 32,
  KeyAlgorithm.mlDsa65 => mlDsa65PublicKeyLen,
  KeyAlgorithm.xWing => xWingPublicKeyLen,
};

T _wrap<T>(String what, T Function() f) {
  try {
    return f();
  } on ossl.OsslError catch (e) {
    throw CryptoException('$what failed', cause: e);
  }
}

class Crypto {
  Crypto._();

  static final Random _random = Random.secure();

  // -----------------------------------------------------------------
  // Fingerprint / hashing / randomness
  // -----------------------------------------------------------------

  /// `sha256(public_key_bytes)`, lowercase hex: the LinkKeys fingerprint.
  static Future<String> fingerprint(List<int> publicKeyBytes) async =>
      Hex.encode(ossl.sha256(publicKeyBytes));

  /// Raw `sha256(data)` digest (32 bytes).
  static Future<Uint8List> sha256(List<int> data) async => ossl.sha256(data);

  /// CSPRNG bytes (`Random.secure()`).
  static Uint8List randomBytes(int length) {
    final out = Uint8List(length);
    for (var i = 0; i < length; i++) {
      out[i] = _random.nextInt(256);
    }
    return out;
  }

  static void _requireLen(List<int> b, int len, String what) {
    if (b.length != len) {
      throw CryptoException('$what must be $len bytes, got ${b.length}');
    }
  }

  // -----------------------------------------------------------------
  // ML-DSA-65
  // -----------------------------------------------------------------

  /// A fresh ML-DSA-65 key pair.
  static Future<SigningKeyPair> generateMlDsa65KeyPair() =>
      mlDsa65KeyPairFromSeed(randomBytes(32));

  /// The ML-DSA-65 key pair of a 32-byte seed. Deterministic.
  static Future<SigningKeyPair> mlDsa65KeyPairFromSeed(List<int> seed) async {
    _requireLen(seed, 32, 'ML-DSA-65 seed');
    final pub = _wrap(
      'ML-DSA-65 key derivation',
      () => ossl.mlDsa65PublicKey(seed),
    );
    return SigningKeyPair(KeyAlgorithm.mlDsa65, pub, Uint8List.fromList(seed));
  }

  /// Sign with ML-DSA-65 in hedged mode. [deterministic] selects the FIPS
  /// 204 deterministic variant; only tests that compare with the
  /// conformance vectors use it.
  static Future<Uint8List> signMlDsa65(
    List<int> message,
    List<int> seed, {
    bool deterministic = false,
  }) async {
    _requireLen(seed, 32, 'ML-DSA-65 seed');
    return _wrap(
      'ML-DSA-65 signing',
      () => ossl.mlDsa65Sign(seed, message, deterministic: deterministic),
    );
  }

  /// Verify an ML-DSA-65 signature. Returns false for every failure.
  static Future<bool> verifyMlDsa65(
    List<int> message,
    List<int> signature,
    List<int> publicKey,
  ) async => ossl.mlDsa65Verify(publicKey, message, signature);

  // -----------------------------------------------------------------
  // Ed25519 (classical; verification only before the sunset)
  // -----------------------------------------------------------------

  /// Verify an Ed25519 signature. Returns false for every failure. Callers
  /// go through [verifyWithAlgorithm], which applies the sunset.
  static Future<bool> verifyEd25519(
    List<int> message,
    List<int> signature,
    List<int> publicKey,
  ) async => ossl.ed25519Verify(publicKey, message, signature);

  /// Ed25519 signing. Only test fixtures call it (a fake IDP that has not
  /// migrated yet); this SDK never makes an Ed25519 signature itself.
  static Future<Uint8List> signEd25519ForTesting(
    List<int> message,
    List<int> seed,
  ) async {
    _requireLen(seed, 32, 'Ed25519 seed');
    return _wrap('Ed25519 signing', () => ossl.ed25519Sign(seed, message));
  }

  /// The Ed25519 public key of a seed. Test fixtures only.
  static Uint8List ed25519PublicKeyForTesting(List<int> seed) =>
      _wrap('Ed25519 key derivation', () => ossl.ed25519PublicKey(seed));

  // -----------------------------------------------------------------
  // Algorithm dispatch (liblinkkeys `resolve_and_verify`)
  // -----------------------------------------------------------------

  /// Whether [algorithm] may verify a signature at [now]: ML-DSA-65 always,
  /// Ed25519 only before [classicalSunsetUnix], others never.
  static bool signingAlgorithmAccepted(
    KeyAlgorithm algorithm, {
    DateTime? now,
  }) {
    return switch (algorithm) {
      KeyAlgorithm.mlDsa65 => true,
      KeyAlgorithm.ed25519 => classicalAcceptedAt(
        now ?? DateTime.now().toUtc(),
      ),
      _ => false,
    };
  }

  /// Verify a signature made with [algorithm]. Throws [CryptoException]
  /// when the algorithm cannot sign or the classical sunset has passed;
  /// returns false when the signature does not verify.
  static Future<bool> verifyWithAlgorithm(
    KeyAlgorithm algorithm,
    List<int> message,
    List<int> signature,
    List<int> publicKey, {
    DateTime? now,
  }) async {
    if (!signingAlgorithmAccepted(algorithm, now: now)) {
      throw UnsupportedAlgorithmException(algorithm.label);
    }
    return switch (algorithm) {
      KeyAlgorithm.mlDsa65 => verifyMlDsa65(message, signature, publicKey),
      _ => verifyEd25519(message, signature, publicKey),
    };
  }

  // -----------------------------------------------------------------
  // X-Wing KEM
  // -----------------------------------------------------------------

  /// A fresh X-Wing key pair, separate from every signing key.
  static Future<KemKeyPair> generateXWingKeyPair() =>
      xWingKeyPairFromSeed(randomBytes(32));

  /// The X-Wing key pair of a 32-byte seed. Deterministic.
  static Future<KemKeyPair> xWingKeyPairFromSeed(List<int> seed) async {
    _requireLen(seed, 32, 'X-Wing seed');
    final pub = _wrap('X-Wing key derivation', () => xw.xWingPublicKey(seed));
    return KemKeyPair(KeyAlgorithm.xWing, pub, Uint8List.fromList(seed));
  }

  /// Encapsulate to [publicKey]. [randomness] (64 bytes) is fixed only in
  /// tests. Returns (kem ciphertext, shared secret).
  static Future<(Uint8List, Uint8List)> xWingEncapsulate(
    List<int> publicKey, {
    List<int>? randomness,
  }) async {
    final eseed = randomness ?? randomBytes(64);
    return _wrap(
      'X-Wing encapsulation',
      () => xw.xWingEncapsulate(publicKey, eseed),
    );
  }

  /// Decapsulate with the 32-byte seed. Returns (shared secret, own public
  /// key). Throws [CryptoException] for a wrong ciphertext length or a
  /// non-contributory X25519 part.
  static Future<(Uint8List, Uint8List)> xWingDecapsulate(
    List<int> privateKey,
    List<int> kemCiphertext,
  ) async => _wrap(
    'X-Wing decapsulation',
    () => xw.xWingDecapsulate(privateKey, kemCiphertext),
  );

  // -----------------------------------------------------------------
  // HKDF-SHA256 / AEAD
  // -----------------------------------------------------------------

  /// `HKDF-SHA256(salt=none, ikm).expand(info, length)`.
  static Future<Uint8List> hkdfSha256(
    List<int> ikm,
    List<int> info,
    int length,
  ) async => _wrap('HKDF', () => ossl.hkdfSha256(ikm, info, length));

  static String _cipherName(AeadSuite suite) => switch (suite) {
    AeadSuite.aes256Gcm => 'AES-256-GCM',
    AeadSuite.chacha20Poly1305 => 'ChaCha20-Poly1305',
  };

  /// Encrypt under `suite`. Output is `ciphertext || 16-byte tag`.
  static Future<Uint8List> aeadEncrypt(
    AeadSuite suite,
    List<int> key,
    List<int> nonce,
    List<int> aad,
    List<int> plaintext,
  ) async {
    _requireLen(key, 32, 'AEAD key');
    _requireLen(nonce, 12, 'AEAD nonce');
    return _wrap(
      'AEAD encryption',
      () => ossl.aeadSeal(_cipherName(suite), key, nonce, aad, plaintext),
    );
  }

  /// Decrypt `ciphertext || tag` under `suite`. Throws [CryptoException] on
  /// any authentication failure; never returns unauthenticated plaintext.
  static Future<Uint8List> aeadDecrypt(
    AeadSuite suite,
    List<int> key,
    List<int> nonce,
    List<int> aad,
    List<int> ciphertextWithTag,
  ) async {
    _requireLen(key, 32, 'AEAD key');
    _requireLen(nonce, 12, 'AEAD nonce');
    return _wrap(
      'AEAD decryption (tampering, wrong key, or wrong AAD)',
      () =>
          ossl.aeadOpen(_cipherName(suite), key, nonce, aad, ciphertextWithTag),
    );
  }

  /// Constant-time byte-array equality (no early return on a byte
  /// mismatch). Nonce/state checks use it.
  static bool constantTimeEquals(List<int> a, List<int> b) {
    if (a.length != b.length) return false;
    var diff = 0;
    for (var i = 0; i < a.length; i++) {
      diff |= a[i] ^ b[i];
    }
    return diff == 0;
  }
}

/// A signature algorithm that is not accepted (not a signing algorithm, or
/// Ed25519 after the classical sunset).
class UnsupportedAlgorithmException extends CryptoException {
  final String algorithm;
  UnsupportedAlgorithmException(this.algorithm)
    : super('signature algorithm $algorithm is not accepted');
}
