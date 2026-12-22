// Synchronous crypto primitives on OpenSSL 3.5+ libcrypto (see native.dart).
//
// Every function copies its inputs into native memory, calls OpenSSL, copies
// the result back into a Dart [Uint8List], and frees the native memory and
// the OpenSSL objects before it returns. A failure throws [OsslError]; the
// caller maps it to its own error type. No key object outlives one call.
library;

import 'dart:ffi';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import 'native.dart';

/// An OpenSSL call failed.
class OsslError implements Exception {
  final String message;
  const OsslError(this.message);
  @override
  String toString() => 'OsslError: $message';
}

const int _paramInteger = 1;
const int _paramUtf8String = 4;
const int _paramOctetString = 5;

// OSSL_KEYMGMT_SELECT_*: private 0x01, public 0x02, all parameters 0x84.
const int _selectKeypair = 0x87;
const int _selectPublicKey = 0x86;

/// ML-DSA-65 sizes (FIPS 204).
const int mlDsa65PublicKeyLen = 1952;
const int mlDsa65SignatureLen = 3309;

/// ML-KEM-768 sizes (FIPS 203).
const int mlKem768PublicKeyLen = 1184;
const int mlKem768CiphertextLen = 1088;

OpenSsl get _o => OpenSsl.instance;

/// One OSSL_PARAM entry, before it is copied into native memory.
class _P {
  final String key;
  final int type;
  final List<int>? bytes;
  final String? text;
  final int? integer;
  const _P.octets(this.key, List<int> this.bytes)
    : type = _paramOctetString,
      text = null,
      integer = null;
  const _P.utf8(this.key, String this.text)
    : type = _paramUtf8String,
      bytes = null,
      integer = null;
  const _P.int32(this.key, int this.integer)
    : type = _paramInteger,
      bytes = null,
      text = null;
}

Pointer<Uint8> _bytes(Arena a, List<int> data) {
  final p = a<Uint8>(data.isEmpty ? 1 : data.length);
  p.asTypedList(data.isEmpty ? 1 : data.length).setAll(0, data);
  return p;
}

Pointer<Char> _cstr(Arena a, String s) => s.toNativeUtf8(allocator: a).cast();

Pointer<OsslParam> _params(Arena a, List<_P> ps) {
  final arr = a<OsslParam>(ps.length + 1);
  for (var i = 0; i < ps.length; i++) {
    final p = ps[i];
    final e = arr[i];
    e.key = _cstr(a, p.key);
    e.dataType = p.type;
    e.returnSize = -1; // OSSL_PARAM_UNMODIFIED
    switch (p.type) {
      case _paramOctetString:
        e.data = _bytes(a, p.bytes!).cast();
        e.dataSize = p.bytes!.length;
      case _paramUtf8String:
        final s = p.text!.toNativeUtf8(allocator: a);
        e.data = s.cast();
        e.dataSize = s.length;
      default:
        final v = a<Int32>();
        v.value = p.integer!;
        e.data = v.cast();
        e.dataSize = 4;
    }
  }
  arr[ps.length].key = nullptr;
  return arr;
}

Uint8List _copy(Pointer<Uint8> p, int len) =>
    Uint8List.fromList(p.asTypedList(len));

void _check(bool ok, String what) {
  if (!ok) {
    _o.errClearError();
    throw OsslError(what);
  }
}

/// A key from OSSL_PARAMs. The caller frees it with `EVP_PKEY_free`.
Pointer<Void> _keyFromData(
  Arena a,
  String alg,
  int selection,
  List<_P> params,
) {
  final ctx = _o.pkeyCtxNewFromName(nullptr, _cstr(a, alg), nullptr);
  _check(ctx != nullptr, '$alg: no key manager');
  try {
    _check(_o.pkeyFromdataInit(ctx) == 1, '$alg: fromdata init');
    final out = a<Pointer<Void>>();
    out.value = nullptr;
    _check(
      _o.pkeyFromdata(ctx, out, selection, _params(a, params)) == 1 &&
          out.value != nullptr,
      '$alg: key import refused',
    );
    return out.value;
  } finally {
    _o.pkeyCtxFree(ctx);
  }
}

Uint8List _octetParam(Arena a, Pointer<Void> pkey, String name, int maxLen) {
  final buf = a<Uint8>(maxLen);
  final len = a<Size>();
  _check(
    _o.pkeyGetOctetStringParam(pkey, _cstr(a, name), buf, maxLen, len) == 1,
    'read key parameter $name',
  );
  return _copy(buf, len.value);
}

T _withKey<T>(Pointer<Void> pkey, T Function(Pointer<Void>) f) {
  try {
    return f(pkey);
  } finally {
    _o.pkeyFree(pkey);
  }
}

// ---------------------------------------------------------------------
// Signatures: ML-DSA-65 and Ed25519 (one-shot EVP_DigestSign, no digest)
// ---------------------------------------------------------------------

Uint8List _sign(
  Arena a,
  Pointer<Void> pkey,
  List<int> message,
  List<_P> params,
  String what,
) {
  final md = _o.mdCtxNew();
  _check(md != nullptr, '$what: context');
  try {
    _check(
      _o.digestSignInitEx(
            md,
            nullptr,
            nullptr,
            nullptr,
            nullptr,
            pkey,
            params.isEmpty ? nullptr : _params(a, params),
          ) ==
          1,
      '$what: sign init',
    );
    final msg = _bytes(a, message);
    final len = a<Size>();
    _check(
      _o.digestSign(md, nullptr, len, msg, message.length) == 1,
      '$what: signature length',
    );
    final sig = a<Uint8>(len.value);
    _check(
      _o.digestSign(md, sig, len, msg, message.length) == 1,
      '$what: sign',
    );
    return _copy(sig, len.value);
  } finally {
    _o.mdCtxFree(md);
  }
}

bool _verify(
  Arena a,
  Pointer<Void> pkey,
  List<int> message,
  List<int> signature, [
  List<_P> params = const [],
]) {
  final md = _o.mdCtxNew();
  if (md == nullptr) return false;
  try {
    if (_o.digestVerifyInitEx(
          md,
          nullptr,
          nullptr,
          nullptr,
          nullptr,
          pkey,
          params.isEmpty ? nullptr : _params(a, params),
        ) !=
        1) {
      return false;
    }
    final ok =
        _o.digestVerify(
          md,
          _bytes(a, signature),
          signature.length,
          _bytes(a, message),
          message.length,
        ) ==
        1;
    return ok;
  } finally {
    _o.mdCtxFree(md);
    _o.errClearError();
  }
}

/// The ML-DSA-65 public key of a 32-byte seed (xi).
Uint8List mlDsa65PublicKey(List<int> seed) => using(
  (a) => _withKey(
    _keyFromData(a, 'ML-DSA-65', _selectKeypair, [_P.octets('seed', seed)]),
    (k) => _octetParam(a, k, 'pub', mlDsa65PublicKeyLen),
  ),
);

/// Sign with ML-DSA-65 (pure, empty context). Hedged (randomized) unless
/// [deterministic] is true; the deterministic variant exists for tests that
/// compare against the conformance vectors.
Uint8List mlDsa65Sign(
  List<int> seed,
  List<int> message, {
  bool deterministic = false,
}) => using(
  (a) => _withKey(
    _keyFromData(a, 'ML-DSA-65', _selectKeypair, [_P.octets('seed', seed)]),
    (k) => _sign(a, k, message, [
      if (deterministic) const _P.int32('deterministic', 1),
    ], 'ML-DSA-65'),
  ),
);

/// Verify an ML-DSA-65 signature (pure). The protocol always uses the empty
/// context; [context] exists only for the ACVP known-answer tests. Returns
/// false for every failure, including a malformed key or signature.
bool mlDsa65Verify(
  List<int> publicKey,
  List<int> message,
  List<int> signature, {
  List<int> context = const [],
}) {
  if (publicKey.length != mlDsa65PublicKeyLen ||
      signature.length != mlDsa65SignatureLen) {
    return false;
  }
  return using((a) {
    final Pointer<Void> k;
    try {
      k = _keyFromData(a, 'ML-DSA-65', _selectPublicKey, [
        _P.octets('pub', publicKey),
      ]);
    } on OsslError {
      return false;
    }
    return _withKey(
      k,
      (k) => _verify(a, k, message, signature, [
        if (context.isNotEmpty) _P.octets('context-string', context),
      ]),
    );
  });
}

/// The Ed25519 public key of a 32-byte seed.
Uint8List ed25519PublicKey(List<int> seed) => using((a) {
  final k = _o.pkeyNewRawPrivateKeyEx(
    nullptr,
    _cstr(a, 'ED25519'),
    nullptr,
    _bytes(a, seed),
    seed.length,
  );
  _check(k != nullptr, 'Ed25519 key import');
  return _withKey(k, (k) => _rawPublic(a, k, 32));
});

/// Ed25519 signature (deterministic by definition).
Uint8List ed25519Sign(List<int> seed, List<int> message) => using((a) {
  final k = _o.pkeyNewRawPrivateKeyEx(
    nullptr,
    _cstr(a, 'ED25519'),
    nullptr,
    _bytes(a, seed),
    seed.length,
  );
  _check(k != nullptr, 'Ed25519 key import');
  return _withKey(k, (k) => _sign(a, k, message, const [], 'Ed25519'));
});

/// Verify an Ed25519 signature. Returns false for every failure.
bool ed25519Verify(
  List<int> publicKey,
  List<int> message,
  List<int> signature,
) {
  if (publicKey.length != 32 || signature.length != 64) return false;
  return using((a) {
    final k = _o.pkeyNewRawPublicKeyEx(
      nullptr,
      _cstr(a, 'ED25519'),
      nullptr,
      _bytes(a, publicKey),
      publicKey.length,
    );
    if (k == nullptr) {
      _o.errClearError();
      return false;
    }
    return _withKey(k, (k) => _verify(a, k, message, signature));
  });
}

Uint8List _rawPublic(Arena a, Pointer<Void> k, int len) {
  final buf = a<Uint8>(len);
  final l = a<Size>();
  l.value = len;
  _check(_o.pkeyGetRawPublicKey(k, buf, l) == 1, 'read raw public key');
  return _copy(buf, l.value);
}

// ---------------------------------------------------------------------
// ML-KEM-768 and X25519 (the parts of X-Wing)
// ---------------------------------------------------------------------

/// The ML-KEM-768 encapsulation key of a 64-byte seed (d || z).
Uint8List mlKem768PublicKey(List<int> seed64) => using(
  (a) => _withKey(
    _keyFromData(a, 'ML-KEM-768', _selectKeypair, [_P.octets('seed', seed64)]),
    (k) => _octetParam(a, k, 'pub', mlKem768PublicKeyLen),
  ),
);

/// ML-KEM-768 encapsulation. [m] is the 32-byte message randomness; it is
/// fixed only in tests (OpenSSL draws it when [m] is null). Returns
/// (ciphertext 1088 B, shared secret 32 B).
(Uint8List, Uint8List) mlKem768Encapsulate(
  List<int> publicKey, {
  List<int>? m,
}) => using((a) {
  final k = _keyFromData(a, 'ML-KEM-768', _selectPublicKey, [
    _P.octets('pub', publicKey),
  ]);
  return _withKey(k, (k) {
    final ctx = _o.pkeyCtxNewFromPkey(nullptr, k, nullptr);
    _check(ctx != nullptr, 'ML-KEM context');
    try {
      _check(
        _o.pkeyEncapsulateInit(
              ctx,
              m == null ? nullptr : _params(a, [_P.octets('ikme', m)]),
            ) ==
            1,
        'ML-KEM encapsulate init',
      );
      final ct = a<Uint8>(mlKem768CiphertextLen);
      final ctLen = a<Size>()..value = mlKem768CiphertextLen;
      final ss = a<Uint8>(32);
      final ssLen = a<Size>()..value = 32;
      _check(
        _o.pkeyEncapsulate(ctx, ct, ctLen, ss, ssLen) == 1,
        'ML-KEM encapsulate',
      );
      return (_copy(ct, ctLen.value), _copy(ss, ssLen.value));
    } finally {
      _o.pkeyCtxFree(ctx);
    }
  });
});

/// ML-KEM-768 decapsulation with the 64-byte seed. A wrong ciphertext gives
/// the implicit-rejection secret, not an error.
Uint8List mlKem768Decapsulate(List<int> seed64, List<int> ciphertext) =>
    using((a) {
      if (ciphertext.length != mlKem768CiphertextLen) {
        throw const OsslError('ML-KEM ciphertext length');
      }
      final k = _keyFromData(a, 'ML-KEM-768', _selectKeypair, [
        _P.octets('seed', seed64),
      ]);
      return _withKey(k, (k) {
        final ctx = _o.pkeyCtxNewFromPkey(nullptr, k, nullptr);
        _check(ctx != nullptr, 'ML-KEM context');
        try {
          _check(
            _o.pkeyDecapsulateInit(ctx, nullptr) == 1,
            'ML-KEM decapsulate init',
          );
          final ss = a<Uint8>(32);
          final ssLen = a<Size>()..value = 32;
          _check(
            _o.pkeyDecapsulate(
                  ctx,
                  ss,
                  ssLen,
                  _bytes(a, ciphertext),
                  ciphertext.length,
                ) ==
                1,
            'ML-KEM decapsulate',
          );
          return _copy(ss, ssLen.value);
        } finally {
          _o.pkeyCtxFree(ctx);
        }
      });
    });

/// The X25519 public key of a 32-byte private scalar.
Uint8List x25519PublicKey(List<int> privateKey) => using((a) {
  final k = _o.pkeyNewRawPrivateKeyEx(
    nullptr,
    _cstr(a, 'X25519'),
    nullptr,
    _bytes(a, privateKey),
    privateKey.length,
  );
  _check(k != nullptr, 'X25519 key import');
  return _withKey(k, (k) => _rawPublic(a, k, 32));
});

/// X25519 Diffie-Hellman. Throws [OsslError] for an all-zero
/// (non-contributory) result: OpenSSL refuses it, and this function also
/// checks the bytes.
Uint8List x25519(List<int> privateKey, List<int> peerPublic) => using((a) {
  final k = _o.pkeyNewRawPrivateKeyEx(
    nullptr,
    _cstr(a, 'X25519'),
    nullptr,
    _bytes(a, privateKey),
    privateKey.length,
  );
  _check(k != nullptr, 'X25519 key import');
  return _withKey(k, (k) {
    final peer = _o.pkeyNewRawPublicKeyEx(
      nullptr,
      _cstr(a, 'X25519'),
      nullptr,
      _bytes(a, peerPublic),
      peerPublic.length,
    );
    _check(peer != nullptr, 'X25519 peer key import');
    return _withKey(peer, (peer) {
      final ctx = _o.pkeyCtxNewFromPkey(nullptr, k, nullptr);
      _check(ctx != nullptr, 'X25519 context');
      try {
        _check(_o.pkeyDeriveInit(ctx) == 1, 'X25519 derive init');
        _check(_o.pkeyDeriveSetPeer(ctx, peer) == 1, 'X25519 peer');
        final out = a<Uint8>(32);
        final len = a<Size>()..value = 32;
        _check(
          _o.pkeyDerive(ctx, out, len) == 1 && len.value == 32,
          'X25519 derive (non-contributory key?)',
        );
        final secret = _copy(out, 32);
        if (secret.every((b) => b == 0)) {
          throw const OsslError('non-contributory X25519 key');
        }
        return secret;
      } finally {
        _o.pkeyCtxFree(ctx);
      }
    });
  });
});

// ---------------------------------------------------------------------
// Hashes and HKDF
// ---------------------------------------------------------------------

Uint8List _digest(
  String name,
  List<int> data,
  int outLen, {
  bool xof = false,
}) => using((a) {
  final md = _o.mdFetch(nullptr, _cstr(a, name), nullptr);
  _check(md != nullptr, '$name: not available');
  final ctx = _o.mdCtxNew();
  try {
    _check(_o.digestInitEx(ctx, md, nullptr) == 1, '$name init');
    _check(
      _o.digestUpdate(ctx, _bytes(a, data), data.length) == 1,
      '$name update',
    );
    final out = a<Uint8>(outLen);
    if (xof) {
      _check(_o.digestFinalXof(ctx, out, outLen) == 1, '$name final');
    } else {
      final len = a<UnsignedInt>();
      _check(
        _o.digestFinalEx(ctx, out, len) == 1 && len.value == outLen,
        '$name final',
      );
    }
    return _copy(out, outLen);
  } finally {
    _o.mdCtxFree(ctx);
    _o.mdFree(md);
  }
});

Uint8List sha256(List<int> data) => _digest('SHA2-256', data, 32);
Uint8List sha3_256(List<int> data) => _digest('SHA3-256', data, 32);
Uint8List shake256(List<int> data, int outLen) =>
    _digest('SHAKE-256', data, outLen, xof: true);

/// HKDF-SHA256 with no salt (RFC 5869: a HashLen string of zeros).
Uint8List hkdfSha256(List<int> ikm, List<int> info, int length) => using((a) {
  final kdf = _o.kdfFetch(nullptr, _cstr(a, 'HKDF'), nullptr);
  _check(kdf != nullptr, 'HKDF: not available');
  final ctx = _o.kdfCtxNew(kdf);
  try {
    _check(ctx != nullptr, 'HKDF context');
    final out = a<Uint8>(length);
    _check(
      _o.kdfDerive(
            ctx,
            out,
            length,
            _params(a, [
              const _P.utf8('digest', 'SHA256'),
              _P.octets('key', ikm),
              _P.octets('info', info),
            ]),
          ) ==
          1,
      'HKDF derive',
    );
    return _copy(out, length);
  } finally {
    if (ctx != nullptr) _o.kdfCtxFree(ctx);
    _o.kdfFree(kdf);
  }
});

// ---------------------------------------------------------------------
// AEAD (AES-256-GCM, ChaCha20-Poly1305); output is ciphertext || 16-byte tag
// ---------------------------------------------------------------------

const int aeadTagLen = 16;

Uint8List _aead(
  String cipherName,
  bool encrypt,
  List<int> key,
  List<int> nonce,
  List<int> aad,
  List<int> input,
) => using((a) {
  final cipher = _o.cipherFetch(nullptr, _cstr(a, cipherName), nullptr);
  _check(cipher != nullptr, '$cipherName: not available');
  final ctx = _o.cipherCtxNew();
  try {
    _check(ctx != nullptr, '$cipherName context');
    var body = input;
    List<int>? tag;
    if (!encrypt) {
      if (input.length < aeadTagLen) {
        throw const OsslError('ciphertext shorter than the AEAD tag');
      }
      body = input.sublist(0, input.length - aeadTagLen);
      tag = input.sublist(input.length - aeadTagLen);
    }
    _check(
      _o.cipherInitEx2(
            ctx,
            cipher,
            _bytes(a, key),
            _bytes(a, nonce),
            encrypt ? 1 : 0,
            nullptr,
          ) ==
          1,
      '$cipherName init',
    );
    final outl = a<Int>();
    if (aad.isNotEmpty) {
      _check(
        _o.cipherUpdate(ctx, nullptr, outl, _bytes(a, aad), aad.length) == 1,
        '$cipherName AAD',
      );
    }
    final out = a<Uint8>(body.length + 32);
    var total = 0;
    if (body.isNotEmpty) {
      _check(
        _o.cipherUpdate(ctx, out, outl, _bytes(a, body), body.length) == 1,
        '$cipherName update',
      );
      total = outl.value;
    }
    if (tag != null) {
      _check(
        _o.cipherCtxSetParams(ctx, _params(a, [_P.octets('tag', tag)])) == 1,
        '$cipherName set tag',
      );
    }
    _check(
      _o.cipherFinalEx(ctx, out + total, outl) == 1,
      '$cipherName: authentication failed',
    );
    total += outl.value;
    final result = _copy(out, total);
    if (!encrypt) return result;
    final tagBuf = List<int>.filled(aeadTagLen, 0);
    final tp = _params(a, [_P.octets('tag', tagBuf)]);
    _check(_o.cipherCtxGetParams(ctx, tp) == 1, '$cipherName get tag');
    final tagOut = _copy(tp[0].data.cast<Uint8>(), aeadTagLen);
    return Uint8List.fromList([...result, ...tagOut]);
  } finally {
    if (ctx != nullptr) _o.cipherCtxFree(ctx);
    _o.cipherFree(cipher);
  }
});

Uint8List aeadSeal(
  String cipherName,
  List<int> key,
  List<int> nonce,
  List<int> aad,
  List<int> plaintext,
) => _aead(cipherName, true, key, nonce, aad, plaintext);

Uint8List aeadOpen(
  String cipherName,
  List<int> key,
  List<int> nonce,
  List<int> aad,
  List<int> ciphertextWithTag,
) => _aead(cipherName, false, key, nonce, aad, ciphertextWithTag);
