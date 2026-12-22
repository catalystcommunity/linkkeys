// dart:ffi bindings to the system OpenSSL (3.5 or later): libcrypto for
// ML-DSA-65, ML-KEM-768, X25519, Ed25519, SHA-2/SHA-3, HKDF and the AEADs,
// and libssl for the TLS 1.3 client with its exporter.
//
// Why OpenSSL: Dart has no ML-DSA or ML-KEM, and `dart:io` `SecureSocket`
// has no TLS exporter API (docs/post-quantum-migration.md, D11). OpenSSL
// 3.5+ has all of these, it is on every supported host, and one native
// library replaces the former pure-Dart crypto package.
//
// Only the C functions this SDK calls are bound. Each binding is resolved
// once, on first use. [OpenSsl.instance] loads the libraries and checks the
// version; it throws [OpenSslUnavailable] when no usable OpenSSL is found.
library;

import 'dart:ffi';
import 'dart:io';

/// The lowest OpenSSL version that has ML-DSA, ML-KEM and X25519MLKEM768.
const int minOpenSslVersion = 0x30500000;

/// No usable OpenSSL 3.5+ on this host.
class OpenSslUnavailable implements Exception {
  final String message;
  const OpenSslUnavailable(this.message);
  @override
  String toString() => 'OpenSslUnavailable: $message';
}

/// `OSSL_PARAM` (openssl/core.h).
final class OsslParam extends Struct {
  external Pointer<Char> key;
  @UnsignedInt()
  external int dataType;
  external Pointer<Void> data;
  @Size()
  external int dataSize;
  @Size()
  external int returnSize;
}

typedef _VoidPtr = Pointer<Void>;

List<String> _candidates(String base) {
  if (Platform.isMacOS) {
    return [
      'lib$base.3.dylib',
      '/opt/homebrew/opt/openssl@3/lib/lib$base.3.dylib',
      '/usr/local/opt/openssl@3/lib/lib$base.3.dylib',
      'lib$base.dylib',
    ];
  }
  if (Platform.isWindows) {
    return ['lib$base-3-x64.dll', 'lib$base-3.dll'];
  }
  return ['lib$base.so.4', 'lib$base.so.3', 'lib$base.so'];
}

DynamicLibrary _open(String base, String? override) {
  final names = [
    if (override != null && override.isNotEmpty) override,
    ..._candidates(base),
  ];
  final errors = <String>[];
  for (final name in names) {
    try {
      return DynamicLibrary.open(name);
    } on ArgumentError catch (e) {
      errors.add('$name: ${e.message}');
    }
  }
  throw OpenSslUnavailable('cannot load lib$base (${errors.join('; ')})');
}

/// The loaded OpenSSL libraries and their bindings.
class OpenSsl {
  final DynamicLibrary crypto;
  final DynamicLibrary ssl;

  OpenSsl._(this.crypto, this.ssl);

  static OpenSsl? _instance;

  /// Load OpenSSL once. Set `LINKKEYS_LIBCRYPTO` and `LINKKEYS_LIBSSL` to
  /// the library paths to select a specific build. libcrypto and libssl
  /// must be of the same build.
  static OpenSsl get instance => _instance ??= _load();

  static OpenSsl _load() {
    final env = Platform.environment;
    final crypto = _open('crypto', env['LINKKEYS_LIBCRYPTO']);
    final ssl = _open('ssl', env['LINKKEYS_LIBSSL']);
    final o = OpenSsl._(crypto, ssl);
    final cryptoVersion = o.versionNum();
    final sslVersion =
        ssl.lookupFunction<UnsignedLong Function(), int Function()>(
          'OpenSSL_version_num',
        )();
    if (cryptoVersion < minOpenSslVersion) {
      throw OpenSslUnavailable(
        'OpenSSL 3.5 or later is necessary; found 0x${cryptoVersion.toRadixString(16)}',
      );
    }
    if ((cryptoVersion >> 20) != (sslVersion >> 20)) {
      throw OpenSslUnavailable('libcrypto and libssl versions do not agree');
    }
    return o;
  }

  // --- libcrypto -----------------------------------------------------

  late final versionNum = crypto
      .lookupFunction<UnsignedLong Function(), int Function()>(
        'OpenSSL_version_num',
      );
  late final errClearError = crypto
      .lookupFunction<Void Function(), void Function()>('ERR_clear_error');

  late final pkeyCtxNewFromName = crypto.lookupFunction<
    _VoidPtr Function(_VoidPtr, Pointer<Char>, Pointer<Char>),
    _VoidPtr Function(_VoidPtr, Pointer<Char>, Pointer<Char>)
  >('EVP_PKEY_CTX_new_from_name');
  late final pkeyCtxNewFromPkey = crypto.lookupFunction<
    _VoidPtr Function(_VoidPtr, _VoidPtr, Pointer<Char>),
    _VoidPtr Function(_VoidPtr, _VoidPtr, Pointer<Char>)
  >('EVP_PKEY_CTX_new_from_pkey');
  late final pkeyCtxFree = crypto
      .lookupFunction<Void Function(_VoidPtr), void Function(_VoidPtr)>(
        'EVP_PKEY_CTX_free',
      );
  late final pkeyFromdataInit = crypto
      .lookupFunction<Int Function(_VoidPtr), int Function(_VoidPtr)>(
        'EVP_PKEY_fromdata_init',
      );
  late final pkeyFromdata = crypto.lookupFunction<
    Int Function(_VoidPtr, Pointer<_VoidPtr>, Int, Pointer<OsslParam>),
    int Function(_VoidPtr, Pointer<_VoidPtr>, int, Pointer<OsslParam>)
  >('EVP_PKEY_fromdata');
  late final pkeyFree = crypto
      .lookupFunction<Void Function(_VoidPtr), void Function(_VoidPtr)>(
        'EVP_PKEY_free',
      );
  late final pkeyGetOctetStringParam = crypto.lookupFunction<
    Int Function(_VoidPtr, Pointer<Char>, Pointer<Uint8>, Size, Pointer<Size>),
    int Function(_VoidPtr, Pointer<Char>, Pointer<Uint8>, int, Pointer<Size>)
  >('EVP_PKEY_get_octet_string_param');
  late final pkeyNewRawPublicKeyEx = crypto.lookupFunction<
    _VoidPtr Function(
      _VoidPtr,
      Pointer<Char>,
      Pointer<Char>,
      Pointer<Uint8>,
      Size,
    ),
    _VoidPtr Function(
      _VoidPtr,
      Pointer<Char>,
      Pointer<Char>,
      Pointer<Uint8>,
      int,
    )
  >('EVP_PKEY_new_raw_public_key_ex');
  late final pkeyNewRawPrivateKeyEx = crypto.lookupFunction<
    _VoidPtr Function(
      _VoidPtr,
      Pointer<Char>,
      Pointer<Char>,
      Pointer<Uint8>,
      Size,
    ),
    _VoidPtr Function(
      _VoidPtr,
      Pointer<Char>,
      Pointer<Char>,
      Pointer<Uint8>,
      int,
    )
  >('EVP_PKEY_new_raw_private_key_ex');
  late final pkeyGetRawPublicKey = crypto.lookupFunction<
    Int Function(_VoidPtr, Pointer<Uint8>, Pointer<Size>),
    int Function(_VoidPtr, Pointer<Uint8>, Pointer<Size>)
  >('EVP_PKEY_get_raw_public_key');

  late final mdCtxNew = crypto
      .lookupFunction<_VoidPtr Function(), _VoidPtr Function()>(
        'EVP_MD_CTX_new',
      );
  late final mdCtxFree = crypto
      .lookupFunction<Void Function(_VoidPtr), void Function(_VoidPtr)>(
        'EVP_MD_CTX_free',
      );
  late final digestSignInitEx = crypto.lookupFunction<
    Int Function(
      _VoidPtr,
      Pointer<_VoidPtr>,
      Pointer<Char>,
      _VoidPtr,
      Pointer<Char>,
      _VoidPtr,
      Pointer<OsslParam>,
    ),
    int Function(
      _VoidPtr,
      Pointer<_VoidPtr>,
      Pointer<Char>,
      _VoidPtr,
      Pointer<Char>,
      _VoidPtr,
      Pointer<OsslParam>,
    )
  >('EVP_DigestSignInit_ex');
  late final digestSign = crypto.lookupFunction<
    Int Function(_VoidPtr, Pointer<Uint8>, Pointer<Size>, Pointer<Uint8>, Size),
    int Function(_VoidPtr, Pointer<Uint8>, Pointer<Size>, Pointer<Uint8>, int)
  >('EVP_DigestSign');
  late final digestVerifyInitEx = crypto.lookupFunction<
    Int Function(
      _VoidPtr,
      Pointer<_VoidPtr>,
      Pointer<Char>,
      _VoidPtr,
      Pointer<Char>,
      _VoidPtr,
      Pointer<OsslParam>,
    ),
    int Function(
      _VoidPtr,
      Pointer<_VoidPtr>,
      Pointer<Char>,
      _VoidPtr,
      Pointer<Char>,
      _VoidPtr,
      Pointer<OsslParam>,
    )
  >('EVP_DigestVerifyInit_ex');
  late final digestVerify = crypto.lookupFunction<
    Int Function(_VoidPtr, Pointer<Uint8>, Size, Pointer<Uint8>, Size),
    int Function(_VoidPtr, Pointer<Uint8>, int, Pointer<Uint8>, int)
  >('EVP_DigestVerify');

  late final pkeyEncapsulateInit = crypto.lookupFunction<
    Int Function(_VoidPtr, Pointer<OsslParam>),
    int Function(_VoidPtr, Pointer<OsslParam>)
  >('EVP_PKEY_encapsulate_init');
  late final pkeyEncapsulate = crypto.lookupFunction<
    Int Function(
      _VoidPtr,
      Pointer<Uint8>,
      Pointer<Size>,
      Pointer<Uint8>,
      Pointer<Size>,
    ),
    int Function(
      _VoidPtr,
      Pointer<Uint8>,
      Pointer<Size>,
      Pointer<Uint8>,
      Pointer<Size>,
    )
  >('EVP_PKEY_encapsulate');
  late final pkeyDecapsulateInit = crypto.lookupFunction<
    Int Function(_VoidPtr, Pointer<OsslParam>),
    int Function(_VoidPtr, Pointer<OsslParam>)
  >('EVP_PKEY_decapsulate_init');
  late final pkeyDecapsulate = crypto.lookupFunction<
    Int Function(_VoidPtr, Pointer<Uint8>, Pointer<Size>, Pointer<Uint8>, Size),
    int Function(_VoidPtr, Pointer<Uint8>, Pointer<Size>, Pointer<Uint8>, int)
  >('EVP_PKEY_decapsulate');

  late final pkeyDeriveInit = crypto
      .lookupFunction<Int Function(_VoidPtr), int Function(_VoidPtr)>(
        'EVP_PKEY_derive_init',
      );
  late final pkeyDeriveSetPeer = crypto.lookupFunction<
    Int Function(_VoidPtr, _VoidPtr),
    int Function(_VoidPtr, _VoidPtr)
  >('EVP_PKEY_derive_set_peer');
  late final pkeyDerive = crypto.lookupFunction<
    Int Function(_VoidPtr, Pointer<Uint8>, Pointer<Size>),
    int Function(_VoidPtr, Pointer<Uint8>, Pointer<Size>)
  >('EVP_PKEY_derive');

  late final mdFetch = crypto.lookupFunction<
    _VoidPtr Function(_VoidPtr, Pointer<Char>, Pointer<Char>),
    _VoidPtr Function(_VoidPtr, Pointer<Char>, Pointer<Char>)
  >('EVP_MD_fetch');
  late final mdFree = crypto
      .lookupFunction<Void Function(_VoidPtr), void Function(_VoidPtr)>(
        'EVP_MD_free',
      );
  late final digestInitEx = crypto.lookupFunction<
    Int Function(_VoidPtr, _VoidPtr, _VoidPtr),
    int Function(_VoidPtr, _VoidPtr, _VoidPtr)
  >('EVP_DigestInit_ex');
  late final digestUpdate = crypto.lookupFunction<
    Int Function(_VoidPtr, Pointer<Uint8>, Size),
    int Function(_VoidPtr, Pointer<Uint8>, int)
  >('EVP_DigestUpdate');
  late final digestFinalEx = crypto.lookupFunction<
    Int Function(_VoidPtr, Pointer<Uint8>, Pointer<UnsignedInt>),
    int Function(_VoidPtr, Pointer<Uint8>, Pointer<UnsignedInt>)
  >('EVP_DigestFinal_ex');
  late final digestFinalXof = crypto.lookupFunction<
    Int Function(_VoidPtr, Pointer<Uint8>, Size),
    int Function(_VoidPtr, Pointer<Uint8>, int)
  >('EVP_DigestFinalXOF');

  late final kdfFetch = crypto.lookupFunction<
    _VoidPtr Function(_VoidPtr, Pointer<Char>, Pointer<Char>),
    _VoidPtr Function(_VoidPtr, Pointer<Char>, Pointer<Char>)
  >('EVP_KDF_fetch');
  late final kdfFree = crypto
      .lookupFunction<Void Function(_VoidPtr), void Function(_VoidPtr)>(
        'EVP_KDF_free',
      );
  late final kdfCtxNew = crypto
      .lookupFunction<_VoidPtr Function(_VoidPtr), _VoidPtr Function(_VoidPtr)>(
        'EVP_KDF_CTX_new',
      );
  late final kdfCtxFree = crypto
      .lookupFunction<Void Function(_VoidPtr), void Function(_VoidPtr)>(
        'EVP_KDF_CTX_free',
      );
  late final kdfDerive = crypto.lookupFunction<
    Int Function(_VoidPtr, Pointer<Uint8>, Size, Pointer<OsslParam>),
    int Function(_VoidPtr, Pointer<Uint8>, int, Pointer<OsslParam>)
  >('EVP_KDF_derive');

  late final cipherFetch = crypto.lookupFunction<
    _VoidPtr Function(_VoidPtr, Pointer<Char>, Pointer<Char>),
    _VoidPtr Function(_VoidPtr, Pointer<Char>, Pointer<Char>)
  >('EVP_CIPHER_fetch');
  late final cipherFree = crypto
      .lookupFunction<Void Function(_VoidPtr), void Function(_VoidPtr)>(
        'EVP_CIPHER_free',
      );
  late final cipherCtxNew = crypto
      .lookupFunction<_VoidPtr Function(), _VoidPtr Function()>(
        'EVP_CIPHER_CTX_new',
      );
  late final cipherCtxFree = crypto
      .lookupFunction<Void Function(_VoidPtr), void Function(_VoidPtr)>(
        'EVP_CIPHER_CTX_free',
      );
  late final cipherInitEx2 = crypto.lookupFunction<
    Int Function(
      _VoidPtr,
      _VoidPtr,
      Pointer<Uint8>,
      Pointer<Uint8>,
      Int,
      Pointer<OsslParam>,
    ),
    int Function(
      _VoidPtr,
      _VoidPtr,
      Pointer<Uint8>,
      Pointer<Uint8>,
      int,
      Pointer<OsslParam>,
    )
  >('EVP_CipherInit_ex2');
  late final cipherUpdate = crypto.lookupFunction<
    Int Function(_VoidPtr, Pointer<Uint8>, Pointer<Int>, Pointer<Uint8>, Int),
    int Function(_VoidPtr, Pointer<Uint8>, Pointer<Int>, Pointer<Uint8>, int)
  >('EVP_CipherUpdate');
  late final cipherFinalEx = crypto.lookupFunction<
    Int Function(_VoidPtr, Pointer<Uint8>, Pointer<Int>),
    int Function(_VoidPtr, Pointer<Uint8>, Pointer<Int>)
  >('EVP_CipherFinal_ex');
  late final cipherCtxGetParams = crypto.lookupFunction<
    Int Function(_VoidPtr, Pointer<OsslParam>),
    int Function(_VoidPtr, Pointer<OsslParam>)
  >('EVP_CIPHER_CTX_get_params');
  late final cipherCtxSetParams = crypto.lookupFunction<
    Int Function(_VoidPtr, Pointer<OsslParam>),
    int Function(_VoidPtr, Pointer<OsslParam>)
  >('EVP_CIPHER_CTX_set_params');

  late final bioSMem = crypto
      .lookupFunction<_VoidPtr Function(), _VoidPtr Function()>('BIO_s_mem');
  late final bioNew = crypto
      .lookupFunction<_VoidPtr Function(_VoidPtr), _VoidPtr Function(_VoidPtr)>(
        'BIO_new',
      );
  late final bioWrite = crypto.lookupFunction<
    Int Function(_VoidPtr, Pointer<Uint8>, Int),
    int Function(_VoidPtr, Pointer<Uint8>, int)
  >('BIO_write');
  late final bioRead = crypto.lookupFunction<
    Int Function(_VoidPtr, Pointer<Uint8>, Int),
    int Function(_VoidPtr, Pointer<Uint8>, int)
  >('BIO_read');
  late final bioCtrlPending = crypto
      .lookupFunction<Size Function(_VoidPtr), int Function(_VoidPtr)>(
        'BIO_ctrl_pending',
      );

  // --- libssl --------------------------------------------------------

  late final tlsClientMethod = ssl
      .lookupFunction<_VoidPtr Function(), _VoidPtr Function()>(
        'TLS_client_method',
      );
  late final tlsServerMethod = ssl
      .lookupFunction<_VoidPtr Function(), _VoidPtr Function()>(
        'TLS_server_method',
      );
  late final sslCtxNew = ssl
      .lookupFunction<_VoidPtr Function(_VoidPtr), _VoidPtr Function(_VoidPtr)>(
        'SSL_CTX_new',
      );
  late final sslCtxFree = ssl
      .lookupFunction<Void Function(_VoidPtr), void Function(_VoidPtr)>(
        'SSL_CTX_free',
      );
  late final sslCtxCtrl = ssl.lookupFunction<
    Long Function(_VoidPtr, Int, Long, _VoidPtr),
    int Function(_VoidPtr, int, int, _VoidPtr)
  >('SSL_CTX_ctrl');
  late final sslCtxSetVerify = ssl.lookupFunction<
    Void Function(_VoidPtr, Int, _VoidPtr),
    void Function(_VoidPtr, int, _VoidPtr)
  >('SSL_CTX_set_verify');
  late final sslCtxUseCertificateChainFile = ssl.lookupFunction<
    Int Function(_VoidPtr, Pointer<Char>),
    int Function(_VoidPtr, Pointer<Char>)
  >('SSL_CTX_use_certificate_chain_file');
  late final sslCtxUsePrivateKeyFile = ssl.lookupFunction<
    Int Function(_VoidPtr, Pointer<Char>, Int),
    int Function(_VoidPtr, Pointer<Char>, int)
  >('SSL_CTX_use_PrivateKey_file');
  late final sslNew = ssl
      .lookupFunction<_VoidPtr Function(_VoidPtr), _VoidPtr Function(_VoidPtr)>(
        'SSL_new',
      );
  late final sslFree = ssl
      .lookupFunction<Void Function(_VoidPtr), void Function(_VoidPtr)>(
        'SSL_free',
      );
  late final sslCtrl = ssl.lookupFunction<
    Long Function(_VoidPtr, Int, Long, _VoidPtr),
    int Function(_VoidPtr, int, int, _VoidPtr)
  >('SSL_ctrl');
  late final sslSetBio = ssl.lookupFunction<
    Void Function(_VoidPtr, _VoidPtr, _VoidPtr),
    void Function(_VoidPtr, _VoidPtr, _VoidPtr)
  >('SSL_set_bio');
  late final sslSetConnectState = ssl
      .lookupFunction<Void Function(_VoidPtr), void Function(_VoidPtr)>(
        'SSL_set_connect_state',
      );
  late final sslSetAcceptState = ssl
      .lookupFunction<Void Function(_VoidPtr), void Function(_VoidPtr)>(
        'SSL_set_accept_state',
      );
  late final sslDoHandshake = ssl
      .lookupFunction<Int Function(_VoidPtr), int Function(_VoidPtr)>(
        'SSL_do_handshake',
      );
  late final sslGetError = ssl
      .lookupFunction<Int Function(_VoidPtr, Int), int Function(_VoidPtr, int)>(
        'SSL_get_error',
      );
  late final sslRead = ssl.lookupFunction<
    Int Function(_VoidPtr, Pointer<Uint8>, Int),
    int Function(_VoidPtr, Pointer<Uint8>, int)
  >('SSL_read');
  late final sslWrite = ssl.lookupFunction<
    Int Function(_VoidPtr, Pointer<Uint8>, Int),
    int Function(_VoidPtr, Pointer<Uint8>, int)
  >('SSL_write');
  late final sslShutdown = ssl
      .lookupFunction<Int Function(_VoidPtr), int Function(_VoidPtr)>(
        'SSL_shutdown',
      );
  late final sslVersion = ssl
      .lookupFunction<Int Function(_VoidPtr), int Function(_VoidPtr)>(
        'SSL_version',
      );
  late final sslExportKeyingMaterial = ssl.lookupFunction<
    Int Function(
      _VoidPtr,
      Pointer<Uint8>,
      Size,
      Pointer<Char>,
      Size,
      Pointer<Uint8>,
      Size,
      Int,
    ),
    int Function(
      _VoidPtr,
      Pointer<Uint8>,
      int,
      Pointer<Char>,
      int,
      Pointer<Uint8>,
      int,
      int,
    )
  >('SSL_export_keying_material');
  late final sslGet0GroupName = ssl.lookupFunction<
    Pointer<Char> Function(_VoidPtr),
    Pointer<Char> Function(_VoidPtr)
  >('SSL_get0_group_name');
}
