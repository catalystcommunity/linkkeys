// `generateLocalRpIdentity` and the raw-byte storage helpers (design doc:
// "SDK API Shape", "Byte Storage Helpers").
//
// A local RP identity is exactly one ML-DSA-65 signing keypair, one X-Wing
// encryption keypair, and a self-signed [SignedLocalRpDescriptor] binding
// them together. Each private key is a 32-byte seed. There is no continuity
// story across rotation: generating a new identity means a new fingerprint,
// full stop.
//
// Re-key on upgrade (docs/post-quantum-migration.md, D14): a stored identity
// from an older release has Ed25519 and X25519 keys. LinkKeys domains refuse
// it. [loadOrCreateLocalRpIdentityFile] makes a new PQ identity in its place
// and keeps the old file until the new file is saved.
//
// Security note (design doc, "Byte Storage Helpers"): the private key
// fields in [LocalRpKeyMaterial] do not directly identify a user, but they
// control this app's entire local RP identity -- anyone holding them can
// sign login requests and redeem claim tickets as this app. Store them with
// ordinary application-secret care (the same care as a database credential
// or API key), not merely as configuration.
library;

import 'dart:io';
import 'dart:typed_data';

import 'crypto/aead_suite.dart';
import 'crypto/crypto.dart';
import 'dns/dns.dart';
import 'errors.dart';
import 'local_rp.dart';
import 'rfc3339.dart';
import 'wire/cbor.dart';
import 'wire/codec.dart';
import 'wire/types.dart';

/// Default local RP key lifetime: 10 years (design doc: "Default lifetime:
/// 10 years").
const Duration defaultLifetime = Duration(days: 3650);

/// Input to [generateLocalRpIdentity]. Big-config, single class, per the
/// design doc's "SDK API Shape".
class GenerateLocalRpIdentityConfig {
  /// Display name shown on the IDP's consent screen. NOT identity --
  /// display/audit metadata only.
  final String appName;

  /// Optional local domain/origin hint, also display/audit metadata.
  final String? localDomainHint;

  /// AEAD suites this app can decrypt callbacks with, preference order.
  /// Defaults to both registry suites.
  final List<AeadSuite>? supportedSuites;

  /// Key/descriptor lifetime from [now]. Defaults to [defaultLifetime].
  final Duration? lifetime;

  /// The current time -- never read from the system clock inside this
  /// module (aside from `LocalRp.checkSigningKeyValid`'s documented wall-
  /// clock exception, which this module never calls).
  final DateTime now;

  const GenerateLocalRpIdentityConfig({
    required this.appName,
    this.localDomainHint,
    this.supportedSuites,
    this.lifetime,
    required this.now,
  });
}

/// A local RP's full key material: signing keypair, encryption keypair, the
/// self-signed descriptor binding them (which also carries `appName`,
/// `localDomainHint`, `supportedSuites`, and the created/expires
/// timestamps), and the identity fingerprint.
class LocalRpKeyMaterial {
  final Uint8List signingPrivateKey;
  final Uint8List signingPublicKey;
  final Uint8List encryptionPrivateKey;
  final Uint8List encryptionPublicKey;
  final SignedLocalRpDescriptor descriptor;
  final String fingerprint;

  const LocalRpKeyMaterial({
    required this.signingPrivateKey,
    required this.signingPublicKey,
    required this.encryptionPrivateKey,
    required this.encryptionPublicKey,
    required this.descriptor,
    required this.fingerprint,
  });
}

/// `generate_local_rp_identity(config) -> LocalRpKeyMaterial` (design doc,
/// "SDK API Shape"). Generates a fresh ML-DSA-65 signing keypair and a
/// *separate* X-Wing encryption keypair (never derived from each other),
/// builds and self-signs the descriptor binding them.
Future<LocalRpKeyMaterial> generateLocalRpIdentity(
  GenerateLocalRpIdentityConfig config,
) async {
  if (config.appName.trim().isEmpty) {
    throw SdkException(
      SdkExceptionKind.invalidInput,
      'app_name must not be empty',
    );
  }

  final signing = await Crypto.generateMlDsa65KeyPair();
  final encryption = await Crypto.generateXWingKeyPair();

  final suites = config.supportedSuites ?? AeadSuite.allSupported();
  if (suites.isEmpty) {
    throw SdkException(
      SdkExceptionKind.invalidInput,
      'supported_suites must not be empty',
    );
  }

  final lifetime = config.lifetime ?? defaultLifetime;
  final createdAt = Rfc3339.wholeSeconds(config.now);
  final expiresAt = Rfc3339.wholeSeconds(config.now.add(lifetime));

  final descriptor = await LocalRp.buildLocalRpDescriptor(
    config.appName,
    config.localDomainHint,
    signing.publicKey,
    encryption.publicKey,
    suites,
    createdAt,
    expiresAt,
  );
  final fingerprint = descriptor.fingerprint;
  final signedDescriptor = await LocalRp.signLocalRpDescriptor(
    descriptor,
    signing.privateKeySeed,
  );

  return LocalRpKeyMaterial(
    signingPrivateKey: signing.privateKeySeed,
    signingPublicKey: signing.publicKey,
    encryptionPrivateKey: encryption.privateKey,
    encryptionPublicKey: encryption.publicKey,
    descriptor: signedDescriptor,
    fingerprint: fingerprint,
  );
}

// -----------------------------------------------------------------
// Byte storage helpers (design doc: "Byte Storage Helpers")
// -----------------------------------------------------------------

Uint8List signingKeyToBytes(Uint8List key) => Uint8List.fromList(key);

Uint8List signingKeyFromBytes(List<int> bytes) {
  if (bytes.length != 32) {
    throw SdkException(
      SdkExceptionKind.invalidInput,
      'signing key must be 32 bytes, got ${bytes.length}',
    );
  }
  return Uint8List.fromList(bytes);
}

Uint8List encryptionKeyToBytes(Uint8List key) => Uint8List.fromList(key);

Uint8List encryptionKeyFromBytes(List<int> bytes) {
  if (bytes.length != 32) {
    throw SdkException(
      SdkExceptionKind.invalidInput,
      'encryption key must be 32 bytes, got ${bytes.length}',
    );
  }
  return Uint8List.fromList(bytes);
}

/// The canonical fingerprint string form -- a pass-through, since the
/// fingerprint IS a hex string already.
String fingerprintToString(String fingerprint) => fingerprint;

/// Parse/validate a fingerprint string: exactly 64 lowercase-normalized hex
/// characters (a SHA-256 digest).
String fingerprintFromString(String s) {
  if (!isValidFingerprint(s)) {
    throw SdkException(
      SdkExceptionKind.invalidInput,
      'not a valid fingerprint (want 64 hex chars): $s',
    );
  }
  return s.toLowerCase();
}

/// Magic prefix for the identity-bundle byte format below. This is an
/// SDK-local storage convenience, NOT a protocol wire format -- nothing in
/// the design doc's Wire Precision governs it, and no conformance vector
/// covers it.
final Uint8List _identityBundleMagic = Uint8List.fromList('LKI1'.codeUnits);
const int _headerLen = 4 + 32 + 32 + 4;

/// `local_rp_identity_to_bytes(identity) -> bytes` (design doc, "SDK API
/// Shape" + "Byte Storage Helpers"). Layout:
/// `MAGIC(4) || signing_private_key(32) || encryption_private_key(32) ||
/// descriptor_len(4, BE) || descriptor_cbor`.
Uint8List localRpIdentityToBytes(LocalRpKeyMaterial identity) {
  final descriptorBytes = Codec.encodeSignedLocalRpDescriptor(
    identity.descriptor,
  );
  final buf = Uint8List(_headerLen + descriptorBytes.length);
  var pos = 0;
  buf.setAll(pos, _identityBundleMagic);
  pos += 4;
  buf.setAll(pos, identity.signingPrivateKey);
  pos += 32;
  buf.setAll(pos, identity.encryptionPrivateKey);
  pos += 32;
  final bd = ByteData(4);
  bd.setUint32(0, descriptorBytes.length, Endian.big);
  buf.setAll(pos, bd.buffer.asUint8List());
  pos += 4;
  buf.setAll(pos, descriptorBytes);
  return buf;
}

/// `local_rp_identity_from_bytes(bytes) -> LocalRpIdentity` -- the inverse
/// of [localRpIdentityToBytes]. Public keys and the fingerprint are read
/// back out of the embedded descriptor rather than re-derived from the
/// private keys. Does no signature/expiry verification (that is
/// `checkExpirations`'s and the protocol verification chain's job).
LocalRpKeyMaterial localRpIdentityFromBytes(List<int> bytesIn) {
  final bytes = Uint8List.fromList(bytesIn);
  if (bytes.length < _headerLen) {
    throw SdkException(
      SdkExceptionKind.invalidInput,
      'identity bundle too short',
    );
  }
  for (var i = 0; i < 4; i++) {
    if (bytes[i] != _identityBundleMagic[i]) {
      throw SdkException(
        SdkExceptionKind.invalidInput,
        'identity bundle has an unrecognized magic prefix',
      );
    }
  }
  final signingPrivateKey = Uint8List.sublistView(bytes, 4, 36);
  final encryptionPrivateKey = Uint8List.sublistView(bytes, 36, 68);
  final descriptorLen = ByteData.sublistView(
    bytes,
    68,
    72,
  ).getUint32(0, Endian.big);
  if (_headerLen + descriptorLen > bytes.length) {
    throw SdkException(
      SdkExceptionKind.invalidInput,
      'identity bundle descriptor length exceeds available bytes',
    );
  }
  final descriptorBytes = Uint8List.sublistView(
    bytes,
    _headerLen,
    _headerLen + descriptorLen,
  );

  if (_isClassicalBundle(bytes)) {
    throw SdkException(
      SdkExceptionKind.invalidInput,
      'identity bundle holds classical (Ed25519/X25519) keys; make a new identity (see loadOrCreateLocalRpIdentityFile)',
    );
  }
  final signedDescriptor = Codec.decodeSignedLocalRpDescriptor(descriptorBytes);
  final LocalRpDescriptor descriptor;
  try {
    descriptor = Codec.decodeLocalRpDescriptor(signedDescriptor.descriptor);
  } catch (e) {
    throw SdkException(
      SdkExceptionKind.invalidInput,
      'identity bundle descriptor: $e',
      cause: e,
    );
  }

  if (descriptor.signingAlgorithm != LocalRp.signingAlgorithm ||
      descriptor.encryptionAlgorithm != LocalRp.encryptionAlgorithm ||
      descriptor.signingPublicKey.length != mlDsa65PublicKeyLen ||
      descriptor.encryptionPublicKey.length != xWingPublicKeyLen) {
    throw SdkException(
      SdkExceptionKind.invalidInput,
      'identity bundle does not hold ml_dsa_65 and x_wing keys',
    );
  }

  return LocalRpKeyMaterial(
    signingPrivateKey: Uint8List.fromList(signingPrivateKey),
    signingPublicKey: descriptor.signingPublicKey,
    encryptionPrivateKey: Uint8List.fromList(encryptionPrivateKey),
    encryptionPublicKey: descriptor.encryptionPublicKey,
    descriptor: signedDescriptor,
    fingerprint: descriptor.fingerprint,
  );
}

// -----------------------------------------------------------------
// Re-key of a classical identity (D14)
// -----------------------------------------------------------------

/// Whether [bytes] is an identity bundle of an older release: an
/// [_identityBundleMagic] bundle whose descriptor has a 32-byte Ed25519
/// signing key and no algorithm fields. Never throws.
bool isClassicalLocalRpIdentity(List<int> bytes) {
  try {
    return _isClassicalBundle(Uint8List.fromList(bytes));
  } catch (_) {
    return false;
  }
}

bool _isClassicalBundle(Uint8List bytes) {
  if (bytes.length < _headerLen) return false;
  for (var i = 0; i < 4; i++) {
    if (bytes[i] != _identityBundleMagic[i]) return false;
  }
  final len = ByteData.sublistView(bytes, 68, 72).getUint32(0, Endian.big);
  if (_headerLen + len > bytes.length) return false;
  try {
    final signed = Codec.decodeSignedLocalRpDescriptor(
      Uint8List.sublistView(bytes, _headerLen, _headerLen + len),
    );
    final map = Cbor.decode(signed.descriptor);
    final alg = Cbor.mapGet(map, 'signing_algorithm');
    final encAlg = Cbor.mapGet(map, 'encryption_algorithm');
    final signingKey = Cbor.mapGet(map, 'signing_public_key');
    bool isClassicalAlg(CborValue? v, KeyAlgorithm a) =>
        v is CborInt && v.value == a.number;
    if (alg == null && encAlg == null) {
      return signingKey is CborBytes && signingKey.value.length == 32;
    }
    return isClassicalAlg(alg, KeyAlgorithm.ed25519) ||
        isClassicalAlg(encAlg, KeyAlgorithm.x25519);
  } catch (_) {
    return false;
  }
}

/// The outcome of [loadOrCreateLocalRpIdentityFile].
enum LocalRpIdentityFileOutcome {
  /// The file held a current identity. Nothing changed.
  loaded,

  /// There was no file. A new identity was made and saved.
  created,

  /// The file held a classical identity. A new identity was made and saved,
  /// and the old file was kept as `<path>.classical`. The new fingerprint
  /// must be approved again at each LinkKeys domain.
  rekeyed,
}

/// The result of [loadOrCreateLocalRpIdentityFile].
class LocalRpIdentityFile {
  final LocalRpKeyMaterial identity;
  final LocalRpIdentityFileOutcome outcome;

  /// The fingerprint of the replaced classical identity, for
  /// [LocalRpIdentityFileOutcome.rekeyed]. Show it to the operator so that
  /// they can revoke the old approval.
  final String? previousFingerprint;

  const LocalRpIdentityFile(
    this.identity,
    this.outcome, {
    this.previousFingerprint,
  });
}

/// Load the identity stored at [path], or make one. Call it at each start.
///
/// * No file: make a new identity and save it.
/// * A current (ML-DSA-65 / X-Wing) identity: load it.
/// * A classical identity of an older release (Ed25519 / X25519): make a
///   new identity (D14). The new file is saved first, then the old bytes
///   are kept at `<path>.classical`, then the new file replaces [path]. At
///   each step a complete identity file exists, so a crash loses no key.
///   The descriptor is new, so each LinkKeys domain sees a new local RP at
///   the next login, and its operator must approve it again.
///
/// Writes use `<path>.tmp` and a rename. File permissions follow the
/// process umask; keep the directory private.
Future<LocalRpIdentityFile> loadOrCreateLocalRpIdentityFile(
  String path,
  GenerateLocalRpIdentityConfig config,
) async {
  final file = File(path);
  if (!await file.exists()) {
    final identity = await generateLocalRpIdentity(config);
    await _saveAtomically(path, localRpIdentityToBytes(identity));
    return LocalRpIdentityFile(identity, LocalRpIdentityFileOutcome.created);
  }
  final stored = await file.readAsBytes();
  if (!isClassicalLocalRpIdentity(stored)) {
    return LocalRpIdentityFile(
      localRpIdentityFromBytes(stored),
      LocalRpIdentityFileOutcome.loaded,
    );
  }

  final previousFingerprint = _classicalFingerprint(stored);
  final identity = await generateLocalRpIdentity(config);
  final fresh = localRpIdentityToBytes(identity);
  // 1. The new identity is complete on disk before anything else changes.
  final tmp = File('$path.tmp');
  await tmp.writeAsBytes(fresh, flush: true);
  // 2. Keep the old identity.
  await File('$path.classical').writeAsBytes(stored, flush: true);
  // 3. Atomic replace.
  await tmp.rename(path);
  return LocalRpIdentityFile(
    identity,
    LocalRpIdentityFileOutcome.rekeyed,
    previousFingerprint: previousFingerprint,
  );
}

Future<void> _saveAtomically(String path, Uint8List bytes) async {
  final tmp = File('$path.tmp');
  await tmp.writeAsBytes(bytes, flush: true);
  await tmp.rename(path);
}

String? _classicalFingerprint(Uint8List bytes) {
  try {
    final len = ByteData.sublistView(bytes, 68, 72).getUint32(0, Endian.big);
    final signed = Codec.decodeSignedLocalRpDescriptor(
      Uint8List.sublistView(bytes, _headerLen, _headerLen + len),
    );
    final fp = Cbor.mapGet(Cbor.decode(signed.descriptor), 'fingerprint');
    return fp is CborText ? fp.value : null;
  } catch (_) {
    return null;
  }
}
