import 'dart:io';
import 'dart:typed_data';

import 'package:linkkeys_local_rp/linkkeys_local_rp.dart';
import 'package:linkkeys_local_rp/src/crypto/crypto.dart';
import 'package:linkkeys_local_rp/src/wire/cbor.dart';
import 'package:linkkeys_local_rp/src/wire/codec.dart';
import 'package:test/test.dart';

/// An identity bundle exactly as the previous (classical) release wrote it:
/// `LKI1 || Ed25519 seed || X25519 key || len || SignedLocalRpDescriptor`,
/// the descriptor with 32-byte keys and no algorithm fields.
Future<(Uint8List, String)> _classicalBundle() async {
  final edSeed = Uint8List.fromList(List<int>.filled(32, 0x11));
  final xKey = Uint8List.fromList(List<int>.filled(32, 0x22));
  final edPub = Crypto.ed25519PublicKeyForTesting(edSeed);
  final fp = await Crypto.fingerprint(edPub);
  final e = <CborMapEntry>[];
  Cbor.putText(e, 'app_name', 'Old App');
  Cbor.putBytes(e, 'signing_public_key', edPub);
  Cbor.putBytes(e, 'encryption_public_key', Uint8List(32)..fillRange(0, 32, 9));
  Cbor.putText(e, 'fingerprint', fp);
  e.add(Cbor.entry('supported_suites', Cbor.varray([Cbor.vint(1)])));
  Cbor.putTime(e, 'created_at', DateTime.utc(2026));
  Cbor.putTime(e, 'expires_at', DateTime.utc(2036));
  final descriptor = Cbor.encode(Cbor.vmap(e));
  final signature = await Crypto.signEd25519ForTesting(
    LocalRp.envelopeSignatureInput(LocalRp.ctxLocalRpDescriptor, descriptor),
    edSeed,
  );
  final signed = Codec.encodeSignedLocalRpDescriptor(
    SignedLocalRpDescriptor(descriptor: descriptor, signature: signature),
  );
  final len = ByteData(4)..setUint32(0, signed.length);
  return (
    Uint8List.fromList([
      ...'LKI1'.codeUnits,
      ...edSeed,
      ...xKey,
      ...len.buffer.asUint8List(),
      ...signed,
    ]),
    fp,
  );
}

Future<LocalRpKeyMaterial> _material() => generateLocalRpIdentity(
  GenerateLocalRpIdentityConfig(
    appName: 'Test App',
    now: DateTime.now().toUtc(),
  ),
);

void main() {
  group('Identity', () {
    test(
      'generateIdentity defaults both suites and ten-year lifetime',
      () async {
        final identity = await _material();
        expect(identity.fingerprint.length, equals(64));
        expect(
          identity.fingerprint,
          equals(await Crypto.fingerprint(identity.signingPublicKey)),
        );

        final descriptor = Codec.decodeLocalRpDescriptor(
          identity.descriptor.descriptor,
        );
        expect(descriptor.appName, equals('Test App'));
        expect(descriptor.supportedSuites, equals(AeadSuite.allSupported()));
      },
    );

    test('generateIdentity makes ML-DSA-65 and X-Wing keys', () async {
      final identity = await _material();
      final descriptor = Codec.decodeLocalRpDescriptor(
        identity.descriptor.descriptor,
      );
      expect(descriptor.signingAlgorithm, KeyAlgorithm.mlDsa65);
      expect(descriptor.encryptionAlgorithm, KeyAlgorithm.xWing);
      expect(identity.signingPublicKey.length, mlDsa65PublicKeyLen);
      expect(identity.encryptionPublicKey.length, xWingPublicKeyLen);
      expect(identity.signingPrivateKey.length, 32);
      expect(identity.encryptionPrivateKey.length, 32);
      expect(
        (await Crypto.mlDsa65KeyPairFromSeed(
          identity.signingPrivateKey,
        )).publicKey,
        equals(identity.signingPublicKey),
      );
      expect(
        (await Crypto.xWingKeyPairFromSeed(
          identity.encryptionPrivateKey,
        )).publicKey,
        equals(identity.encryptionPublicKey),
      );
      await LocalRp.verifyLocalRpDescriptor(
        identity.descriptor,
        DateTime.now().toUtc(),
        LocalRp.defaultClockSkewSeconds,
      );
    });

    test('a classical descriptor is refused', () async {
      final (bundle, _) = await _classicalBundle();
      final len = ByteData.sublistView(bundle, 68, 72).getUint32(0);
      final signed = Codec.decodeSignedLocalRpDescriptor(
        Uint8List.sublistView(bundle, 72, 72 + len),
      );
      await expectLater(
        LocalRp.verifyLocalRpDescriptor(
          signed,
          DateTime.utc(2026, 6),
          LocalRp.defaultClockSkewSeconds,
        ),
        throwsA(isA<LocalRpError>()),
      );
    });

    test('generateIdentity rejects empty app name', () async {
      await expectLater(
        generateLocalRpIdentity(
          GenerateLocalRpIdentityConfig(
            appName: '',
            now: DateTime.now().toUtc(),
          ),
        ),
        throwsA(isA<SdkException>()),
      );
    });

    test('generateIdentity rejects empty suite list', () async {
      await expectLater(
        generateLocalRpIdentity(
          GenerateLocalRpIdentityConfig(
            appName: 'Test App',
            now: DateTime.now().toUtc(),
            supportedSuites: const [],
          ),
        ),
        throwsA(isA<SdkException>()),
      );
    });

    test('signing and encryption key byte round trips', () {
      final key = Uint8List.fromList(List<int>.filled(32, 7));
      expect(signingKeyFromBytes(signingKeyToBytes(key)), equals(key));
      expect(encryptionKeyFromBytes(encryptionKeyToBytes(key)), equals(key));
      expect(
        () => signingKeyFromBytes(List<int>.filled(31, 0)),
        throwsA(isA<SdkException>()),
      );
      expect(
        () => encryptionKeyFromBytes(List<int>.filled(33, 0)),
        throwsA(isA<SdkException>()),
      );
    });

    test('fingerprint string round trip validates hex', () async {
      final identity = await _material();
      final s = fingerprintToString(identity.fingerprint);
      expect(fingerprintFromString(s), equals(identity.fingerprint));
      expect(
        () => fingerprintFromString('not-hex'),
        throwsA(isA<SdkException>()),
      );
      expect(
        () => fingerprintFromString('a' * 63),
        throwsA(isA<SdkException>()),
      );
    });

    test('identity bundle byte round trip', () async {
      final identity = await _material();
      final bytes = localRpIdentityToBytes(identity);
      final roundTripped = localRpIdentityFromBytes(bytes);

      expect(
        roundTripped.signingPrivateKey,
        equals(identity.signingPrivateKey),
      );
      expect(roundTripped.signingPublicKey, equals(identity.signingPublicKey));
      expect(
        roundTripped.encryptionPrivateKey,
        equals(identity.encryptionPrivateKey),
      );
      expect(
        roundTripped.encryptionPublicKey,
        equals(identity.encryptionPublicKey),
      );
      expect(roundTripped.fingerprint, equals(identity.fingerprint));
      expect(
        roundTripped.descriptor.descriptor,
        equals(identity.descriptor.descriptor),
      );
      expect(
        roundTripped.descriptor.signature,
        equals(identity.descriptor.signature),
      );
    });

    test('identity bundle rejects bad magic and truncation', () async {
      final identity = await _material();
      final bytes = localRpIdentityToBytes(identity);
      final badMagic = List<int>.from(bytes);
      badMagic[0] ^= 0xff;
      expect(
        () => localRpIdentityFromBytes(badMagic),
        throwsA(isA<SdkException>()),
      );

      final truncated = bytes.sublist(0, 10);
      expect(
        () => localRpIdentityFromBytes(truncated),
        throwsA(isA<SdkException>()),
      );
    });

    test('checkExpirations wraps thresholds', () async {
      final identity = await generateLocalRpIdentity(
        GenerateLocalRpIdentityConfig(
          appName: 'Test App',
          now: DateTime.now().toUtc(),
          lifetime: const Duration(days: 100),
        ),
      );

      final status = checkExpirations(identity, DateTime.now().toUtc());
      expect(status.level, equals(ExpirationLevel.notice));

      final farFuture = DateTime.now().toUtc().add(const Duration(days: 200));
      final expired = checkExpirations(identity, farFuture);
      expect(expired.level, equals(ExpirationLevel.expired));
    });
  });

  group('Re-key of a classical identity (D14)', () {
    late Directory dir;
    setUp(() => dir = Directory.systemTemp.createTempSync('lk-dart-id-'));
    tearDown(() => dir.deleteSync(recursive: true));

    final config = GenerateLocalRpIdentityConfig(
      appName: 'Upgraded App',
      now: DateTime.now().toUtc(),
    );

    test('a classical bundle is detected and not loaded', () async {
      final (bundle, _) = await _classicalBundle();
      expect(isClassicalLocalRpIdentity(bundle), isTrue);
      expect(
        () => localRpIdentityFromBytes(bundle),
        throwsA(isA<SdkException>()),
      );
      final current = localRpIdentityToBytes(await _material());
      expect(isClassicalLocalRpIdentity(current), isFalse);
      expect(isClassicalLocalRpIdentity([1, 2, 3]), isFalse);
    });

    test('no file: a new identity is made and saved', () async {
      final path = '${dir.path}/identity.bin';
      final r = await loadOrCreateLocalRpIdentityFile(path, config);
      expect(r.outcome, LocalRpIdentityFileOutcome.created);
      expect(
        localRpIdentityFromBytes(File(path).readAsBytesSync()).fingerprint,
        r.identity.fingerprint,
      );
      expect(File('$path.tmp').existsSync(), isFalse);
    });

    test('a classical file is re-keyed; the old file is kept', () async {
      final path = '${dir.path}/identity.bin';
      final (bundle, oldFp) = await _classicalBundle();
      File(path).writeAsBytesSync(bundle);

      final r = await loadOrCreateLocalRpIdentityFile(path, config);
      expect(r.outcome, LocalRpIdentityFileOutcome.rekeyed);
      expect(r.previousFingerprint, oldFp);
      expect(r.identity.fingerprint, isNot(oldFp));
      await LocalRp.verifyLocalRpDescriptor(
        r.identity.descriptor,
        DateTime.now().toUtc(),
        LocalRp.defaultClockSkewSeconds,
      );

      // The new identity replaced the file; the old one is kept beside it.
      final saved = localRpIdentityFromBytes(File(path).readAsBytesSync());
      expect(saved.fingerprint, r.identity.fingerprint);
      expect(File('$path.classical').readAsBytesSync(), equals(bundle));
      expect(File('$path.tmp').existsSync(), isFalse);

      // The next start loads it.
      final again = await loadOrCreateLocalRpIdentityFile(path, config);
      expect(again.outcome, LocalRpIdentityFileOutcome.loaded);
      expect(again.identity.fingerprint, r.identity.fingerprint);
    });

    test('a damaged file is an error and stays unchanged', () async {
      final path = '${dir.path}/identity.bin';
      File(path).writeAsBytesSync([0x4c, 0x4b, 0x49, 0x31, 0, 1, 2]);
      await expectLater(
        loadOrCreateLocalRpIdentityFile(path, config),
        throwsA(isA<SdkException>()),
      );
      expect(File(path).readAsBytesSync(), [0x4c, 0x4b, 0x49, 0x31, 0, 1, 2]);
    });
  });
}
