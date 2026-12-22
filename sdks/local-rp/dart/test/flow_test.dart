// Flow tests: `completeLocalLogin`'s full verification chain, end to end,
// against a locally spun up fake LinkKeys IDP over real TCP, real TLS 1.3
// (OpenSSL), the real `Handshake/bind` channel binding, and real CSIL-RPC
// framing (`testutil/fake_server.dart`). Only the DNS TXT answers are faked
// (`_FakeDnsResolver`), so no real network/DNS is touched.
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:linkkeys_local_rp/linkkeys_local_rp.dart';
import 'package:linkkeys_local_rp/src/claims.dart' as claims_impl;
import 'package:linkkeys_local_rp/src/crypto/crypto.dart';
import 'package:linkkeys_local_rp/src/revocation.dart' as revocation_impl;
import 'package:linkkeys_local_rp/src/rpc/rpc_envelope.dart';
import 'package:linkkeys_local_rp/src/rfc3339.dart';
import 'package:linkkeys_local_rp/src/wire/codec.dart';
import 'package:test/test.dart';

import 'testutil/fake_server.dart';

const String _userDomain = 'example.test';
const String _callbackUrl = 'http://localhost/callback';
const String _domainKeyId = 'test-domain-key-1';

/// Every lookup fails: `beginLocalLogin` falls back to the identity domain
/// without any live DNS request.
class _NoDnsResolver implements DnsResolver {
  @override
  Future<List<String>> txtLookup(String name) async =>
      throw SdkException(SdkExceptionKind.dns, 'no fake record for $name');
}

class _FakeDnsResolver implements DnsResolver {
  final String linkkeysTxt;
  final String apisTxt;
  _FakeDnsResolver(this.linkkeysTxt, this.apisTxt);

  @override
  Future<List<String>> txtLookup(String name) async {
    if (name == '_linkkeys.$_userDomain') return [linkkeysTxt];
    if (name == '_linkkeys_apis.$_userDomain') return [apisTxt];
    throw SdkException(SdkExceptionKind.dns, 'no fake record for $name');
  }
}

/// The fake server of the last [_runScenario] call.
FakeServer? _lastServer;

Future<LocalRpKeyMaterial> _fixedKeyMaterial(DateTime now) {
  return generateLocalRpIdentity(
    GenerateLocalRpIdentityConfig(
      appName: 'Flow Test App',
      now: now.subtract(const Duration(days: 1)),
      lifetime: const Duration(days: 3651),
    ),
  );
}

/// Every knob a failure-case test can turn, applied in this order: build
/// the correct objects, then mutate, then sign/seal/serve.
class _Scenario {
  LocalRpCallbackPayload Function(LocalRpCallbackPayload) mutatePayload =
      (p) => p;
  DomainPublicKey Function(DomainPublicKey) mutateDomainKey = (k) => k;
  Claim Function(Claim) mutateClaim = (c) => c;
  LocalRpTicketRedemptionResponse Function(LocalRpTicketRedemptionResponse)
  mutateRedemption = (r) => r;

  /// `null` means "use the default single `handle` claim"; non-null
  /// replaces the claims list wholesale (may be empty).
  List<Claim>? claimsOverride;

  /// `null` means "use `beginLocalLogin`'s defaults" (`['handle']`).
  List<String>? requiredClaimsOverride;

  /// Additional domain keys served (and DNS-pinned) alongside the
  /// callback-signing key -- e.g. revocation-quorum siblings.
  List<DomainPublicKey> extraDomainKeys = const [];

  /// Revocation certificates the fake IDP's `get-revocations` route
  /// returns. Ignored when [revocationsBuilder] is set.
  List<RevocationCertificate> revocations = const [];

  /// Async alternative to [revocations] for scenarios that need to SIGN a
  /// certificate against the domain key `_runScenario` just generated (only
  /// known once [mutateDomainKey] has run) -- `mutateDomainKey` itself is
  /// synchronous, so signing can't happen inside it.
  Future<List<RevocationCertificate>> Function(DomainPublicKey domainKey)?
  revocationsBuilder;

  /// When true, `get-revocations` answers with a transport error instead
  /// of a response (FIX B: this must fail the whole login closed, not be
  /// swallowed).
  bool dropRevocationsResponse = false;

  String? dnsFingerprintOverride;

  /// When true, the callback-signing domain key is Ed25519 (a domain that
  /// has not edited its DNS yet). The bind proof then comes from a second,
  /// ML-DSA-65 key that DNS also pins.
  bool classicalDomainKey = false;

  /// How the app received the callback: `true` is the form POST (the
  /// arrived URL is the callback URL itself); `false` is the GET of the
  /// previous release (`?encrypted_token=` on the URL).
  bool postCallback = true;
}

Future<VerifiedLocalLogin> _runScenario(_Scenario scenario) async {
  final now = DateTime.now().toUtc();
  final keyMaterial = await _fixedKeyMaterial(now);

  // Browser endpoint discovery is not under test here; a failing resolver
  // keeps begin hermetic (fallback to https://<userDomain>).
  final begun = await beginLocalLogin(
    BeginLocalLoginConfig(
      keyMaterial: keyMaterial,
      callbackUrl: _callbackUrl,
      userDomain: _userDomain,
      requiredClaims: scenario.requiredClaimsOverride,
      now: now,
      dns: _NoDnsResolver(),
    ),
  );
  final pending = begun.pending;

  final SigningKeyPair domainSigning;
  if (scenario.classicalDomainKey) {
    final seed = Crypto.randomBytes(32);
    domainSigning = SigningKeyPair(
      KeyAlgorithm.ed25519,
      Crypto.ed25519PublicKeyForTesting(seed),
      seed,
    );
  } else {
    domainSigning = await Crypto.generateMlDsa65KeyPair();
  }
  final bindIdentity =
      scenario.classicalDomainKey
          ? await FakeDomainIdentity.generate(_userDomain)
          : FakeDomainIdentity(_userDomain, domainSigning);
  var domainKey = DomainPublicKey(
    keyId: _domainKeyId,
    publicKey: domainSigning.publicKey,
    fingerprint: await Crypto.fingerprint(domainSigning.publicKey),
    algorithm: domainSigning.algorithm,
    keyUsage: KeyUsage.sign,
    createdAt: Rfc3339.wholeSeconds(now.subtract(const Duration(days: 30))),
    expiresAt: Rfc3339.wholeSeconds(now.add(const Duration(days: 365))),
  );
  domainKey = scenario.mutateDomainKey(domainKey);
  final revocationsForWire =
      scenario.revocationsBuilder != null
          ? await scenario.revocationsBuilder!(domainKey)
          : scenario.revocations;

  final claimTicket = Uint8List.fromList(List<int>.filled(32, 7));
  var payload = LocalRp.buildLocalRpCallbackPayload(
    'user-1',
    _userDomain,
    claimTicket,
    keyMaterial.fingerprint,
    _callbackUrl,
    pending.nonce,
    pending.state,
    Rfc3339.wholeSeconds(now),
    Rfc3339.wholeSeconds(now.add(const Duration(minutes: 5))),
  );
  payload = scenario.mutatePayload(payload);

  final signedPayload = await LocalRp.signLocalRpCallbackPayload(
    payload,
    _domainKeyId,
    domainSigning.privateKeySeed,
    algorithm: domainSigning.algorithm,
  );

  final encrypted = await LocalRp.sealLocalRpCallback(
    signedPayload,
    AeadSuite.aes256Gcm,
    keyMaterial.encryptionPublicKey,
    payload.audienceFingerprint,
    payload.nonce,
    payload.state,
    payload.issuedAt,
    payload.expiresAt,
  );
  final encryptedToken = localRpEncryptedCallbackToUrlParam(encrypted);
  // The IDP sends the browser to the callback with a form POST; the app's
  // HTTP handler reads it with readCallbackRequest. `externalUrl` is the
  // callback URL as the browser saw it (as behind a reverse proxy).
  final callback = await _deliverCallback(
    scenario.postCallback,
    encryptedToken,
  );

  final claimSpec = claims_impl.ClaimSpec(
    claimId: 'claim-1',
    claimType: 'handle',
    claimValue: Uint8List.fromList(utf8.encode('flowtestuser')),
    userId: 'user-1',
    subjectDomain: _userDomain,
    attestedAt: Rfc3339.wholeSeconds(now),
  );
  var claim =
      scenario.classicalDomainKey
          ? await _signClaimEd25519(claimSpec, domainSigning.privateKeySeed)
          : await claims_impl.signClaim(claimSpec, [
            claims_impl.ClaimSigner(
              domain: _userDomain,
              keyId: _domainKeyId,
              privateKeySeed: domainSigning.privateKeySeed,
            ),
          ]);
  claim = scenario.mutateClaim(claim);
  final claimsForWire = scenario.claimsOverride ?? [claim];

  var redemptionResponse = LocalRpTicketRedemptionResponse(
    userId: 'user-1',
    userDomain: _userDomain,
    claims: claimsForWire,
    ticketExpiresAt: Rfc3339.wholeSeconds(now.add(const Duration(hours: 1))),
  );
  redemptionResponse = scenario.mutateRedemption(redemptionResponse);

  final servedDomainKeys = [domainKey, ...scenario.extraDomainKeys];
  final finalRedemptionResponse = redemptionResponse;
  final server = await FakeServer.start(
    identity: bindIdentity,
    dispatch: (service, op, reqPayload) {
      final route = '$service/$op';
      if (route == 'DomainKeys/get-domain-keys') {
        final resp = GetDomainKeysResponse(
          domain: _userDomain,
          keys: servedDomainKeys,
        );
        return RpcResponse.ok(
          'GetDomainKeysResponse',
          Codec.encodeGetDomainKeysResponse(resp),
        );
      }
      if (route == 'DomainKeys/get-revocations') {
        if (scenario.dropRevocationsResponse) {
          return RpcResponse.transportError(
            RpcStatus.internal,
            'fake IDP deliberately fails get-revocations',
          );
        }
        final resp = GetRevocationsResponse(revocations: revocationsForWire);
        return RpcResponse.ok(
          'GetRevocationsResponse',
          Codec.encodeGetRevocationsResponse(resp),
        );
      }
      if (route == 'LocalRp/redeem-claim-ticket') {
        return RpcResponse.ok(
          'LocalRpTicketRedemptionResponse',
          Codec.encodeLocalRpTicketRedemptionResponse(finalRedemptionResponse),
        );
      }
      return RpcResponse.transportError(
        RpcStatus.unknownServiceOrOp,
        'fake IDP has no handler for $route',
      );
    },
  );
  addTearDown(server.close);
  _lastServer = server;

  final realFingerprint = await Crypto.fingerprint(domainSigning.publicKey);
  final pinnedFingerprint = scenario.dnsFingerprintOverride ?? realFingerprint;
  final extraFingerprints =
      [
        ...scenario.extraDomainKeys.map((k) => ' fp=${k.fingerprint}'),
        if (scenario.classicalDomainKey &&
            scenario.dnsFingerprintOverride == null)
          ' fp=${await bindIdentity.fingerprint}',
      ].join();
  final dns = _FakeDnsResolver(
    'v=lk1 fp=$pinnedFingerprint$extraFingerprints',
    'v=lk1 tcp=${server.address}',
  );
  final transport = StdTransport();

  final config = CompleteLocalLoginConfig(
    keyMaterial: keyMaterial,
    pending: pending,
    encryptedToken: callback.encryptedToken,
    arrivedUrl: callback.arrivedUrl,
    now: now,
    transport: transport,
    dns: dns,
  );
  return completeLocalLogin(config);
}

/// Send the callback to a real `dart:io` HTTP server as a browser does:
/// a form POST (current IDP) or a GET with the query (previous release).
/// Returns what [readCallbackRequest] read.
Future<CallbackRequest> _deliverCallback(bool post, String token) async {
  final http = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
  final received = http.first.then((req) async {
    final read = await readCallbackRequest(
      req,
      externalUrl: post ? _callbackUrl : '$_callbackUrl?${req.uri.query}',
    );
    req.response.statusCode = 204;
    await req.response.close();
    return read;
  });
  final client = HttpClient();
  final base = 'http://127.0.0.1:${http.port}/callback';
  final HttpClientRequest req;
  if (post) {
    req = await client.postUrl(Uri.parse(base));
    req.headers.contentType = ContentType(
      'application',
      'x-www-form-urlencoded',
    );
    req.write('encrypted_token=${Uri.encodeQueryComponent(token)}');
  } else {
    req = await client.getUrl(Uri.parse('$base?encrypted_token=$token'));
  }
  await (await req.close()).drain<void>();
  client.close();
  final read = await received;
  await http.close();
  expect(read, isNotNull);
  return read!;
}

/// A claim signed with Ed25519, as a domain that has not migrated signs it.
Future<Claim> _signClaimEd25519(
  claims_impl.ClaimSpec spec,
  Uint8List seed,
) async {
  final payload = claims_impl.claimSignPayload(
    spec.claimId,
    spec.claimType,
    spec.claimValue,
    spec.userId,
    spec.subjectDomain,
    _userDomain,
    spec.expiresAt,
    spec.attestedAt,
  );
  return Claim(
    claimId: spec.claimId,
    userId: spec.userId,
    claimType: spec.claimType,
    claimValue: spec.claimValue,
    signatures: [
      ClaimSignature(
        domain: _userDomain,
        signedByKeyId: _domainKeyId,
        signature: await Crypto.signEd25519ForTesting(payload, seed),
      ),
    ],
    attestedAt: spec.attestedAt,
    createdAt: Rfc3339.wholeSeconds(DateTime.now()),
    expiresAt: spec.expiresAt,
  );
}

void main() {
  group('Flow', () {
    test('happy path returns verified login', () async {
      final result = await _runScenario(_Scenario());
      expect(result.userId, equals('user-1'));
      expect(result.userDomain, equals(_userDomain));
      expect(result.claims.length, equals(1));
      expect(result.claims[0].claimType, equals('handle'));
      expect(result.localRpFingerprint.length, equals(64));
      expect(result.domainPublicKeys.length, equals(1));
      expect(
        _lastServer!.requests,
        equals([
          'DomainKeys/get-domain-keys',
          'DomainKeys/get-revocations',
          'LocalRp/redeem-claim-ticket',
        ]),
      );
      expect(_lastServer!.lastGroup, equals('X25519MLKEM768'));
    });

    test('GET callback (previous release) still completes', () async {
      final s = _Scenario()..postCallback = false;
      final result = await _runScenario(s);
      expect(result.userId, equals('user-1'));
    });

    test('a domain still on Ed25519 is accepted before the sunset', () async {
      final s = _Scenario()..classicalDomainKey = true;
      final result = await _runScenario(s);
      expect(result.userId, equals('user-1'));
      expect(result.domainPublicKeys.single.algorithm, KeyAlgorithm.ed25519);
    }, skip: classicalAcceptedAt(DateTime.now()) ? false : 'after the sunset');

    test('wrong audience fingerprint is rejected', () async {
      final s = _Scenario();
      s.mutatePayload =
          (p) => LocalRpCallbackPayload(
            userId: p.userId,
            userDomain: p.userDomain,
            claimTicket: p.claimTicket,
            audienceFingerprint: 'b' * 64,
            callbackUrl: p.callbackUrl,
            nonce: p.nonce,
            state: p.state,
            issuedAt: p.issuedAt,
            expiresAt: p.expiresAt,
          );
      // Fails before redemption is ever attempted.
      await expectLater(_runScenario(s), throwsA(isA<LocalRpError>()));
    });

    test('wrong issuer domain is rejected', () async {
      final s = _Scenario();
      s.mutatePayload =
          (p) => LocalRpCallbackPayload(
            userId: p.userId,
            userDomain: 'attacker.test',
            claimTicket: p.claimTicket,
            audienceFingerprint: p.audienceFingerprint,
            callbackUrl: p.callbackUrl,
            nonce: p.nonce,
            state: p.state,
            issuedAt: p.issuedAt,
            expiresAt: p.expiresAt,
          );
      await expectLater(_runScenario(s), throwsA(isA<LocalRpError>()));
    });

    test('nonce mismatch is rejected', () async {
      final s = _Scenario();
      final wrongNonce = Uint8List.fromList(List<int>.filled(32, 0xEE));
      s.mutatePayload =
          (p) => LocalRpCallbackPayload(
            userId: p.userId,
            userDomain: p.userDomain,
            claimTicket: p.claimTicket,
            audienceFingerprint: p.audienceFingerprint,
            callbackUrl: p.callbackUrl,
            nonce: wrongNonce,
            state: p.state,
            issuedAt: p.issuedAt,
            expiresAt: p.expiresAt,
          );
      await expectLater(_runScenario(s), throwsA(isA<LocalRpError>()));
    });

    test('expired callback payload is rejected', () async {
      final s = _Scenario();
      s.mutatePayload = (p) {
        final n = DateTime.now().toUtc();
        return LocalRpCallbackPayload(
          userId: p.userId,
          userDomain: p.userDomain,
          claimTicket: p.claimTicket,
          audienceFingerprint: p.audienceFingerprint,
          callbackUrl: p.callbackUrl,
          nonce: p.nonce,
          state: p.state,
          issuedAt: Rfc3339.wholeSeconds(n.subtract(const Duration(hours: 2))),
          expiresAt: Rfc3339.wholeSeconds(n.subtract(const Duration(hours: 1))),
        );
      };
      await expectLater(_runScenario(s), throwsA(isA<LocalRpError>()));
    });

    test('dns fingerprint pin mismatch is rejected', () async {
      final s = _Scenario();
      s.dnsFingerprintOverride = 'c' * 64;
      // The bind proof key is not in the DNS set: the connection is closed
      // before any request goes out.
      await expectLater(
        _runScenario(s),
        throwsA(
          isA<SdkException>().having(
            (e) => e.kind,
            'kind',
            SdkExceptionKind.channelBinding,
          ),
        ),
      );
      expect(_lastServer!.requests, isEmpty);
    });

    test('revoked signing key is rejected', () async {
      final s = _Scenario();
      s.mutateDomainKey =
          (k) => DomainPublicKey(
            keyId: k.keyId,
            publicKey: k.publicKey,
            fingerprint: k.fingerprint,
            algorithm: k.algorithm,
            keyUsage: k.keyUsage,
            createdAt: k.createdAt,
            expiresAt: k.expiresAt,
            revokedAt: Rfc3339.wholeSeconds(DateTime.now().toUtc()),
            signedByKeyId: k.signedByKeyId,
            keySignature: k.keySignature,
          );
      await expectLater(_runScenario(s), throwsA(isA<LocalRpError>()));
    });

    test('tampered claim signature is rejected', () async {
      final s = _Scenario();
      s.mutateClaim = (c) {
        final sigs = List<ClaimSignature>.from(c.signatures);
        if (sigs.isNotEmpty) {
          final sig = sigs[0];
          final flipped = Uint8List.fromList(sig.signature);
          flipped[0] ^= 0xff;
          sigs[0] = ClaimSignature(
            domain: sig.domain,
            signedByKeyId: sig.signedByKeyId,
            signature: flipped,
          );
        }
        return c.copyWith(signatures: sigs);
      };
      await expectLater(_runScenario(s), throwsA(isA<ClaimError>()));
    });
  });

  group('Flow -- hostile-IDP rejections (security review fixes)', () {
    // FIX A.1: identity binding -- the ticket-redemption response carries
    // no signature of its own; it must never be trusted as-is against the
    // domain-signature-VERIFIED callback payload.
    test(
      'redemption user_id mismatch with signed payload is rejected',
      () async {
        final s = _Scenario();
        s.mutateRedemption =
            (r) => LocalRpTicketRedemptionResponse(
              userId: 'attacker-user',
              userDomain: r.userDomain,
              claims: r.claims,
              ticketExpiresAt: r.ticketExpiresAt,
            );
        final err = await _expectFatal<LocalRpError>(_runScenario(s));
        expect(err.kind, equals(LocalRpErrorKind.redemptionIdentityMismatch));
      },
    );

    test(
      'redemption user_domain mismatch with signed payload is rejected',
      () async {
        final s = _Scenario();
        s.mutateRedemption =
            (r) => LocalRpTicketRedemptionResponse(
              userId: r.userId,
              userDomain: 'attacker.test',
              claims: r.claims,
              ticketExpiresAt: r.ticketExpiresAt,
            );
        final err = await _expectFatal<LocalRpError>(_runScenario(s));
        expect(err.kind, equals(LocalRpErrorKind.redemptionIdentityMismatch));
      },
    );

    // FIX A.1.c: a validly-signed claim naming a DIFFERENT subject than the
    // domain-signed payload vouches for must never be attributed to this
    // login, even though its own signature verifies.
    test('claim user_id mismatch with signed payload is rejected', () async {
      final s = _Scenario();
      s.mutateClaim = (c) => c.copyWith(userId: 'attacker-user');
      final err = await _expectFatal<ClaimError>(_runScenario(s));
      expect(err.kind, equals(ClaimErrorKind.userIdMismatch));
    });

    // FIX A.1.d: required-claims enforcement -- empty and insufficient
    // claim sets must both be fatal, never a silent partial success.
    test('empty claims with non-empty required claims is rejected', () async {
      final s = _Scenario();
      s.claimsOverride = const [];
      final err = await _expectFatal<ClaimError>(_runScenario(s));
      expect(err.kind, equals(ClaimErrorKind.requiredClaimMissing));
    });

    test('insufficient claims missing a required type is rejected', () async {
      final s = _Scenario();
      // Two claim types are required, but the fake IDP only ever attests
      // one ('handle', built into `_runScenario`).
      s.requiredClaimsOverride = const ['handle', 'email'];
      final err = await _expectFatal<ClaimError>(_runScenario(s));
      expect(err.kind, equals(ClaimErrorKind.requiredClaimMissing));
      expect(err.detail, equals('email'));
    });

    // FIX B: revocation fetching must fail closed. A `get-revocations`
    // error must never be swallowed as "proceed unfiltered" -- the whole
    // login must fail.
    test('get-revocations RPC error fails the login closed', () async {
      final s = _Scenario();
      s.dropRevocationsResponse = true;
      // get-domain-keys succeeds, get-revocations errors -- redemption
      // must never be attempted on a "best effort" basis.
      await expectLater(_runScenario(s), throwsA(isA<SdkException>()));
    });

    // FIX B: a quorum-verified sibling revocation certificate targeting the
    // domain's callback-signing key must be applied BEFORE that key is
    // trusted for anything -- regardless of `recentRevocationsAvailable`.
    test('certificate-revoked signing key is rejected', () async {
      final now = DateTime.now().toUtc();
      final sibling1 = await Crypto.generateMlDsa65KeyPair();
      final sibling2 = await Crypto.generateMlDsa65KeyPair();
      const sibling1KeyId = 'sibling-key-1';
      const sibling2KeyId = 'sibling-key-2';
      final sibling1Key = DomainPublicKey(
        keyId: sibling1KeyId,
        publicKey: sibling1.publicKey,
        fingerprint: await Crypto.fingerprint(sibling1.publicKey),
        algorithm: KeyAlgorithm.mlDsa65,
        keyUsage: KeyUsage.sign,
        createdAt: Rfc3339.wholeSeconds(now.subtract(const Duration(days: 30))),
        expiresAt: Rfc3339.wholeSeconds(now.add(const Duration(days: 365))),
      );
      final sibling2Key = DomainPublicKey(
        keyId: sibling2KeyId,
        publicKey: sibling2.publicKey,
        fingerprint: await Crypto.fingerprint(sibling2.publicKey),
        algorithm: KeyAlgorithm.mlDsa65,
        keyUsage: KeyUsage.sign,
        createdAt: Rfc3339.wholeSeconds(now.subtract(const Duration(days: 30))),
        expiresAt: Rfc3339.wholeSeconds(now.add(const Duration(days: 365))),
      );

      final s = _Scenario();
      // Two sibling signing keys, both DNS-pinned alongside the real
      // callback-signing key (needed to satisfy revocation.revocationQuorum
      // == 2).
      s.extraDomainKeys = [sibling1Key, sibling2Key];
      // `revocationsBuilder` runs (inside `_runScenario`) right after the
      // real callback-signing key is built -- it's the only place this
      // test learns that key's actual key id/fingerprint, and unlike
      // `mutateDomainKey` it's allowed to be async, so the quorum-verified
      // revocation certificate targeting it can be signed here.
      s.revocationsBuilder = (domainKey) async {
        final revokedAt = Rfc3339.wholeSeconds(now);
        final payload = revocation_impl.revocationPayload(
          domainKey.keyId,
          domainKey.fingerprint,
          Rfc3339.signedSeconds(revokedAt)!,
          _userDomain,
        );
        final sig1 = await Crypto.signMlDsa65(payload, sibling1.privateKeySeed);
        final sig2 = await Crypto.signMlDsa65(payload, sibling2.privateKeySeed);
        return [
          RevocationCertificate(
            targetKeyId: domainKey.keyId,
            targetFingerprint: domainKey.fingerprint,
            revokedAt: revokedAt,
            signatures: [
              ClaimSignature(
                domain: _userDomain,
                signedByKeyId: sibling1KeyId,
                signature: sig1,
              ),
              ClaimSignature(
                domain: _userDomain,
                signedByKeyId: sibling2KeyId,
                signature: sig2,
              ),
            ],
          ),
        ];
      };
      // Fails at envelope verification (the signing key was just revoked
      // out of the trusted set) -- redemption is never attempted.
      final err = await _expectFatal<LocalRpError>(_runScenario(s));
      expect(err.kind, equals(LocalRpErrorKind.keyNotFound));
    });
  });
}

/// Awaits [future], asserting it throws an instance of [T], and returns
/// that instance (so the test can assert on its specific `kind`/`detail`
/// rather than merely "some error was thrown").
Future<T> _expectFatal<T extends Object>(Future<Object?> future) async {
  try {
    await future;
  } catch (e) {
    expect(e, isA<T>());
    return e as T;
  }
  fail('expected $T to be thrown, but the future completed successfully');
}
