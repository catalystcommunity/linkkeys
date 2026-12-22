<?php

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

use LinkKeys\LocalRp\Crypto;
use LinkKeys\LocalRp\GenerateLocalRpIdentityConfig;
use LinkKeys\LocalRp\Identity;
use LinkKeys\LocalRp\Wire;

TestKit::test('identity.generate_defaults_both_suites_and_ten_year_lifetime', function () {
    $now = new \DateTimeImmutable('2026-01-01T00:00:00+00:00');
    $material = Identity::generateLocalRpIdentity(new GenerateLocalRpIdentityConfig('Test App', $now));
    TestKit::assertEquals(64, strlen($material->fingerprint));
    TestKit::assertEquals(Crypto::fingerprint($material->signingPublicKey), $material->fingerprint);

    $descriptor = Wire::decodeLocalRpDescriptor($material->descriptor->descriptor);
    TestKit::assertEquals('Test App', $descriptor->appName);
    TestKit::assertEquals(Crypto::allSupportedAeadSuites(), $descriptor->supportedSuites);
    // 3650 DAYS (not calendar years) from 2026-01-01, matching
    // `DEFAULT_LIFETIME_DAYS`'s literal day-count semantics (mirroring the
    // Rust reference's `Duration::days(3650)`).
    TestKit::assertEquals('2035-12-30T00:00:00Z', $descriptor->expiresAt);
});

TestKit::test('identity.generate_rejects_empty_app_name', function () {
    $now = new \DateTimeImmutable('now');
    TestKit::assertThrows(fn () => Identity::generateLocalRpIdentity(new GenerateLocalRpIdentityConfig('', $now)));
});

TestKit::test('identity.generate_rejects_empty_suite_list', function () {
    $now = new \DateTimeImmutable('now');
    TestKit::assertThrows(fn () => Identity::generateLocalRpIdentity(new GenerateLocalRpIdentityConfig('Test App', $now, null, [])));
});

TestKit::test('identity.signing_and_encryption_key_byte_round_trips', function () {
    $key = str_repeat("\x07", 32);
    TestKit::assertEquals($key, Identity::signingKeyFromBytes(Identity::signingKeyToBytes($key)));
    TestKit::assertEquals($key, Identity::encryptionKeyFromBytes(Identity::encryptionKeyToBytes($key)));
    TestKit::assertThrows(fn () => Identity::signingKeyFromBytes(str_repeat("\x00", 31)));
    TestKit::assertThrows(fn () => Identity::encryptionKeyFromBytes(str_repeat("\x00", 33)));
});

TestKit::test('identity.fingerprint_string_round_trip_validates_hex', function () {
    $now = new \DateTimeImmutable('now');
    $material = Identity::generateLocalRpIdentity(new GenerateLocalRpIdentityConfig('Test App', $now));
    $s = Identity::fingerprintToString($material->fingerprint);
    TestKit::assertEquals($material->fingerprint, Identity::fingerprintFromString($s));
    TestKit::assertThrows(fn () => Identity::fingerprintFromString('not-hex'));
    TestKit::assertThrows(fn () => Identity::fingerprintFromString(str_repeat('a', 63)));
});

TestKit::test('identity.bundle_byte_round_trip', function () {
    $now = new \DateTimeImmutable('now');
    $material = Identity::generateLocalRpIdentity(new GenerateLocalRpIdentityConfig('Test App', $now));
    $bytes = Identity::localRpIdentityToBytes($material);
    $roundTripped = Identity::localRpIdentityFromBytes($bytes);
    TestKit::assertEquals($material->signingPrivateKey, $roundTripped->signingPrivateKey);
    TestKit::assertEquals($material->signingPublicKey, $roundTripped->signingPublicKey);
    TestKit::assertEquals($material->encryptionPrivateKey, $roundTripped->encryptionPrivateKey);
    TestKit::assertEquals($material->encryptionPublicKey, $roundTripped->encryptionPublicKey);
    TestKit::assertEquals($material->fingerprint, $roundTripped->fingerprint);
    TestKit::assertEquals($material->descriptor->descriptor, $roundTripped->descriptor->descriptor);
    TestKit::assertEquals($material->descriptor->signature, $roundTripped->descriptor->signature);
});

TestKit::test('identity.bundle_rejects_bad_magic_and_truncation', function () {
    $now = new \DateTimeImmutable('now');
    $material = Identity::generateLocalRpIdentity(new GenerateLocalRpIdentityConfig('Test App', $now));
    $bytes = Identity::localRpIdentityToBytes($material);
    $tampered = $bytes;
    $tampered[0] = chr(ord($tampered[0]) ^ 0xff);
    TestKit::assertThrows(fn () => Identity::localRpIdentityFromBytes($tampered));

    TestKit::assertThrows(fn () => Identity::localRpIdentityFromBytes(substr($bytes, 0, 10)));
});

/** A bundle as an SDK before the post-quantum release wrote it: `LKI1`, Ed25519 + X25519 seeds. */
function classicalBundle(string $edSeed, string $xSeed): string
{
    $edPublic = sodium_crypto_sign_publickey(sodium_crypto_sign_seed_keypair($edSeed));
    $descriptor = \LinkKeys\LocalRp\Cbor::encodeMap([
        'app_name' => 'Old App',
        'signing_public_key' => \LinkKeys\LocalRp\Cbor::bytes($edPublic),
        'encryption_public_key' => \LinkKeys\LocalRp\Cbor::bytes(sodium_crypto_scalarmult_base($xSeed)),
        'fingerprint' => hash('sha256', $edPublic),
        'supported_suites' => [1],
        'created_at' => \LinkKeys\LocalRp\Time::toWire('2025-01-01T00:00:00Z'),
        'expires_at' => \LinkKeys\LocalRp\Time::toWire('2035-01-01T00:00:00Z'),
    ]);
    $signed = \LinkKeys\LocalRp\Cbor::encodeMap([
        'descriptor' => \LinkKeys\LocalRp\Cbor::bytes($descriptor),
        'signature' => \LinkKeys\LocalRp\Cbor::bytes(str_repeat("\x00", 64)),
    ]);
    return 'LKI1' . $edSeed . $xSeed . pack('N', strlen($signed)) . $signed;
}

TestKit::test('identity.generate_makes_ml_dsa_65_and_x_wing_keys', function () {
    $material = Identity::generateLocalRpIdentity(new GenerateLocalRpIdentityConfig('Test App', new \DateTimeImmutable('now')));
    $descriptor = Wire::decodeLocalRpDescriptor($material->descriptor->descriptor);
    TestKit::assertEquals('ml_dsa_65', $descriptor->signingAlgorithm);
    TestKit::assertEquals('x_wing', $descriptor->encryptionAlgorithm);
    TestKit::assertEquals(1952, strlen($material->signingPublicKey));
    TestKit::assertEquals(1216, strlen($material->encryptionPublicKey));
    TestKit::assertEquals(32, strlen($material->signingPrivateKey));
    TestKit::assertEquals(32, strlen($material->encryptionPrivateKey));
    TestKit::assertEquals('LKI2', substr(Identity::localRpIdentityToBytes($material), 0, 4));
});

TestKit::test('identity.classical_bundle_is_refused_by_from_bytes', function () {
    try {
        Identity::localRpIdentityFromBytes(classicalBundle(str_repeat("\x01", 32), str_repeat("\x02", 32)));
        throw new \RuntimeException('expected ClassicalIdentityError');
    } catch (\LinkKeys\LocalRp\ClassicalIdentityError $e) {
        TestKit::assertTrue(true);
    }
});

TestKit::test('identity.load_rekeys_a_classical_bundle_and_reports_the_old_fingerprint', function () {
    $edSeed = str_repeat("\x01", 32);
    $old = classicalBundle($edSeed, str_repeat("\x02", 32));
    $copy = $old;
    $now = new \DateTimeImmutable('2026-12-21T00:00:00Z');
    $loaded = Identity::loadLocalRpIdentity($old, new GenerateLocalRpIdentityConfig('Old App', $now));
    $oldFingerprint = hash('sha256', sodium_crypto_sign_publickey(sodium_crypto_sign_seed_keypair($edSeed)));
    TestKit::assertEquals($oldFingerprint, $loaded->replacedFingerprint);
    TestKit::assertTrue($loaded->identity->fingerprint !== $oldFingerprint, 'new fingerprint');
    TestKit::assertEquals($copy, $old, 'the old bundle is not changed');
    // The new identity is post-quantum, its descriptor verifies, and its
    // bundle loads again without a re-key.
    $descriptor = \LinkKeys\LocalRp\LocalRp::verifyLocalRpDescriptor($loaded->identity->descriptor, $now, 300);
    TestKit::assertEquals('ml_dsa_65', $descriptor->signingAlgorithm);
    TestKit::assertEquals('Old App', $descriptor->appName);
    $again = Identity::loadLocalRpIdentity(Identity::localRpIdentityToBytes($loaded->identity), new GenerateLocalRpIdentityConfig('unused', $now));
    TestKit::assertTrue($again->replacedFingerprint === null, 'no second re-key');
    TestKit::assertEquals($loaded->identity->fingerprint, $again->identity->fingerprint);
});

TestKit::test('identity.load_never_replaces_a_damaged_bundle', function () {
    $now = new \DateTimeImmutable('now');
    $material = Identity::generateLocalRpIdentity(new GenerateLocalRpIdentityConfig('Test App', $now));
    $bytes = Identity::localRpIdentityToBytes($material);
    $config = new GenerateLocalRpIdentityConfig('Test App', $now);
    TestKit::assertThrows(fn () => Identity::loadLocalRpIdentity('XXXX' . substr($bytes, 4), $config), 'bad magic');
    TestKit::assertThrows(fn () => Identity::loadLocalRpIdentity(substr($bytes, 0, 20), $config), 'truncated');
    // A seed that does not match the descriptor is damage, not an old format.
    $swapped = $bytes;
    $swapped[5] = chr(ord($swapped[5]) ^ 1);
    TestKit::assertThrows(fn () => Identity::loadLocalRpIdentity($swapped, $config), 'mismatched seed');
});

TestKit::test('identity.check_expirations_thresholds', function () {
    $now = new \DateTimeImmutable('2026-01-01T00:00:00+00:00');
    $material = Identity::generateLocalRpIdentity(new GenerateLocalRpIdentityConfig('Test App', $now, null, null, 100));
    $status = Identity::checkExpirations($material, $now);
    TestKit::assertEquals('notice', $status->level);

    $farFuture = $now->add(new \DateInterval('P200D'));
    $expired = Identity::checkExpirations($material, $farFuture);
    TestKit::assertEquals('expired', $expired->level);
});

exit(TestKit::summary('IdentityTest') === 0 ? 0 : 1);
