<?php

declare(strict_types=1);

require_once __DIR__ . '/../bootstrap.php';

use LinkKeys\LocalRp\Crypto;
use LinkKeys\LocalRp\Pq;

$vectors = loadJson(__DIR__ . '/../../../conformance/keys.json');

TestKit::test('keys.local_rp.signing.seed_derives_public_key_and_fingerprint', function () use ($vectors) {
    $k = $vectors['local_rp']['signing'];
    $seed = hexToBytes($k['seed_hex']);
    TestKit::assertEquals(hexToBytes($k['private_key_hex']), $seed, 'seed == private_key for ML-DSA-65');
    $pub = Crypto::signingPublicKey(Crypto::ALGORITHM_ML_DSA_65, $seed);
    TestKit::assertEquals(Pq::ML_DSA_65_PUBLIC_KEY_LEN, strlen($pub));
    TestKit::assertEquals(hexToBytes($k['public_key_hex']), $pub);
    TestKit::assertEquals($k['fingerprint_hex'], Crypto::fingerprint($pub));
});

TestKit::test('keys.local_rp.encryption.seed_derives_x_wing_public_key', function () use ($vectors) {
    $k = $vectors['local_rp']['encryption'];
    $pub = Crypto::kemPublicKey(Crypto::KEM_X_WING, hexToBytes($k['private_key_hex']));
    TestKit::assertEquals(Pq::X_WING_PUBLIC_KEY_LEN, strlen($pub));
    TestKit::assertEquals(hexToBytes($k['public_key_hex']), $pub);
});

TestKit::test('keys.domain_signing_key.seed_derives_public_key_and_fingerprint', function () use ($vectors) {
    $k = $vectors['domain_signing_key'];
    $pub = Crypto::signingPublicKey(Crypto::ALGORITHM_ML_DSA_65, hexToBytes($k['seed_hex']));
    TestKit::assertEquals(hexToBytes($k['public_key_hex']), $pub);
    TestKit::assertEquals($k['fingerprint_hex'], Crypto::fingerprint($pub));
});

TestKit::test('keys.domain_encryption_recipient.seed_derives_x_wing_public_key', function () use ($vectors) {
    $k = $vectors['domain_encryption_recipient'];
    $pub = Crypto::kemPublicKey(Crypto::KEM_X_WING, hexToBytes($k['private_key_hex']));
    TestKit::assertEquals(hexToBytes($k['public_key_hex']), $pub);
});

exit(TestKit::summary('KeysTest') === 0 ? 0 : 1);
