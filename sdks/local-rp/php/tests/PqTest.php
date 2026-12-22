<?php

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

use LinkKeys\LocalRp\Crypto;
use LinkKeys\LocalRp\DecryptionFailedError;
use LinkKeys\LocalRp\Pq;
use LinkKeys\LocalRp\UnsupportedAlgorithmError;
use LinkKeys\LocalRp\VerificationFailedError;

/**
 * The post-quantum primitives against published known answers
 * (`tests/fixtures/pq_known_answers.json`, a copy of the subset of
 * `crates/liblinkkeys/tests/data/pq_known_answers.json` this SDK uses), plus
 * the classical sunset rule.
 */

$kat = loadJson(__DIR__ . '/fixtures/pq_known_answers.json');

foreach ($kat['ml_dsa_65_keygen']['cases'] as $i => $c) {
    TestKit::test("pq.ml_dsa_65_keygen.{$i}", function () use ($c) {
        TestKit::assertEquals(strtolower($c['pk']), bin2hex(Pq::mlDsa65PublicKey(hex2bin($c['seed']))));
    });
}

foreach ($kat['ml_dsa_65_sigver_empty_context']['cases'] as $c) {
    TestKit::test("pq.ml_dsa_65_sigver.{$c['tcId']}", function () use ($c) {
        TestKit::assertEquals($c['testPassed'], Pq::mlDsa65Verify(hex2bin($c['message']), hex2bin($c['signature']), hex2bin($c['pk'])));
    });
}

foreach ($kat['x_wing']['cases'] as $i => $c) {
    TestKit::test("pq.x_wing.{$i}", function () use ($c) {
        $pk = Pq::xWingPublicKey(hex2bin($c['sk']));
        TestKit::assertEquals($c['pk'], bin2hex($pk), 'public key');
        [$ct, $ss] = Pq::xWingEncapsulate($pk, hex2bin($c['eseed']));
        TestKit::assertEquals($c['ct'], bin2hex($ct), 'ciphertext');
        TestKit::assertEquals($c['ss'], bin2hex($ss), 'encapsulated secret');
        [$ss2, $pk2] = Pq::xWingDecapsulate(hex2bin($c['ct']), hex2bin($c['sk']));
        TestKit::assertEquals($c['ss'], bin2hex($ss2), 'decapsulated secret');
        TestKit::assertEquals($pk, $pk2);
    });
}

TestKit::test('pq.x_wing_random_round_trip_and_wrong_key', function () {
    [$pk, $sk] = Pq::xWingGenerate();
    [$ct, $ss] = Pq::xWingEncapsulate($pk);
    TestKit::assertEquals(Pq::X_WING_CIPHERTEXT_LEN, strlen($ct));
    TestKit::assertEquals($ss, Pq::xWingDecapsulate($ct, $sk)[0]);
    [, $other] = Pq::xWingGenerate();
    TestKit::assertTrue(Pq::xWingDecapsulate($ct, $other)[0] !== $ss, 'implicit rejection gives another secret');
});

TestKit::test('pq.x_wing_rejects_bad_ciphertexts', function () {
    [$pk, $sk] = Pq::xWingGenerate();
    [$ct] = Pq::xWingEncapsulate($pk);
    foreach ([substr($ct, 0, -1), $ct . "\x00", str_repeat("\x00", 32)] as $bad) {
        TestKit::assertThrows(fn () => Pq::xWingDecapsulate($bad, $sk), 'wrong length');
    }
    // An all-zero X25519 part is non-contributory.
    try {
        Pq::xWingDecapsulate(substr($ct, 0, 1088) . str_repeat("\x00", 32), $sk);
        throw new \RuntimeException('expected a refusal');
    } catch (DecryptionFailedError $e) {
        TestKit::assertTrue(str_contains($e->getMessage(), 'non-contributory'), $e->getMessage());
    }
});

TestKit::test('pq.ml_dsa_65_signing_is_hedged_and_verifies', function () {
    [$pk, $sk] = Pq::mlDsa65Generate();
    $a = Pq::mlDsa65Sign('m', $sk);
    $b = Pq::mlDsa65Sign('m', $sk);
    TestKit::assertTrue($a !== $b, 'two hedged signatures differ');
    TestKit::assertTrue(Pq::mlDsa65Verify('m', $a, $pk) && Pq::mlDsa65Verify('m', $b, $pk));
    TestKit::assertFalse(Pq::mlDsa65Verify('n', $a, $pk));
    TestKit::assertFalse(Pq::mlDsa65Verify('m', substr($a, 1), $pk), 'short signature');
    TestKit::assertFalse(Pq::mlDsa65Verify('m', $a, substr($pk, 1)), 'short key');
    TestKit::assertEquals(Pq::mlDsa65SignDeterministic('m', $sk), Pq::mlDsa65SignDeterministic('m', $sk));
});

TestKit::test('crypto.ed25519_verifies_only_before_the_classical_sunset', function () {
    $kp = sodium_crypto_sign_seed_keypair(str_repeat("\x07", 32));
    $pk = sodium_crypto_sign_publickey($kp);
    $sig = sodium_crypto_sign_detached('m', sodium_crypto_sign_secretkey($kp));
    $before = (new \DateTimeImmutable('@' . (Crypto::CLASSICAL_SUNSET_UNIX - 1)));
    $at = (new \DateTimeImmutable('@' . Crypto::CLASSICAL_SUNSET_UNIX));
    TestKit::assertDoesNotThrow(fn () => Crypto::verifyWithAlgorithm(Crypto::ALGORITHM_ED25519, 'm', $sig, $pk, $before));
    TestKit::assertThrows(fn () => Crypto::verifyWithAlgorithm(Crypto::ALGORITHM_ED25519, 'n', $sig, $pk, $before));
    try {
        Crypto::verifyWithAlgorithm(Crypto::ALGORITHM_ED25519, 'm', $sig, $pk, $at);
        throw new \RuntimeException('expected the sunset to refuse Ed25519');
    } catch (UnsupportedAlgorithmError $e) {
        TestKit::assertTrue(true);
    }
    TestKit::assertEquals([Crypto::ALGORITHM_ML_DSA_65], Crypto::allSupportedSigningAlgorithms($at));
    TestKit::assertEquals([Crypto::ALGORITHM_ML_DSA_65, Crypto::ALGORITHM_ED25519], Crypto::allSupportedSigningAlgorithms($before));
});

TestKit::test('crypto.no_new_classical_signatures_and_kems_are_not_signers', function () {
    TestKit::assertThrows(fn () => Crypto::signWithAlgorithm(Crypto::ALGORITHM_ED25519, 'm', str_repeat("\x01", 32)));
    TestKit::assertThrows(fn () => Crypto::resolveAndVerify(Crypto::KEM_X_WING, 'm', '', ''));
    TestKit::assertThrows(fn () => Crypto::verifyWithAlgorithm(Crypto::ALGORITHM_ML_DSA_65, 'm', str_repeat("\x00", 3309), str_repeat("\x00", 1952)), 'bad signature');
});

exit(TestKit::summary('PqTest') === 0 ? 0 : 1);
