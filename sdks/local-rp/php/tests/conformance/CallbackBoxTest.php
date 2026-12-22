<?php

declare(strict_types=1);

require_once __DIR__ . '/../bootstrap.php';

use Csilgen\Generated\LocalRpEncryptedCallback;
use LinkKeys\LocalRp\Crypto;
use LinkKeys\LocalRp\LocalRp;
use LinkKeys\LocalRp\LocalRpError;
use LinkKeys\LocalRp\Wire;

$vectors = loadJson(__DIR__ . '/../../../conformance/callback_box.json');

foreach ($vectors['positive_cases'] as $case) {
    TestKit::test('callback_box.positive.' . $case['suite'], function () use ($case) {
        $encrypted = new LocalRpEncryptedCallback([
            'header' => hexToBytes($case['header_cbor_hex']),
            'ciphertext' => hexToBytes($case['ciphertext_hex']),
        ]);
        $decryptKey = hexToBytes($case['decrypt_private_key_hex']);
        $allowedSuites = $case['allowed_suites'];

        [$header, $signedPayload] = LocalRp::openLocalRpCallback($encrypted, $decryptKey, $allowedSuites);

        TestKit::assertEquals($case['suite'], $header->suite);
        TestKit::assertEquals($case['fingerprint'], $header->fingerprint);
        TestKit::assertEquals(hexToBytes($case['nonce_hex']), $header->nonce);
        TestKit::assertEquals(hexToBytes($case['state_hex']), $header->state);

        $expectedSignedPayload = Wire::decodeSignedLocalRpCallbackPayload(hexToBytes($case['plaintext_cbor_hex']));
        TestKit::assertEquals($expectedSignedPayload->payload, $signedPayload->payload);
        TestKit::assertEquals($expectedSignedPayload->signingKeyId, $signedPayload->signingKeyId);
        TestKit::assertEquals($expectedSignedPayload->signature, $signedPayload->signature);

        // Independent HKDF/AAD-context check (README: "publish so you can
        // unit-test your own HKDF derivation independent of a full decrypt").
        // The KEM step alone: decapsulation gives the published shared secret.
        TestKit::assertEquals($case['kem'], $header->kem);
        TestKit::assertEquals(hexToBytes($case['kem_ciphertext_hex']), $header->kemCiphertext);
        [$sharedSecret, $recipientPublic] = Crypto::kemDecapsulate($case['kem'], hexToBytes($case['kem_ciphertext_hex']), $decryptKey);
        TestKit::assertEquals(hexToBytes($case['kem_shared_secret_hex']), $sharedSecret, 'kem_shared_secret_hex mismatch');
        TestKit::assertEquals(hexToBytes($case['recipient_public_key_hex']), $recipientPublic);

        [, $kdfContext] = LocalRp::localRpCallbackKdf(
            $case['suite'],
            $case['kem'],
            hexToBytes($case['kem_ciphertext_hex']),
            hexToBytes($case['recipient_public_key_hex']),
            $sharedSecret
        );
        TestKit::assertEquals(hexToBytes($case['kdf_context_hex']), $kdfContext, 'kdf_context_hex mismatch');
        $expectedAad = hexToBytes($case['kdf_context_hex']) . hexToBytes($case['header_cbor_hex']);
        TestKit::assertEquals(hexToBytes($case['aad_hex']), $expectedAad, 'aad_hex mismatch');

        // Seal with the vector's fixed KEM randomness and nonce: the header
        // and ciphertext must come out byte-identical.
        $resealed = LocalRp::sealLocalRpCallback(
            $signedPayload,
            $case['suite'],
            hexToBytes($case['recipient_public_key_hex']),
            $case['fingerprint'],
            hexToBytes($case['nonce_hex']),
            hexToBytes($case['state_hex']),
            $header->issuedAt,
            $header->expiresAt,
            hexToBytes($case['kem_randomness_hex']),
            hexToBytes($case['aead_nonce_hex'])
        );
        $roundTrip = LocalRp::openLocalRpCallback($resealed, $decryptKey, $allowedSuites);
        TestKit::assertEquals($signedPayload->payload, $roundTrip[1]->payload, 'reseal round trip');
        TestKit::assertEquals(hexToBytes($case['header_cbor_hex']), $resealed->header, 'deterministic header bytes');
        TestKit::assertEquals(hexToBytes($case['ciphertext_hex']), $resealed->ciphertext, 'deterministic ciphertext');
    });
}

foreach ($vectors['negative_cases'] as $case) {
    TestKit::test('callback_box.negative.' . $case['name'], function () use ($case) {
        $encrypted = new LocalRpEncryptedCallback([
            'header' => hexToBytes($case['header_cbor_hex']),
            'ciphertext' => hexToBytes($case['ciphertext_hex']),
        ]);
        $decryptKey = hexToBytes($case['decrypt_private_key_hex']);
        $allowedSuites = $case['allowed_suites'];

        TestKit::assertThrows(function () use ($encrypted, $decryptKey, $allowedSuites) {
            LocalRp::openLocalRpCallback($encrypted, $decryptKey, $allowedSuites);
        }, $case['name'] . ' should fail: ' . ($case['description'] ?? ''));
    });
}

exit(TestKit::summary('CallbackBoxTest') === 0 ? 0 : 1);
