<?php

declare(strict_types=1);

require_once __DIR__ . '/../bootstrap.php';

use Csilgen\Generated\ChannelBindingRole;
use Csilgen\Generated\ChannelBindRequest;
use LinkKeys\LocalRp\CborException;
use LinkKeys\LocalRp\ChannelBinding;
use LinkKeys\LocalRp\ChannelBindingError;
use LinkKeys\LocalRp\Crypto;
use LinkKeys\LocalRp\TlsSession;

/** `sdks/local-rp/conformance/channel_binding.json`: every positive and negative case. */

$v = loadJson(__DIR__ . '/../../../conformance/channel_binding.json');
$exporter = hexToBytes($v['exporter_hex']);
$otherExporter = hexToBytes($v['negative']['other_exporter_hex']);
$fp = $v['server_fingerprint'];

TestKit::test('channel_binding.constants', function () use ($v) {
    TestKit::assertEquals($v['tag'], ChannelBinding::TAG);
    TestKit::assertEquals(implode('', array_map('chr', $v['exporter_label'])), TlsSession::EXPORTER_LABEL);
    TestKit::assertEquals($v['exporter_len'], TlsSession::EXPORTER_LEN);
    TestKit::assertTrue($v['exporter_context'] === null, 'no exporter context');
    TestKit::assertEquals($v['roles']['server'], ChannelBindingRole::toNumber(ChannelBindingRole::SERVER));
    TestKit::assertEquals($v['roles']['client'], ChannelBindingRole::toNumber(ChannelBindingRole::CLIENT));
});

TestKit::test('channel_binding.payload_bytes', function () use ($v, $exporter) {
    TestKit::assertEquals(hexToBytes($v['server_payload_hex']), ChannelBinding::bindingPayload($v['domain'], ChannelBindingRole::SERVER, $exporter));
    TestKit::assertEquals(hexToBytes($v['client_payload_hex']), ChannelBinding::bindingPayload($v['domain'], ChannelBindingRole::CLIENT, $exporter));
});

TestKit::test('channel_binding.bind_request_bytes', function () use ($v) {
    TestKit::assertEquals(hexToBytes($v['bind_request_cbor_hex']), ChannelBinding::encodeBindRequest(new ChannelBindRequest(['client_proof' => null])));
});

TestKit::test('channel_binding.bind_response_decodes_and_proof_verifies', function () use ($v, $exporter, $fp) {
    $response = ChannelBinding::decodeBindResponse(hexToBytes($v['bind_response_cbor_hex']));
    TestKit::assertTrue($response->clientDomain === null, 'client_domain is null');
    $proof = $response->serverProof;
    TestKit::assertEquals($v['domain'], $proof->domain);
    TestKit::assertEquals(ChannelBindingRole::SERVER, $proof->role);
    TestKit::assertEquals(Crypto::ALGORITHM_ML_DSA_65, $proof->algorithm);
    TestKit::assertEquals(hexToBytes($v['server_public_key_hex']), $proof->publicKey);
    TestKit::assertEquals(hexToBytes($v['server_signature_hex']), $proof->signature);
    TestKit::assertEquals($fp, Crypto::fingerprint($proof->publicKey));
    TestKit::assertEquals($v['domain'], ChannelBinding::verifyProof($proof, ChannelBindingRole::SERVER, null, $exporter, [str_repeat('00', 32), $fp]));
    // The expected domain and the fingerprints compare case-insensitively.
    TestKit::assertEquals($v['domain'], ChannelBinding::verifyProof($proof, ChannelBindingRole::SERVER, strtoupper($v['domain']), $exporter, [strtoupper($fp)]));
});

$refuse = function (string $name, callable $fn): void {
    TestKit::test("channel_binding.negative.{$name}", function () use ($fn) {
        try {
            $fn();
        } catch (ChannelBindingError | CborException $e) {
            return;
        }
        throw new \RuntimeException('expected the proof to be refused');
    });
};
$proof = fn () => ChannelBinding::decodeBindResponse(hexToBytes($v['bind_response_cbor_hex']))->serverProof;

$refuse('relayed_session_other_exporter', fn () => ChannelBinding::verifyProof($proof(), ChannelBindingRole::SERVER, null, $otherExporter, [$fp]));
$refuse('wrong_role_expected_client', fn () => ChannelBinding::verifyProof($proof(), ChannelBindingRole::CLIENT, null, $exporter, [$fp]));
$refuse('server_signature_relabelled_as_client', function () use ($proof, $exporter, $fp) {
    $p = $proof();
    $p->role = ChannelBindingRole::CLIENT;
    ChannelBinding::verifyProof($p, ChannelBindingRole::CLIENT, null, $exporter, [$fp]);
});
$refuse('fingerprint_not_in_dns_set', fn () => ChannelBinding::verifyProof($proof(), ChannelBindingRole::SERVER, null, $exporter, [str_repeat('ab', 32)]));
$refuse('empty_dns_set', fn () => ChannelBinding::verifyProof($proof(), ChannelBindingRole::SERVER, null, $exporter, []));
$refuse('wrong_expected_domain', fn () => ChannelBinding::verifyProof($proof(), ChannelBindingRole::SERVER, 'other.example', $exporter, [$fp]));
$refuse('other_domain_in_proof', function () use ($proof, $exporter, $fp) {
    $p = $proof();
    $p->domain = 'other.example';
    ChannelBinding::verifyProof($p, ChannelBindingRole::SERVER, null, $exporter, [$fp]);
});
$refuse('kem_algorithm_refused', function () use ($proof, $exporter, $fp) {
    $p = $proof();
    $p->algorithm = Crypto::KEM_X_WING;
    ChannelBinding::verifyProof($p, ChannelBindingRole::SERVER, null, $exporter, [$fp]);
});
$refuse('tampered_signature', function () use ($proof, $exporter, $fp) {
    $p = $proof();
    $p->signature[0] = chr(ord($p->signature[0]) ^ 1);
    ChannelBinding::verifyProof($p, ChannelBindingRole::SERVER, null, $exporter, [$fp]);
});
$refuse('response_without_server_proof', fn () => ChannelBinding::decodeBindResponse(hexToBytes('a0')));

exit(TestKit::summary('ChannelBindingVectorsTest') === 0 ? 0 : 1);
