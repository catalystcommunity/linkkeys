<?php

declare(strict_types=1);

/**
 * A real TLS 1.3 test server for ChannelBindingTest.php, run as a separate
 * OS process (PHP CLI has no threads). It speaks the server side of the
 * LinkKeys channel binding (docs/post-quantum-migration.md §2.1) with the
 * SDK's own OpenSSL binding.
 *
 * Usage: php binding_server.php <cert.pem> <key.pem> <domain> <seedHex> <mode>
 *
 * Modes (how the server answers `Handshake/bind`):
 * - `good`           a correct proof over this session's exporter
 * - `relayed`        a correct proof, but over another exporter value (what
 *                    a man in the middle that relays a proof can send)
 * - `wrong_role`     a proof with role `client`
 * - `client_domain`  a correct proof, plus a client domain the client did
 *                    not prove
 * - `error`          a non-zero status
 *
 * The server prints `PORT <n>` when it listens. For each connection it
 * prints one line `CONN <bind-status> <requests>`: the frames after the
 * bind frame, as `service/op` separated by `,` (`-` when there are none).
 * Requests after the bind get status 0 and their own payload back.
 */

require_once __DIR__ . '/../bootstrap.php';

use Csilgen\Generated\ChannelBindingRole;
use Csilgen\Generated\ChannelBindResponse;
use LinkKeys\LocalRp\Cbor;
use LinkKeys\LocalRp\CborBytes;
use LinkKeys\LocalRp\ChannelBinding;
use LinkKeys\LocalRp\Pq;
use LinkKeys\LocalRp\TlsSession;

[, $certPath, $keyPath, $domain, $seedHex, $mode] = $argv;
$seed = hex2bin($seedHex);
$publicKey = Pq::mlDsa65PublicKey($seed);

function readFrame(TlsSession $tls): ?string
{
    $buf = '';
    while (strlen($buf) < 4) {
        $chunk = $tls->read(4 - strlen($buf));
        if ($chunk === '') {
            return null;
        }
        $buf .= $chunk;
    }
    $len = unpack('N', $buf)[1];
    $body = '';
    while (strlen($body) < $len) {
        $chunk = $tls->read($len - strlen($body));
        if ($chunk === '') {
            return null;
        }
        $body .= $chunk;
    }
    return $body;
}

function writeResponse(TlsSession $tls, int $status, string $payload, ?string $error = null): void
{
    $out = ['v' => 1, 'status' => $status, 'payload' => Cbor::tag(24, Cbor::bytes($payload))];
    if ($error !== null) {
        $out['error'] = $error;
    }
    $bytes = Cbor::encode($out);
    $tls->write(pack('N', strlen($bytes)) . $bytes);
}

/** @return array{0: string, 1: string, 2: string} [service, op, payload] */
function parseRequest(string $frame): array
{
    $req = Cbor::decode($frame);
    $tag = $req['payload'];
    $payload = $tag->value instanceof CborBytes ? $tag->value->data : (string) $tag->value;
    return [(string) $req['service'], (string) $req['op'], $payload];
}

$server = stream_socket_server('tcp://127.0.0.1:0', $errno, $errstr);
if ($server === false) {
    fwrite(STDERR, "server bind failed: {$errstr} ({$errno})\n");
    exit(1);
}
$name = stream_socket_get_name($server, false);
fwrite(STDOUT, 'PORT ' . substr($name, strrpos($name, ':') + 1) . "\n");
fflush(STDOUT);

while (true) {
    $conn = @stream_socket_accept($server, 60);
    if ($conn === false) {
        break;
    }
    stream_set_timeout($conn, 10);
    $bindStatus = 'none';
    $requests = [];
    try {
        $tls = TlsSession::accept($conn, $certPath, $keyPath);
        $frame = readFrame($tls);
        if ($frame !== null) {
            [$service, $op, $payload] = parseRequest($frame);
            $request = ChannelBinding::decodeBindRequest($payload);
            if ($service !== ChannelBinding::BIND_SERVICE || $op !== ChannelBinding::BIND_OP || $request->clientProof !== null) {
                $bindStatus = 'bad-first-frame';
                writeResponse($tls, 3, '', 'first frame must be Handshake/bind');
            } elseif ($mode === 'error') {
                $bindStatus = 'error';
                writeResponse($tls, 7, '', 'binding refused');
            } else {
                $exporter = $mode === 'relayed' ? str_repeat("\x5b", 32) : $tls->exporter();
                $role = $mode === 'wrong_role' ? ChannelBindingRole::CLIENT : ChannelBindingRole::SERVER;
                $proof = ChannelBinding::makeProof($domain, $role, $exporter, $publicKey, $seed);
                $response = new ChannelBindResponse([
                    'server_proof' => $proof,
                    'client_domain' => $mode === 'client_domain' ? 'other.example' : null,
                ]);
                $bindStatus = 'sent:' . $tls->negotiatedGroup();
                writeResponse($tls, 0, ChannelBinding::encodeBindResponse($response));
            }
            while (($frame = readFrame($tls)) !== null) {
                [$service, $op, $payload] = parseRequest($frame);
                $requests[] = "{$service}/{$op}";
                writeResponse($tls, 0, $payload);
            }
        }
        $tls->close();
    } catch (\Throwable $e) {
        $bindStatus = 'exception:' . str_replace(' ', '_', $e->getMessage());
        if (is_resource($conn)) {
            fclose($conn);
        }
    }
    fwrite(STDOUT, "CONN {$bindStatus} " . ($requests === [] ? '-' : implode(',', $requests)) . "\n");
    fflush(STDOUT);
}
