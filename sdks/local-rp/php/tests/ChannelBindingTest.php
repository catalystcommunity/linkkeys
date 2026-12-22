<?php

declare(strict_types=1);

require_once __DIR__ . '/bootstrap.php';

use LinkKeys\LocalRp\ChannelBindingError;
use LinkKeys\LocalRp\Crypto;
use LinkKeys\LocalRp\DnsResolver;
use LinkKeys\LocalRp\DomainEndpoint;
use LinkKeys\LocalRp\Rpc;
use LinkKeys\LocalRp\StdTransport;
use LinkKeys\LocalRp\TlsSession;

/**
 * The TCP channel binding against a REAL TLS 1.3 server in a separate
 * process (`tests/fixtures/binding_server.php`), with a real exporter on
 * both sides. Covers: a good proof (and that requests then go out on the
 * same connection), a relayed proof (wrong exporter), a wrong role, a key
 * that is not in the DNS `fp=` set, an unexpected client domain, and a
 * non-zero bind status. In each failure case the server sees no request
 * after the bind frame.
 */

const CB_DOMAIN = 'binding.example';

/** Self-signed throwaway P-256 certificate, like the server's. */
function cbMintCert(string $dir): array
{
    $key = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
    $csr = openssl_csr_new(['commonName' => 'linkkeys-throwaway'], $key, ['digest_alg' => 'sha256']);
    $cert = openssl_csr_sign($csr, null, $key, 1, ['digest_alg' => 'sha256']);
    openssl_x509_export($cert, $certPem);
    openssl_pkey_export($key, $keyPem);
    file_put_contents("{$dir}/cert.pem", $certPem);
    file_put_contents("{$dir}/key.pem", $keyPem);
    return ["{$dir}/cert.pem", "{$dir}/key.pem"];
}

final class CbServer
{
    /** @var resource */
    private $process;
    /** @var array<int, resource> */
    private array $pipes;
    public int $port;

    public function __construct(string $cert, string $key, string $seed, string $mode)
    {
        $php = PHP_BINARY;
        $args = [$php];
        if (ini_get('ffi.enable') !== false) {
            $args[] = '-d';
            $args[] = 'ffi.enable=' . ini_get('ffi.enable');
        }
        $args = array_merge($args, [__DIR__ . '/fixtures/binding_server.php', $cert, $key, CB_DOMAIN, bin2hex($seed), $mode]);
        $process = proc_open($args, [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
        if ($process === false) {
            throw new \RuntimeException('failed to start the binding server');
        }
        $this->process = $process;
        $this->pipes = $pipes;
        $line = $this->line();
        if (!str_starts_with($line, 'PORT ')) {
            throw new \RuntimeException('binding server did not start: ' . $line . stream_get_contents($pipes[2]));
        }
        $this->port = (int) substr($line, 5);
    }

    /** The next stdout line of the server, waiting up to 15 s. */
    public function line(): string
    {
        $read = [$this->pipes[1]];
        $none = null;
        if (stream_select($read, $none, $none, 15) !== 1) {
            throw new \RuntimeException('binding server: no output in time');
        }
        return trim((string) fgets($this->pipes[1]));
    }

    public function endpoint(array $fingerprints): DomainEndpoint
    {
        return new DomainEndpoint($fingerprints, "127.0.0.1:{$this->port}");
    }

    public function stop(): void
    {
        proc_terminate($this->process);
        foreach ($this->pipes as $p) {
            fclose($p);
        }
        proc_close($this->process);
    }
}

final class CbDns implements DnsResolver
{
    private array $records;

    public function __construct(array $records)
    {
        $this->records = $records;
    }

    public function txtLookup(string $name): array
    {
        if (!isset($this->records[$name])) {
            throw new \RuntimeException("no record for {$name}");
        }
        return $this->records[$name];
    }
}

$dir = sys_get_temp_dir() . '/linkkeys-local-rp-binding-' . bin2hex(random_bytes(4));
mkdir($dir, 0700, true);
[$certPath, $keyPath] = cbMintCert($dir);
[$serverPublic, $serverSeed] = Crypto::generateSigningKeypair();
$serverFp = Crypto::fingerprint($serverPublic);
[$otherPublic, ] = Crypto::generateSigningKeypair();
$otherFp = Crypto::fingerprint($otherPublic);

$servers = [];
$server = function (string $mode) use (&$servers, $certPath, $keyPath, $serverSeed): CbServer {
    if (!isset($servers[$mode])) {
        $servers[$mode] = new CbServer($certPath, $keyPath, $serverSeed, $mode);
    }
    return $servers[$mode];
};

try {
    TestKit::test('binding.good_proof_binds_and_requests_go_out_on_the_same_connection', function () use ($server, $serverFp, $otherFp) {
        $s = $server('good');
        // The DNS set may hold other keys too; one match is enough.
        $channel = Rpc::openBoundChannel(new StdTransport(), $s->endpoint([$otherFp, strtoupper($serverFp)]));
        TestKit::assertEquals(32, strlen($channel->exporter()));
        TestKit::assertTrue($channel instanceof TlsSession);
        TestKit::assertEquals('X25519MLKEM768', $channel->negotiatedGroup(), 'key exchange group');
        $frame = Cbor_request('Test', 'echo', 'ping');
        $channel->write(pack('N', strlen($frame)) . $frame);
        $len = unpack('N', cbReadExact($channel, 4))[1];
        $resp = \LinkKeys\LocalRp\Cbor::decode(cbReadExact($channel, $len));
        TestKit::assertEquals(0, $resp['status']);
        $channel->close();
        TestKit::assertEquals('CONN sent:X25519MLKEM768 Test/echo', $s->line());
    });

    TestKit::test('binding.relayed_proof_over_another_exporter_is_refused_and_nothing_is_sent', function () use ($server, $serverFp) {
        $s = $server('relayed');
        TestKit::assertThrows(fn () => Rpc::openBoundChannel(new StdTransport(), $s->endpoint([$serverFp])));
        TestKit::assertEquals('CONN sent:X25519MLKEM768 -', $s->line());
    });

    TestKit::test('binding.wrong_role_is_refused_and_nothing_is_sent', function () use ($server, $serverFp) {
        $s = $server('wrong_role');
        try {
            Rpc::openBoundChannel(new StdTransport(), $s->endpoint([$serverFp]));
            throw new \RuntimeException('expected a ChannelBindingError');
        } catch (ChannelBindingError $e) {
            TestKit::assertTrue(str_contains($e->getMessage(), 'role'), $e->getMessage());
        }
        TestKit::assertEquals('CONN sent:X25519MLKEM768 -', $s->line());
    });

    TestKit::test('binding.key_not_in_dns_fp_set_is_refused_and_nothing_is_sent', function () use ($server, $otherFp) {
        $s = $server('good');
        try {
            Rpc::openBoundChannel(new StdTransport(), $s->endpoint([$otherFp]));
            throw new \RuntimeException('expected a ChannelBindingError');
        } catch (ChannelBindingError $e) {
            TestKit::assertTrue(str_contains($e->getMessage(), 'not DNS-pinned'), $e->getMessage());
        }
        TestKit::assertEquals('CONN sent:X25519MLKEM768 -', $s->line());
    });

    TestKit::test('binding.fetch_domain_keys_with_wrong_dns_set_sends_no_request', function () use ($server, $otherFp) {
        $s = $server('good');
        $dns = new CbDns([
            '_linkkeys.' . CB_DOMAIN => ["v=lk1 fp={$otherFp}"],
            '_linkkeys_apis.' . CB_DOMAIN => ["v=lk1 tcp=127.0.0.1:{$s->port}"],
        ]);
        TestKit::assertThrows(fn () => Rpc::fetchDomainKeys(new StdTransport(), $dns, CB_DOMAIN, new \DateTimeImmutable()));
        TestKit::assertEquals('CONN sent:X25519MLKEM768 -', $s->line());
    });

    TestKit::test('binding.unexpected_client_domain_is_refused', function () use ($server, $serverFp) {
        $s = $server('client_domain');
        TestKit::assertThrows(fn () => Rpc::openBoundChannel(new StdTransport(), $s->endpoint([$serverFp])));
        TestKit::assertEquals('CONN sent:X25519MLKEM768 -', $s->line());
    });

    TestKit::test('binding.non_zero_bind_status_is_an_error_and_nothing_is_sent', function () use ($server, $serverFp) {
        $s = $server('error');
        TestKit::assertThrows(fn () => Rpc::openBoundChannel(new StdTransport(), $s->endpoint([$serverFp])));
        TestKit::assertEquals('CONN error -', $s->line());
    });

    TestKit::test('binding.empty_fp_set_refuses_before_dialing', function () {
        TestKit::assertThrows(fn () => Rpc::openBoundChannel(new StdTransport(), new DomainEndpoint([], '127.0.0.1:1')));
    });
} finally {
    foreach ($servers as $s) {
        $s->stop();
    }
    @unlink($certPath);
    @unlink($keyPath);
    @rmdir($dir);
}

function Cbor_request(string $service, string $op, string $payload): string
{
    return \LinkKeys\LocalRp\Cbor::encode([
        'v' => 1,
        'service' => $service,
        'op' => $op,
        'payload' => \LinkKeys\LocalRp\Cbor::tag(24, \LinkKeys\LocalRp\Cbor::bytes($payload)),
    ]);
}

function cbReadExact(\LinkKeys\LocalRp\Channel $c, int $n): string
{
    $buf = '';
    while (strlen($buf) < $n) {
        $chunk = $c->read($n - strlen($buf));
        if ($chunk === '') {
            throw new \RuntimeException('closed');
        }
        $buf .= $chunk;
    }
    return $buf;
}

exit(TestKit::summary('ChannelBindingTest') === 0 ? 0 : 1);
