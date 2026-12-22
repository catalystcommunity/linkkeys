<?php

declare(strict_types=1);

namespace LinkKeys\LocalRp;

/**
 * A byte channel to a LinkKeys TCP endpoint. {@see Rpc} sends frames on it.
 * `exporter()` is the 32-byte TLS 1.3 exporter value of the session that
 * the channel binding signs (docs/post-quantum-migration.md §2.1).
 */
interface Channel
{
    public function write(string $data): void;

    /** Read up to `$max` bytes. Returns '' only at end of stream. */
    public function read(int $max): string;

    public function exporter(): string;

    public function close(): void;
}

/**
 * TLS 1.3 client over OpenSSL (libssl through {@see OpenSsl}), on any PHP
 * stream that a {@see Transport} dials.
 *
 * The trust model (docs/post-quantum-migration.md §2.1, D4):
 *
 * - TLS 1.3 only. The key exchange offers X25519MLKEM768 first, then X25519.
 * - The server certificate is a throwaway self-signed certificate. This
 *   class does not check it (`SSL_VERIFY_NONE`), and nothing pins it.
 *   OpenSSL still verifies the handshake signature (CertificateVerify) with
 *   the certificate key, so the handshake itself stays intact.
 * - The server proves its domain after the handshake: an ML-DSA-65
 *   signature over the exporter value of this session
 *   ({@see ChannelBinding}). A man in the middle has a different session and
 *   a different exporter value, so it cannot relay that proof.
 *
 * Why not PHP streams: `stream_socket_enable_crypto()` has no TLS exporter.
 * This class feeds OpenSSL through memory BIOs and moves the bytes on the
 * PHP stream itself, so it works on any stream (socket or test double).
 */
final class TlsSession implements Channel
{
    /** RFC 8446 §7.5 exporter label of the LinkKeys channel binding. */
    public const EXPORTER_LABEL = 'EXPORTER-linkkeys-binding';
    public const EXPORTER_LEN = 32;

    /** Groups in preference order. X25519MLKEM768 needs OpenSSL 3.5+. */
    public const GROUPS = 'X25519MLKEM768:X25519';

    private const SSL_CTRL_SET_TLSEXT_HOSTNAME = 55;
    private const SSL_CTRL_SET_GROUPS_LIST = 92;
    private const SSL_CTRL_SET_MIN_PROTO_VERSION = 123;
    private const SSL_CTRL_SET_MAX_PROTO_VERSION = 124;
    private const BIO_CTRL_PENDING = 10;
    private const TLS1_3_VERSION = 0x0304;
    private const SSL_FILETYPE_PEM = 1;
    private const SSL_ERROR_WANT_READ = 2;
    private const SSL_ERROR_WANT_WRITE = 3;
    private const SSL_ERROR_ZERO_RETURN = 6;
    private const CHUNK = 16384;

    /** @var resource */
    private $stream;
    private \FFI\CData $ctx;
    private \FFI\CData $ssl;
    private \FFI\CData $rbio;
    private \FFI\CData $wbio;
    private bool $closed = false;

    /** @param resource $stream */
    private function __construct($stream, \FFI\CData $ctx, \FFI\CData $ssl)
    {
        $ffi = OpenSsl::ffi();
        $this->stream = $stream;
        $this->ctx = $ctx;
        $this->ssl = $ssl;
        $this->rbio = $ffi->BIO_new($ffi->BIO_s_mem());
        $this->wbio = $ffi->BIO_new($ffi->BIO_s_mem());
        // SSL_set_bio passes ownership of both BIOs to the SSL object.
        $ffi->SSL_set_bio($ssl, $this->rbio, $this->wbio);
    }

    /**
     * Do a TLS 1.3 client handshake on `$stream`. `$serverName` goes out as
     * SNI when it is a DNS name (not an IP address).
     *
     * @param resource $stream
     */
    public static function connect($stream, string $serverName): self
    {
        $ffi = OpenSsl::ffi();
        $ctx = self::newContext($ffi->TLS_client_method());
        $ffi->SSL_CTX_set_verify($ctx, 0, null);
        $ssl = $ffi->SSL_new($ctx);
        if ($ssl === null) {
            $ffi->SSL_CTX_free($ctx);
            throw new TlsError('SSL_new: ' . OpenSsl::lastError());
        }
        if ($serverName !== '' && filter_var($serverName, FILTER_VALIDATE_IP) === false) {
            $name = OpenSsl::cString($serverName);
            if ($ffi->SSL_ctrl($ssl, self::SSL_CTRL_SET_TLSEXT_HOSTNAME, 0, $name) !== 1) {
                $ffi->SSL_free($ssl);
                $ffi->SSL_CTX_free($ctx);
                throw new TlsError('invalid TLS server name');
            }
        }
        $ffi->SSL_set_connect_state($ssl);
        $session = new self($stream, $ctx, $ssl);
        $session->handshake();
        return $session;
    }

    /**
     * Do a TLS 1.3 server handshake on `$stream` with a PEM certificate and
     * key. For test servers only; the SDK itself is a client.
     *
     * @param resource $stream
     * @internal
     */
    public static function accept($stream, string $certFile, string $keyFile): self
    {
        $ffi = OpenSsl::ffi();
        $ctx = self::newContext($ffi->TLS_server_method());
        if ($ffi->SSL_CTX_use_certificate_file($ctx, $certFile, self::SSL_FILETYPE_PEM) !== 1
            || $ffi->SSL_CTX_use_PrivateKey_file($ctx, $keyFile, self::SSL_FILETYPE_PEM) !== 1) {
            $ffi->SSL_CTX_free($ctx);
            throw new TlsError('server certificate: ' . OpenSsl::lastError());
        }
        $ssl = $ffi->SSL_new($ctx);
        $ffi->SSL_set_accept_state($ssl);
        $session = new self($stream, $ctx, $ssl);
        $session->handshake();
        return $session;
    }

    private static function newContext(\FFI\CData $method): \FFI\CData
    {
        $ffi = OpenSsl::ffi();
        $ctx = $ffi->SSL_CTX_new($method);
        if ($ctx === null) {
            throw new TlsError('SSL_CTX_new: ' . OpenSsl::lastError());
        }
        $ok = $ffi->SSL_CTX_ctrl($ctx, self::SSL_CTRL_SET_MIN_PROTO_VERSION, self::TLS1_3_VERSION, null) === 1
            && $ffi->SSL_CTX_ctrl($ctx, self::SSL_CTRL_SET_MAX_PROTO_VERSION, self::TLS1_3_VERSION, null) === 1
            && $ffi->SSL_CTX_ctrl($ctx, self::SSL_CTRL_SET_GROUPS_LIST, 0, OpenSsl::cString(self::GROUPS)) === 1;
        if (!$ok) {
            $ffi->SSL_CTX_free($ctx);
            throw new TlsError('TLS 1.3 setup: ' . OpenSsl::lastError());
        }
        return $ctx;
    }

    private function handshake(): void
    {
        $ffi = OpenSsl::ffi();
        while (true) {
            $ret = $ffi->SSL_do_handshake($this->ssl);
            $this->flush();
            if ($ret === 1) {
                break;
            }
            $err = $ffi->SSL_get_error($this->ssl, $ret);
            if ($err === self::SSL_ERROR_WANT_READ) {
                if (!$this->fill()) {
                    $this->free();
                    throw new TlsError('TLS handshake: connection closed by peer');
                }
                continue;
            }
            if ($err === self::SSL_ERROR_WANT_WRITE) {
                continue;
            }
            $detail = OpenSsl::lastError();
            $this->free();
            throw new TlsError("TLS handshake failed: {$detail}");
        }
        if ($ffi->SSL_version($this->ssl) !== self::TLS1_3_VERSION) {
            $this->free();
            throw new TlsError('peer did not negotiate TLS 1.3');
        }
    }

    /** Move every byte OpenSSL wants to send onto the stream. */
    private function flush(): void
    {
        $ffi = OpenSsl::ffi();
        while (($pending = $ffi->BIO_ctrl($this->wbio, self::BIO_CTRL_PENDING, 0, null)) > 0) {
            $buf = $ffi->new('unsigned char[' . $pending . ']');
            $n = $ffi->BIO_read($this->wbio, $buf, $pending);
            if ($n <= 0) {
                break;
            }
            $data = \FFI::string($buf, $n);
            $written = 0;
            while ($written < $n) {
                $w = @fwrite($this->stream, substr($data, $written));
                if ($w === false || $w === 0) {
                    throw new TlsError('connection closed while writing');
                }
                $written += $w;
            }
        }
        @fflush($this->stream);
    }

    /** Read one chunk from the stream into OpenSSL. False at end of stream. */
    private function fill(): bool
    {
        $data = @fread($this->stream, self::CHUNK);
        if ($data === false || $data === '') {
            $meta = stream_get_meta_data($this->stream);
            if (!empty($meta['timed_out'])) {
                throw new TlsError('read timed out');
            }
            return false;
        }
        $ffi = OpenSsl::ffi();
        $buf = OpenSsl::buffer($data);
        if ($ffi->BIO_write($this->rbio, $buf, strlen($data)) !== strlen($data)) {
            throw new TlsError('BIO_write: ' . OpenSsl::lastError());
        }
        return true;
    }

    public function write(string $data): void
    {
        $ffi = OpenSsl::ffi();
        $offset = 0;
        $total = strlen($data);
        while ($offset < $total) {
            $part = substr($data, $offset, self::CHUNK);
            $buf = OpenSsl::buffer($part);
            $n = $ffi->SSL_write($this->ssl, $buf, strlen($part));
            if ($n <= 0) {
                $err = $ffi->SSL_get_error($this->ssl, $n);
                $this->flush();
                if ($err === self::SSL_ERROR_WANT_READ) {
                    if (!$this->fill()) {
                        throw new TlsError('connection closed while writing');
                    }
                    continue;
                }
                throw new TlsError('TLS write: ' . OpenSsl::lastError());
            }
            $offset += $n;
            $this->flush();
        }
    }

    public function read(int $max): string
    {
        $ffi = OpenSsl::ffi();
        $buf = $ffi->new('unsigned char[' . max(1, $max) . ']');
        while (true) {
            $n = $ffi->SSL_read($this->ssl, $buf, $max);
            if ($n > 0) {
                return \FFI::string($buf, $n);
            }
            $err = $ffi->SSL_get_error($this->ssl, $n);
            $this->flush();
            if ($err === self::SSL_ERROR_WANT_READ) {
                if (!$this->fill()) {
                    return '';
                }
                continue;
            }
            if ($err === self::SSL_ERROR_ZERO_RETURN) {
                return '';
            }
            throw new TlsError('TLS read: ' . OpenSsl::lastError());
        }
    }

    /**
     * 32 bytes of TLS 1.3 exporter output, label `EXPORTER-linkkeys-binding`,
     * no context (`use_context = 0`; RFC 8446 §7.5 treats no context and an
     * empty context the same).
     */
    public function exporter(): string
    {
        $ffi = OpenSsl::ffi();
        $out = $ffi->new('unsigned char[' . self::EXPORTER_LEN . ']');
        $label = self::EXPORTER_LABEL;
        $ok = $ffi->SSL_export_keying_material($this->ssl, $out, self::EXPORTER_LEN, $label, strlen($label), null, 0, 0);
        if ($ok !== 1) {
            throw new TlsError('TLS exporter: ' . OpenSsl::lastError());
        }
        return \FFI::string($out, self::EXPORTER_LEN);
    }

    /** The key exchange group of the session, e.g. `X25519MLKEM768`. */
    public function negotiatedGroup(): ?string
    {
        // FFI returns a `const char *` result as a PHP string (or null).
        $name = OpenSsl::ffi()->SSL_get0_group_name($this->ssl);
        return $name === null ? null : (string) $name;
    }

    /** The cipher suite of the session, e.g. `TLS_AES_256_GCM_SHA384`. */
    public function negotiatedCipher(): ?string
    {
        $ffi = OpenSsl::ffi();
        $cipher = $ffi->SSL_get_current_cipher($this->ssl);
        if ($cipher === null || \FFI::isNull($cipher)) {
            return null;
        }
        $name = $ffi->SSL_CIPHER_get_name($cipher);
        return $name === null ? null : (string) $name;
    }

    public function close(): void
    {
        if ($this->closed) {
            return;
        }
        try {
            OpenSsl::ffi()->SSL_shutdown($this->ssl);
            $this->flush();
        } catch (\Throwable $e) {
            // Best effort: the peer may be gone.
        }
        $this->free();
        if (is_resource($this->stream)) {
            fclose($this->stream);
        }
    }

    private function free(): void
    {
        if ($this->closed) {
            return;
        }
        $this->closed = true;
        $ffi = OpenSsl::ffi();
        $ffi->SSL_free($this->ssl);
        $ffi->SSL_CTX_free($this->ctx);
    }

    public function __destruct()
    {
        $this->free();
    }

    public static function extractHostname(string $hostPort): string
    {
        $lastColon = strrpos($hostPort, ':');
        $host = $lastColon === false ? $hostPort : substr($hostPort, 0, $lastColon);
        return trim($host, '[]');
    }
}

/**
 * A {@see Channel} on a plain stream, for an {@see OpaqueTransport} (an
 * in-process test double). There is no TLS, so the exporter value comes
 * from the transport. The channel binding still runs on it.
 */
final class OpaqueChannel implements Channel
{
    /** @var resource */
    private $stream;
    private string $exporter;

    /** @param resource $stream */
    public function __construct($stream, string $exporter)
    {
        $this->stream = $stream;
        $this->exporter = $exporter;
    }

    public function write(string $data): void
    {
        $written = 0;
        while ($written < strlen($data)) {
            $n = fwrite($this->stream, substr($data, $written));
            if ($n === false || $n === 0) {
                throw new RpcTransportError('connection closed while writing');
            }
            $written += $n;
        }
    }

    public function read(int $max): string
    {
        $data = fread($this->stream, $max);
        return $data === false ? '' : $data;
    }

    public function exporter(): string
    {
        return $this->exporter;
    }

    public function close(): void
    {
        if (is_resource($this->stream)) {
            fclose($this->stream);
        }
    }
}

class TlsError extends \RuntimeException
{
}
