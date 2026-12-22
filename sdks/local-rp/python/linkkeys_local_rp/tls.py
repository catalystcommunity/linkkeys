"""TLS 1.3 for the TCP CSIL-RPC path, with the exporter that the channel
binding signs (docs/post-quantum-migration.md §2.1).

The server certificate is a throwaway self-signed certificate. This module
does not check it, and it does not pin it: the server proves its domain
after the handshake with a channel binding proof (`rpc.py`,
`channel_binding.py`). OpenSSL still verifies the handshake signature
(CertificateVerify) with the certificate key, so the session is bound to
whoever holds that key; the binding proof then binds the domain to the
session.

Settings: TLS 1.3 only. Key exchange: the OpenSSL default list, which on
OpenSSL 3.5 and later offers X25519MLKEM768 first, then X25519.

Dependency justification (D11): the standard library `ssl` module has no
TLS exporter (RFC 8446 §7.5). `pyOpenSSL` has
`Connection.export_keying_material`, uses the OpenSSL that `cryptography`
bundles, and is maintained by the PyCA (the `cryptography` team). This
module uses it in memory-BIO mode, so any socket-like object from the
`Transport` seam works.
"""

from __future__ import annotations

from typing import Optional

from OpenSSL import SSL

from .channel_binding import EXPORTER_LABEL, EXPORTER_LEN

_IO_CHUNK = 65536


class TlsError(Exception):
    pass


def extract_hostname(host_port: str) -> str:
    host, _, _port = host_port.rpartition(":")
    return host or host_port


def client_context() -> SSL.Context:
    """The client TLS context: TLS 1.3 only, no certificate check (see the
    module docs)."""
    ctx = SSL.Context(SSL.TLS_CLIENT_METHOD)
    ctx.set_min_proto_version(SSL.TLS1_3_VERSION)
    ctx.set_max_proto_version(SSL.TLS1_3_VERSION)
    ctx.set_verify(SSL.VERIFY_NONE, None)
    return ctx


class TlsStream:
    """A TLS connection over a socket-like object (`sendall`, `recv`,
    `close`). OpenSSL reads and writes memory BIOs; this class moves the
    bytes between the BIOs and the socket."""

    def __init__(self, conn: SSL.Connection, sock) -> None:
        self._conn = conn
        self._sock = sock

    @classmethod
    def connect(cls, sock, server_hostname: str, context: Optional[SSL.Context] = None) -> "TlsStream":
        """Do a client handshake on `sock`. Closes `sock` and raises
        `TlsError` when the handshake fails."""
        conn = SSL.Connection(context or client_context(), None)
        if server_hostname:
            conn.set_tlsext_host_name(server_hostname.encode("idna"))
        conn.set_connect_state()
        stream = cls(conn, sock)
        try:
            stream.handshake()
        except Exception:
            stream.close()
            raise
        return stream

    def _flush(self) -> None:
        while True:
            try:
                data = self._conn.bio_read(_IO_CHUNK)
            except SSL.WantReadError:
                return
            if not data:
                return
            self._sock.sendall(data)

    def _fill(self) -> bool:
        data = self._sock.recv(_IO_CHUNK)
        if not data:
            return False
        self._conn.bio_write(data)
        return True

    def handshake(self) -> None:
        while True:
            try:
                self._conn.do_handshake()
                self._flush()
                return
            except SSL.WantReadError:
                self._flush()
                if not self._fill():
                    raise TlsError("TLS handshake: connection closed")
            except SSL.Error as e:
                self._flush_quietly()
                raise TlsError(f"TLS handshake: {e}") from e

    def _flush_quietly(self) -> None:
        try:
            self._flush()
        except OSError:
            pass

    def exporter(self) -> bytes:
        """The 32-byte exporter value of this session: label
        `EXPORTER-linkkeys-binding`, no context."""
        try:
            return self._conn.export_keying_material(EXPORTER_LABEL, EXPORTER_LEN, None)
        except SSL.Error as e:
            raise TlsError(f"TLS exporter: {e}") from e

    def negotiated_group(self) -> Optional[str]:
        return self._conn.get_group_name()

    def protocol_version(self) -> str:
        return self._conn.get_protocol_version_name()

    def sendall(self, data: bytes) -> None:
        view = memoryview(data)
        try:
            while view:
                sent = self._conn.send(bytes(view[:_IO_CHUNK]))
                view = view[sent:]
                self._flush()
        except SSL.Error as e:
            raise TlsError(f"TLS write: {e}") from e

    def recv(self, n: int) -> bytes:
        """Up to `n` bytes; `b""` at end of stream."""
        while True:
            try:
                return self._conn.recv(n)
            except SSL.WantReadError:
                self._flush()
                if not self._fill():
                    return b""
            except SSL.ZeroReturnError:
                return b""
            except SSL.Error as e:
                raise TlsError(f"TLS read: {e}") from e

    def close(self) -> None:
        try:
            self._conn.shutdown()
            self._flush()
        except (SSL.Error, OSError):
            pass
        finally:
            self._sock.close()
