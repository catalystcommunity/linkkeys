defmodule LinkkeysLocalRp.Tls do
  @moduledoc """
  Client-side TLS for the LinkKeys TCP endpoint.

  - TLS 1.3 only. The client offers the hybrid post-quantum group
    `x25519mlkem768` first, then `x25519`.
  - The server certificate is a throwaway self-signed certificate, so this
    module does no certificate path or hostname check (`verify:
    :verify_none`). OTP `:ssl` still checks the TLS 1.3 CertificateVerify
    signature of the handshake with the certificate key; only the trust
    decision on the certificate itself is skipped.
  - Trust comes from the channel binding (`LinkkeysLocalRp.ChannelBinding`)
    over `exporter/1`. `LinkkeysLocalRp.Rpc` verifies the server proof
    before it sends a request.

  The old SPKI fingerprint pin on the certificate is removed
  (docs/post-quantum-migration.md §2.1, §8).
  """

  alias LinkkeysLocalRp.ChannelBinding

  defmodule TlsError do
    defexception [:message]
  end

  @groups [:x25519mlkem768, :x25519]

  @doc "The key exchange groups this client offers, in preference order."
  def groups, do: Enum.filter(@groups, &(&1 in :ssl.groups()))

  @doc "Split `host:port` into just the host part (used as the TLS SNI hostname)."
  def extract_hostname(host_port) do
    case String.split(host_port, ":") do
      [host] -> host
      parts -> parts |> Enum.slice(0..-2//1) |> Enum.join(":")
    end
  end

  @doc """
  Wrap `raw_sock` (a connected, passive `:gen_tcp` socket) in a TLS 1.3
  client connection. Presents no client certificate. Raises `TlsError`
  (and closes the socket) when the handshake fails.
  """
  def dial_tls(raw_sock, server_hostname, timeout \\ 10_000) do
    tls_opts =
      [
        verify: :verify_none,
        versions: [:"tlsv1.3"],
        supported_groups: groups(),
        log_level: :error
      ] ++ sni(server_hostname)

    case :ssl.connect(raw_sock, tls_opts, timeout) do
      {:ok, tls_sock} ->
        tls_sock

      {:error, reason} ->
        :gen_tcp.close(raw_sock)
        raise TlsError, message: "TLS handshake failed: #{inspect(reason)}"
    end
  end

  # An IP literal is not a valid SNI name.
  defp sni(hostname) do
    case :inet.parse_address(String.to_charlist(hostname)) do
      {:ok, _} -> [server_name_indication: :disable]
      _ -> [server_name_indication: String.to_charlist(hostname)]
    end
  end

  @doc """
  The 32-byte TLS 1.3 exporter value of `tls_sock`: label
  `EXPORTER-linkkeys-binding`, no context (RFC 8446 §7.5).
  """
  def exporter(tls_sock) do
    case :ssl.export_key_materials(tls_sock, [ChannelBinding.exporter_label()], [:no_context], [
           ChannelBinding.exporter_len()
         ]) do
      {:ok, [value]} when byte_size(value) == 32 -> {:ok, value}
      {:error, reason} -> {:error, %TlsError{message: "TLS exporter: #{inspect(reason)}"}}
      other -> {:error, %TlsError{message: "TLS exporter: unexpected result #{inspect(other)}"}}
    end
  end
end
