defmodule LinkkeysLocalRp.TlsTest do
  @moduledoc """
  `LinkkeysLocalRp.Tls`: TLS 1.3 with a throwaway certificate, the hybrid
  post-quantum key exchange, the TLS exporter, and the check that the
  handshake signature is still verified although the certificate itself is
  not trusted.

  The exporter test against `openssl s_server -keymatexport` proves the
  label and the "no context" form against an independent TLS stack. It is
  skipped when the `openssl` CLI is not on `PATH`.
  """

  use ExUnit.Case, async: true

  alias LinkkeysLocalRp.Tls

  defp ec_cert do
    %{cert: cert, key: key} =
      :public_key.pkix_test_root_cert(~c"throwaway.test", key: {:namedCurve, :secp256r1}, digest: :sha256)

    {cert, {:ECPrivateKey, :public_key.der_encode(:ECPrivateKey, key)}}
  end

  # A one-connection TLS 1.3 server. It sends `{:server_exporter, value}`
  # (or `{:server_error, reason}`) to the test process.
  defp one_shot_server(cert, key, extra_opts \\ []) do
    test_pid = self()

    {:ok, listen} =
      :ssl.listen(
        0,
        [:binary, active: false, cert: cert, key: key, versions: [:"tlsv1.3"], log_level: :none] ++ extra_opts
      )

    {:ok, {_, port}} = :ssl.sockname(listen)

    spawn(fn ->
      with {:ok, t} <- :ssl.transport_accept(listen, 5000),
           {:ok, s} <- :ssl.handshake(t, 5000) do
        {:ok, [e]} = :ssl.export_key_materials(s, ["EXPORTER-linkkeys-binding"], [:no_context], [32])
        send(test_pid, {:server_exporter, e})
        :timer.sleep(200)
        :ssl.close(s)
      else
        error -> send(test_pid, {:server_error, error})
      end
    end)

    port
  end

  defp connect(port) do
    {:ok, raw} = :gen_tcp.connect(~c"127.0.0.1", port, [:binary, active: false])
    Tls.dial_tls(raw, "127.0.0.1")
  end

  test "extract_hostname/1 drops the port" do
    assert Tls.extract_hostname("idp.example:4987") == "idp.example"
    assert Tls.extract_hostname("idp.example") == "idp.example"
  end

  test "the client offers x25519mlkem768 first" do
    assert [:x25519mlkem768 | _] = Tls.groups()
    assert :x25519 in Tls.groups()
  end

  test "a throwaway certificate is accepted, the group is X25519MLKEM768, and both sides export the same value" do
    {cert, key} = ec_cert()
    port = one_shot_server(cert, key)
    sock = connect(port)

    assert {:ok, exporter} = Tls.exporter(sock)
    assert byte_size(exporter) == 32
    assert_receive {:server_exporter, ^exporter}, 2000

    assert {:ok, info} = :ssl.connection_information(sock, [:selected_group, :protocol])
    assert info[:selected_group] == :x25519mlkem768
    assert info[:protocol] == :"tlsv1.3"

    :ssl.close(sock)
  end

  test "the handshake signature is still verified: a server whose key does not match its certificate fails" do
    {cert, _key} = ec_cert()
    {_other_cert, other_key} = ec_cert()
    port = one_shot_server(cert, other_key)

    {:ok, raw} = :gen_tcp.connect(~c"127.0.0.1", port, [:binary, active: false])
    assert_raise Tls.TlsError, fn -> Tls.dial_tls(raw, "127.0.0.1") end
  end

  @openssl System.find_executable("openssl")

  @tag skip: if(@openssl, do: false, else: "openssl CLI not found on PATH")
  @tag :tmp_dir
  test "the exporter matches OpenSSL's SSL_export_keying_material with no context", %{tmp_dir: dir} do
    key = Path.join(dir, "k.pem")
    cert = Path.join(dir, "c.pem")

    {_, 0} =
      System.cmd(
        @openssl,
        ~w(req -x509 -newkey ed25519 -nodes -days 1 -subj /CN=throwaway.test -keyout #{key} -out #{cert}),
        stderr_to_stdout: true
      )

    port = 20_000 + :rand.uniform(30_000)

    server =
      Port.open({:spawn_executable, @openssl}, [
        :binary,
        :exit_status,
        :stderr_to_stdout,
        args:
          ~w(s_server -accept 127.0.0.1:#{port} -cert #{cert} -key #{key} -tls1_3 -naccept 1 -keymatexport EXPORTER-linkkeys-binding -keymatexportlen 32)
      ])

    assert wait_for(server, "ACCEPT", "") =~ "ACCEPT"
    sock = connect(port)
    assert {:ok, exporter} = Tls.exporter(sock)
    :ssl.close(sock)

    output = wait_for(server, "DONE", "")
    [_, hex] = Regex.run(~r/Keying material: ([0-9A-F]{64})/, output)
    assert Base.decode16!(hex) == exporter
  end

  defp wait_for(port, marker, acc) do
    if String.contains?(acc, marker) do
      acc
    else
      receive do
        {^port, {:data, data}} -> wait_for(port, marker, acc <> data)
        {^port, {:exit_status, _}} -> acc
      after
        5000 -> acc
      end
    end
  end
end
