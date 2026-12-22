defmodule LinkkeysLocalRp.FlowTest do
  @moduledoc """
  Flow tests: `complete_local_login/1`'s full verification chain, end to
  end, against a real (but locally spun up, fake-identity) LinkKeys IDP —
  DNS-pinned TLS, CSIL-RPC framing, and all. Only two things are faked:
  the DNS TXT answers (a plain function, so no real network/DNS is
  touched) and the IDP's identity itself (a throwaway domain signing key
  generated for this test, not a real LinkKeys deployment). Mirrors
  `sdks/local-rp/rust/tests/flow.rs` / `sdks/local-rp/python/tests/test_flow.py`
  (happy path + one test per verification-chain failure).

  Canned callback/ticket-redemption/domain-keys responses are built with
  `LinkkeysLocalRp.LocalRp`/`.Claims` directly (the same pure protocol
  layer `complete_local_login/1` itself calls), using the same fixed,
  publicly-known test key seeds as `sdks/local-rp/conformance/keys.json`
  (`local_rp.signing` = 0x01 repeated, `local_rp.encryption` = 0x02
  repeated, `domain_signing_key` = 0x03 repeated) so this test suite and
  the conformance vectors describe the same identities.

  The fake IDP speaks the real TCP wire: TLS 1.3 with a throwaway
  certificate (`:public_key.pkix_test_root_cert/2`, an ECDSA P-256 key;
  the certificate carries no trust), then the `Handshake/bind` channel
  binding as the first frame (an ML-DSA-65 proof by the domain signing key
  over the TLS exporter of the connection), then one request. The
  `bind:` option of `spawn_fake_idp/4` makes a hostile server (wrong
  exporter, wrong role, unpinned key). The fake IDP sends
  `{:fake_idp_request, service, op}` to the test process for each request
  after the bind, so a test can prove that NO request went out.
  """

  use ExUnit.Case, async: false

  alias LinkkeysLocalRp.ActAs
  alias LinkkeysLocalRp.Begin
  alias LinkkeysLocalRp.Cbor
  alias LinkkeysLocalRp.Cbor.Tag
  alias LinkkeysLocalRp.ChannelBinding
  alias LinkkeysLocalRp.Claims
  alias LinkkeysLocalRp.Claims.{ClaimSigner, ClaimSpec}
  alias LinkkeysLocalRp.Complete
  alias LinkkeysLocalRp.Complete.VerifiedLocalLogin
  alias LinkkeysLocalRp.Crypto
  alias LinkkeysLocalRp.Encoding
  alias LinkkeysLocalRp.Identity.LocalRpKeyMaterial
  alias LinkkeysLocalRp.LocalRp
  alias LinkkeysLocalRp.Timeutil
  alias LinkkeysLocalRp.Transport
  alias LinkkeysLocalRp.Types

  alias LinkkeysLocalRp.Types.{
    DomainPublicKey,
    GetDomainKeysResponse,
    GetRevocationsResponse,
    LocalRpTicketRedemptionResponse
  }

  @local_rp_signing_seed :binary.copy(<<1>>, 32)
  @local_rp_encryption_private :binary.copy(<<2>>, 32)
  @domain_signing_seed :binary.copy(<<3>>, 32)
  @domain_key_id "test-domain-key-1"
  @user_domain "example.test"
  @callback_url "http://localhost/callback"

  # ---------------------------------------------------------------------
  # Test doubles / fake IDP
  # ---------------------------------------------------------------------

  # The throwaway server certificate. Trust comes only from the channel
  # binding, so any key type that OTP :ssl can serve is good.
  defp throwaway_cert do
    %{cert: cert, key: key} =
      :public_key.pkix_test_root_cert(~c"throwaway.test", key: {:namedCurve, :secp256r1}, digest: :sha256)

    {cert, {:ECPrivateKey, :public_key.der_encode(:ECPrivateKey, key)}}
  end

  # IDP side of the channel binding (the SDK only verifies proofs).
  defp make_proof(domain, role, exporter, seed) do
    %Types.ChannelBindingProof{
      domain: domain,
      role: role,
      algorithm: "ml_dsa_65",
      public_key: Crypto.signing_public_key(seed),
      signature: Crypto.sign(ChannelBinding.binding_payload(domain, role, exporter), seed)
    }
  end

  defp bind_response(proof, client_domain \\ nil) do
    encode_ok_response(
      Types.channel_bind_response_to_cbor(%Types.ChannelBindResponse{server_proof: proof, client_domain: client_domain})
    )
  end

  defp decode_request_envelope(data) do
    %{"service" => service, "op" => op} = tree = Cbor.decode(data)

    payload =
      case Map.get(tree, "payload") do
        %Tag{tag: 24, value: v} -> Cbor.bytes!(v)
        _ -> <<>>
      end

    {service, op, payload}
  end

  defp encode_ok_response(payload) do
    Cbor.encode(%{"v" => 1, "status" => 0, "payload" => %Tag{tag: 24, value: Cbor.bytes(payload)}})
  end

  defp encode_error_response(status, message) do
    Cbor.encode(%{
      "v" => 1,
      "status" => status,
      "error" => message,
      "payload" => %Tag{tag: 24, value: Cbor.bytes(<<>>)}
    })
  end

  defp ssl_send_frame(sock, data) do
    :ok = :ssl.send(sock, <<byte_size(data)::32>>)
    :ok = :ssl.send(sock, data)
  end

  defp ssl_recv_exact(sock, n) do
    case :ssl.recv(sock, n, 5000) do
      {:ok, data} -> data
      {:error, _} -> nil
    end
  end

  defp ssl_recv_frame(sock) do
    case ssl_recv_exact(sock, 4) do
      nil ->
        nil

      <<len::32>> ->
        ssl_recv_exact(sock, len)
    end
  end

  # Spawns a background process that accepts up to `expected_requests` TLS
  # connections on a fresh loopback port. On each one it answers the first
  # frame (which must be Handshake/bind) with `bind.(exporter)`, the
  # response bytes, or `:close`. The default proves `domain_seed` for
  # @user_domain over the real exporter. Then it answers one request with
  # `dispatch.(service, op, payload)`. Returns `"host:port"`.
  defp spawn_fake_idp(domain_seed, expected_requests, dispatch, opts \\ []) do
    {cert, key} = throwaway_cert()

    bind =
      Keyword.get(opts, :bind, fn exporter ->
        bind_response(make_proof(@user_domain, "server", exporter, domain_seed))
      end)

    test_pid = self()

    {:ok, listen} =
      :ssl.listen(0, [:binary, active: false, cert: cert, key: key, versions: [:"tlsv1.3"], reuseaddr: true])

    {:ok, {_, port}} = :ssl.sockname(listen)

    spawn(fn -> serve(listen, expected_requests, bind, dispatch, test_pid) end)

    "127.0.0.1:#{port}"
  end

  defp serve(_listen, 0, _bind, _dispatch, _test_pid), do: :ok

  defp serve(listen, remaining, bind, dispatch, test_pid) do
    case :ssl.transport_accept(listen, 10_000) do
      {:ok, tsock} ->
        case :ssl.handshake(tsock, 5000) do
          {:ok, ssock} ->
            handle_one(ssock, bind, dispatch, test_pid)
            :ssl.close(ssock)

          {:error, _reason} ->
            :ok
        end

      {:error, _reason} ->
        :ok
    end

    serve(listen, remaining - 1, bind, dispatch, test_pid)
  end

  defp handle_one(ssock, bind, dispatch, test_pid) do
    {:ok, [exporter]} = :ssl.export_key_materials(ssock, ["EXPORTER-linkkeys-binding"], [:no_context], [32])

    with bind_frame when is_binary(bind_frame) <- ssl_recv_frame(ssock),
         {"Handshake", "bind", bind_payload} <- decode_request_envelope(bind_frame),
         true <- bind_payload == Types.channel_bind_request_to_cbor(%Types.ChannelBindRequest{}),
         reply when is_binary(reply) <- bind.(exporter),
         :ok <- ssl_send_frame(ssock, reply),
         request_bytes when is_binary(request_bytes) <- ssl_recv_frame(ssock) do
      {service, op, payload} = decode_request_envelope(request_bytes)
      send(test_pid, {:fake_idp_request, service, op})

      case dispatch.(service, op, payload) do
        # Simulates a peer that accepts the connection but never answers
        # (or drops mid-response) — the client must observe this as a
        # failure, never as a silent "nothing to report".
        :no_response -> :ok
        resp -> ssl_send_frame(ssock, resp)
      end
    else
      {service, op, _payload} -> send(test_pid, {:fake_idp_unbound_first_frame, service, op})
      _ -> :ok
    end
  end

  # ---------------------------------------------------------------------
  # Scenario construction
  # ---------------------------------------------------------------------

  defp fixed_key_material(now) do
    signing_public_key = Crypto.signing_public_key(@local_rp_signing_seed)
    encryption_public_key = Crypto.kem_public_key(@local_rp_encryption_private)

    created_at = Timeutil.whole_seconds(DateTime.add(now, -86_400, :second))
    expires_at = Timeutil.whole_seconds(DateTime.add(now, 3650 * 86_400, :second))

    descriptor =
      LocalRp.build_local_rp_descriptor(
        "Flow Test App",
        nil,
        signing_public_key,
        encryption_public_key,
        ["aes-256-gcm", "chacha20-poly1305"],
        created_at,
        expires_at
      )

    fingerprint = descriptor.fingerprint
    signed_descriptor = LocalRp.sign_local_rp_descriptor(descriptor, @local_rp_signing_seed)

    %LocalRpKeyMaterial{
      signing_private_key: @local_rp_signing_seed,
      signing_public_key: signing_public_key,
      encryption_private_key: @local_rp_encryption_private,
      encryption_public_key: encryption_public_key,
      descriptor: signed_descriptor,
      fingerprint: fingerprint
    }
  end

  defp sibling_key(seed, key_id, now) do
    pk = Crypto.signing_public_key(seed)

    %DomainPublicKey{
      key_id: key_id,
      public_key: pk,
      fingerprint: Crypto.fingerprint(pk),
      algorithm: "ml_dsa_65",
      key_usage: "sign",
      signed_by_key_id: nil,
      key_signature: nil,
      created_at: Timeutil.whole_seconds(DateTime.add(now, -30 * 86_400, :second)),
      expires_at: Timeutil.whole_seconds(DateTime.add(now, 365 * 86_400, :second)),
      revoked_at: nil
    }
  end

  defp domain_public_key(now), do: sibling_key(@domain_signing_seed, @domain_key_id, now)

  defp default_scenario do
    %{
      mutate_payload: fn p -> p end,
      mutate_domain_key: fn k -> k end,
      mutate_claim: fn c -> c end,
      mutate_redemption: fn r -> r end,
      dns_fingerprint_override: nil,
      extra_domain_keys: [],
      revocation_certs: [],
      revocations_response_override: nil,
      claim_type_override: nil,
      bind: nil,
      callback_method: "POST",
      # get-domain-keys + get-revocations (ALWAYS fetched now, regardless
      # of recent_revocations_available — SEC fix B) + redeem-claim-ticket.
      expected_requests: 3
    }
  end

  defp run_scenario(overrides) do
    scenario = Map.merge(default_scenario(), overrides)
    now = DateTime.utc_now()
    key_material = fixed_key_material(now)

    # Browser endpoint discovery is not under test here; a failing resolver
    # keeps begin hermetic (fallback to https://<user_domain>).
    {_redirect, pending} =
      Begin.begin_local_login(
        key_material: key_material,
        callback_url: @callback_url,
        user_domain: @user_domain,
        now: now,
        dns: fn _name -> {:error, :no_fake_record} end
      )

    domain_key = scenario.mutate_domain_key.(domain_public_key(now))

    claim_ticket = :binary.copy(<<7>>, 32)

    payload =
      LocalRp.build_local_rp_callback_payload(
        "user-1",
        @user_domain,
        claim_ticket,
        key_material.fingerprint,
        @callback_url,
        pending.nonce,
        pending.state,
        Timeutil.whole_seconds(now),
        Timeutil.whole_seconds(DateTime.add(now, 300, :second))
      )
      |> scenario.mutate_payload.()

    signed_payload = LocalRp.sign_local_rp_callback_payload(payload, @domain_key_id, @domain_signing_seed)

    {:ok, encrypted} =
      LocalRp.seal_local_rp_callback(
        signed_payload,
        "aes-256-gcm",
        key_material.encryption_public_key,
        payload.audience_fingerprint,
        payload.nonce,
        payload.state,
        payload.issued_at,
        payload.expires_at
      )

    token_value = Encoding.local_rp_encrypted_callback_to_url_param(encrypted)

    # The IDP sends the browser to the callback URL with a form POST; the
    # GET form (`?encrypted_token=`) stays accepted for one release.
    {arrived_url, {:ok, encrypted_token}} =
      case scenario.callback_method do
        "POST" ->
          body = URI.encode_query(%{"encrypted_token" => token_value})
          {@callback_url, Complete.encrypted_token_from_request("POST", body, nil)}

        "GET" ->
          query = "encrypted_token=#{token_value}"
          {"#{@callback_url}?#{query}", Complete.encrypted_token_from_request("GET", nil, query)}
      end

    claim =
      Claims.sign_claim(
        %ClaimSpec{
          claim_id: "claim-1",
          claim_type: scenario.claim_type_override || "handle",
          claim_value: "flowtestuser",
          user_id: "user-1",
          subject_domain: @user_domain,
          attested_at: Timeutil.whole_seconds(now)
        },
        [%ClaimSigner{domain: @user_domain, key_id: @domain_key_id, private_key: @domain_signing_seed}]
      )
      |> scenario.mutate_claim.()

    ticket_expires_at = Timeutil.whole_seconds(DateTime.add(now, 3600, :second))

    redemption_response =
      %LocalRpTicketRedemptionResponse{
        user_id: "user-1",
        user_domain: @user_domain,
        claims: [claim],
        ticket_expires_at: ticket_expires_at
      }
      |> scenario.mutate_redemption.()

    served_keys = [domain_key | scenario.extra_domain_keys]
    # Purely informational now (SEC fix B): fetch_domain_keys/3 ALWAYS
    # fetches get-revocations regardless of this flag, so a malicious/
    # compromised IDP can no longer suppress revocation delivery by
    # clearing it.
    revocations_available = if scenario.revocation_certs != [], do: true

    dispatch = fn service, op, _payload ->
      case {service, op} do
        {"DomainKeys", "get-domain-keys"} ->
          resp = %GetDomainKeysResponse{
            domain: @user_domain,
            keys: served_keys,
            recent_revocations_available: revocations_available
          }

          encode_ok_response(Types.get_domain_keys_response_to_cbor(resp))

        {"DomainKeys", "get-revocations"} ->
          case scenario.revocations_response_override do
            nil ->
              resp = %GetRevocationsResponse{revocations: scenario.revocation_certs}
              encode_ok_response(Types.get_revocations_response_to_cbor(resp))

            :no_response ->
              # Simulates a dropped connection / server that never answers
              # — the client must fail closed (SEC fix B), not treat a
              # missing answer as "nothing revoked".
              :no_response

            {:error, status, message} ->
              encode_error_response(status, message)
          end

        {"LocalRp", "redeem-claim-ticket"} ->
          encode_ok_response(Types.local_rp_ticket_redemption_response_to_cbor(redemption_response))

        _ ->
          encode_error_response(2, "fake IDP has no handler for #{service}/#{op}")
      end
    end

    bind_opts = if scenario.bind, do: [bind: scenario.bind], else: []
    tcp_addr = spawn_fake_idp(@domain_signing_seed, scenario.expected_requests, dispatch, bind_opts)

    real_fingerprint = Crypto.fingerprint(domain_key.public_key)
    pinned_fingerprint = scenario.dns_fingerprint_override || real_fingerprint
    pinned = [pinned_fingerprint | Enum.map(scenario.extra_domain_keys, fn k -> Crypto.fingerprint(k.public_key) end)]

    linkkeys_txt = "v=lk1 " <> Enum.map_join(pinned, " ", fn fp -> "fp=#{fp}" end)
    apis_txt = "v=lk1 tcp=#{tcp_addr}"

    dns = fn name ->
      cond do
        name == "_linkkeys.#{@user_domain}" -> {:ok, [linkkeys_txt]}
        name == "_linkkeys_apis.#{@user_domain}" -> {:ok, [apis_txt]}
        true -> {:error, {:no_fake_record, name}}
      end
    end

    transport = &Transport.dial/1

    Complete.complete_local_login(
      key_material: key_material,
      pending: pending,
      encrypted_token: encrypted_token,
      arrived_url: arrived_url,
      now: now,
      transport: transport,
      dns: dns
    )
  end

  # ---------------------------------------------------------------------
  # Tests
  # ---------------------------------------------------------------------

  test "happy path returns verified login" do
    assert {:ok, %VerifiedLocalLogin{} = verified} = run_scenario(%{})
    assert verified.user_id == "user-1"
    assert verified.user_domain == @user_domain
    assert length(verified.claims) == 1
    assert hd(verified.claims).claim_type == "handle"
    assert byte_size(verified.local_rp_fingerprint) == 64
    assert length(verified.domain_public_keys) == 1
  end

  test "wrong audience fingerprint is rejected" do
    mutate = fn p -> %{p | audience_fingerprint: String.duplicate("b", 64)} end
    # get-domain-keys + get-revocations (always fetched, SEC fix B) both
    # succeed; envelope/audience verification fails after that.
    assert {:error, _} = run_scenario(%{mutate_payload: mutate, expected_requests: 2})
  end

  test "wrong issuer domain is rejected" do
    mutate = fn p -> %{p | user_domain: "attacker.test"} end
    assert {:error, _} = run_scenario(%{mutate_payload: mutate, expected_requests: 2})
  end

  test "nonce mismatch is rejected" do
    mutate = fn p -> %{p | nonce: :binary.copy(<<0xEE>>, 32)} end
    assert {:error, :nonce_mismatch} = run_scenario(%{mutate_payload: mutate, expected_requests: 2})
  end

  test "expired callback payload is rejected" do
    mutate = fn p ->
      n = DateTime.utc_now()

      %{
        p
        | issued_at: Timeutil.whole_seconds(DateTime.add(n, -7200, :second)),
          expires_at: Timeutil.whole_seconds(DateTime.add(n, -3600, :second))
      }
    end

    assert {:error, _} = run_scenario(%{mutate_payload: mutate, expected_requests: 2})
  end

  test "the GET callback form (?encrypted_token=) still completes" do
    assert {:ok, %VerifiedLocalLogin{user_id: "user-1"}} = run_scenario(%{callback_method: "GET"})
  end

  # -- Channel binding (docs/post-quantum-migration.md §2.1) -------------
  # Each of these fails in the bind step of the FIRST connection
  # (get-domain-keys). The fake IDP reports every request it receives after
  # the bind; `refute_received` proves the SDK sent none.

  defp assert_binding_refused(result) do
    assert {:error, %LinkkeysLocalRp.Rpc.BindingError{}} = result
    # Wait a moment: a request, if one went out, reaches the fake IDP
    # process asynchronously.
    refute_receive {:fake_idp_request, _, _}, 200
    refute_received {:fake_idp_unbound_first_frame, _, _}
  end

  test "the happy path binds the channel before each request" do
    assert {:ok, _} = run_scenario(%{})
    assert_received {:fake_idp_request, "DomainKeys", "get-domain-keys"}
    assert_received {:fake_idp_request, "DomainKeys", "get-revocations"}
    assert_received {:fake_idp_request, "LocalRp", "redeem-claim-ticket"}
    refute_received {:fake_idp_unbound_first_frame, _, _}
  end

  test "dns fingerprint not in the pinned set: binding refused, no request sent" do
    assert_binding_refused(run_scenario(%{dns_fingerprint_override: String.duplicate("c", 64), expected_requests: 1}))
  end

  test "a proof over another exporter (a relayed session) is refused, no request sent" do
    bind = fn _real_exporter ->
      bind_response(make_proof(@user_domain, "server", :binary.copy(<<0x5B>>, 32), @domain_signing_seed))
    end

    assert_binding_refused(run_scenario(%{bind: bind, expected_requests: 1}))
  end

  test "a proof with the client role is refused, no request sent" do
    bind = fn exporter -> bind_response(make_proof(@user_domain, "client", exporter, @domain_signing_seed)) end
    assert_binding_refused(run_scenario(%{bind: bind, expected_requests: 1}))
  end

  test "a proof by a key that DNS does not pin is refused, no request sent" do
    bind = fn exporter -> bind_response(make_proof(@user_domain, "server", exporter, :binary.copy(<<0x44>>, 32))) end
    assert_binding_refused(run_scenario(%{bind: bind, expected_requests: 1}))
  end

  test "a bind response that confirms a client domain is refused, no request sent" do
    bind = fn exporter ->
      bind_response(make_proof(@user_domain, "server", exporter, @domain_signing_seed), "attacker.test")
    end

    assert_binding_refused(run_scenario(%{bind: bind, expected_requests: 1}))
  end

  test "a bind error status is refused, no request sent" do
    bind = fn _exporter -> encode_error_response(7, "bind refused") end
    assert {:error, %LinkkeysLocalRp.Rpc.ServerError{status: 7}} = run_scenario(%{bind: bind, expected_requests: 1})
    refute_received {:fake_idp_request, _, _}
  end

  test "revoked signing key is rejected" do
    mutate = fn k -> %{k | revoked_at: Timeutil.whole_seconds(DateTime.utc_now())} end
    # The revoked key entry is still returned by get-domain-keys (trust_keys
    # doesn't itself filter revoked_at — that's checked later, during
    # envelope verification), so get-revocations is still fetched (SEC fix
    # B) before the revoked-key check fails envelope verification.
    assert {:error, _} = run_scenario(%{mutate_domain_key: mutate, expected_requests: 2})
  end

  test "tampered claim signature is rejected" do
    mutate = fn c ->
      case c.signatures do
        [first | rest] ->
          <<byte0, tail::binary>> = first.signature
          tampered = %{first | signature: <<Bitwise.bxor(byte0, 0xFF), tail::binary>>}
          %{c | signatures: [tampered | rest]}

        [] ->
          c
      end
    end

    # get-domain-keys + get-revocations + redeem-claim-ticket, then claim
    # signature verification fails.
    assert {:error, _} = run_scenario(%{mutate_claim: mutate, expected_requests: 3})
  end

  # -----------------------------------------------------------------------
  # Hostile-IDP tests (SEC fixes A/B): the fake IDP in each of these
  # scenarios behaves like a compromised/malicious home domain — an
  # otherwise perfectly valid, correctly-signed callback envelope, but the
  # UNAUTHENTICATED ticket-redemption/revocation responses disagree with,
  # or refuse to answer about, what was actually cryptographically
  # attested. Every one of these must fail closed (never `{:ok, _}`), and
  # the exact rejection point is asserted via `CompleteLoginError.reason`
  # (or the underlying protocol atom) — a generic `{:error, _}` isn't
  # enough evidence the RIGHT check caught it.
  # -----------------------------------------------------------------------

  test "ticket redemption identity mismatch is rejected (never succeeds)" do
    # The redemption response answers for a DIFFERENT user than the one the
    # domain-signed callback payload actually vouched for -- e.g. a
    # compromised/malicious IDP laundering an approval given to user A onto
    # user B's claims. The redemption response carries no signature of its
    # own, so this can only be caught by cross-checking it against the
    # signed payload.
    mutate = fn r -> %{r | user_id: "attacker-user"} end

    assert {:error, %LinkkeysLocalRp.Complete.CompleteLoginError{reason: :redemption_identity_mismatch}} =
             run_scenario(%{mutate_redemption: mutate, expected_requests: 3})
  end

  test "ticket redemption domain mismatch is rejected (never succeeds)" do
    mutate = fn r -> %{r | user_domain: "attacker.test"} end

    assert {:error, %LinkkeysLocalRp.Complete.CompleteLoginError{reason: :redemption_identity_mismatch}} =
             run_scenario(%{mutate_redemption: mutate, expected_requests: 3})
  end

  test "claim naming a different user_id than the signed payload is rejected (never succeeds)" do
    # The claim's OWN signature is valid (signed by the real domain key for
    # this claim_id/value) -- only its user_id disagrees with the
    # signature-verified callback payload's subject. A signature-valid
    # claim for the wrong user must still be rejected.
    mutate = fn c -> %{c | user_id: "someone-else"} end

    assert {:error, %LinkkeysLocalRp.Complete.CompleteLoginError{reason: :claim_user_id_mismatch}} =
             run_scenario(%{mutate_claim: mutate, expected_requests: 3})
  end

  test "empty claim set fails required_claims enforcement (never succeeds)" do
    # The default PendingLogin.required_claims (["handle"]) demands a
    # "handle" claim; the redemption response answers with NO claims at
    # all. Before SEC fix A, an empty claims list trivially passed the
    # per-claim verification loop with :ok and nothing downstream ever
    # checked required_claims against it -- this is the exact gap the
    # security review flagged.
    mutate = fn r -> %{r | claims: []} end

    assert {:error, %LinkkeysLocalRp.Complete.CompleteLoginError{reason: {:required_claims_missing, missing}}} =
             run_scenario(%{mutate_redemption: mutate, expected_requests: 3})

    assert "handle" in missing
  end

  test "claim set missing a required claim type fails required_claims enforcement (never succeeds)" do
    # A claim IS present and fully, genuinely verifies (claim_type is
    # changed BEFORE signing, so its signature is valid over "email") --
    # but its type is not among the required types ("handle"): insufficient,
    # not merely empty.
    assert {:error, %LinkkeysLocalRp.Complete.CompleteLoginError{reason: {:required_claims_missing, ["handle"]}}} =
             run_scenario(%{claim_type_override: "email", expected_requests: 3})
  end

  test "get-revocations server error fails closed (never succeeds)" do
    # The domain answers get-domain-keys normally but returns a server
    # error for get-revocations. Before SEC fix B this was swallowed as
    # best-effort ("we simply haven't learned of a revocation yet") and the
    # login would proceed; it must now be fatal.
    assert {:error, %LinkkeysLocalRp.Rpc.ServerError{}} =
             run_scenario(%{
               revocations_response_override: {:error, 3, "revocation service unavailable"},
               expected_requests: 2
             })
  end

  test "get-revocations dropped connection fails closed (never succeeds)" do
    # The domain accepts the get-revocations connection but never answers
    # (simulating a network drop) -- also must be fatal, not silently
    # treated as "nothing revoked". The connection closing mid-recv surfaces
    # as a Rpc.ProtocolError (the frame read never completed) rather than a
    # server-signaled ServerError -- still fatal either way, but pinned
    # down explicitly so this test can't quietly regress into passing for
    # the wrong reason.
    assert {:error, %LinkkeysLocalRp.Rpc.ProtocolError{}} =
             run_scenario(%{revocations_response_override: :no_response, expected_requests: 2})
  end

  test "certificate-revoked signing key fails completion" do
    # The fetched key entry for the callback-signing key carries NO
    # revoked_at of its own -- only the sibling-signed revocation
    # certificate (fetched via DomainKeys/get-revocations and APPLIED to
    # the trusted set) reveals it is dead. An SDK that skips the fetch, or
    # verifies the certificate without applying it, would incorrectly
    # complete this login.
    now = DateTime.utc_now()
    sibling_seeds = [:binary.copy(<<0x0E>>, 32), :binary.copy(<<0x0F>>, 32)]

    siblings =
      sibling_seeds
      |> Enum.with_index(1)
      |> Enum.map(fn {seed, i} -> sibling_key(seed, "sibling-key-#{i}", now) end)

    target = domain_public_key(now)
    revoked_at = Timeutil.whole_seconds(now)

    signatures =
      Enum.zip(sibling_seeds, siblings)
      |> Enum.map(fn {seed, key} ->
        {:ok, payload} =
          LinkkeysLocalRp.Revocation.revocation_payload(target.key_id, target.fingerprint, revoked_at, @user_domain)

        sig = Crypto.sign(payload, seed)
        %Types.ClaimSignature{domain: @user_domain, signed_by_key_id: key.key_id, signature: sig}
      end)

    cert = %Types.RevocationCertificate{
      target_key_id: target.key_id,
      target_fingerprint: target.fingerprint,
      revoked_at: revoked_at,
      signatures: signatures
    }

    result =
      run_scenario(%{
        extra_domain_keys: siblings,
        revocation_certs: [cert],
        # get-domain-keys + get-revocations, then envelope verification
        # fails (the callback-signing key has been dropped from the
        # trusted set) before ticket redemption is ever attempted.
        expected_requests: 2
      })

    # The revocation certificate removes the callback-signing key from the
    # trusted set entirely (Revocation.apply_revocations/4 rejects it, it
    # doesn't merely flag it), so envelope verification's key lookup itself
    # fails to find it -- proof the certificate was actually fetched,
    # quorum-verified, AND applied before the key was ever consulted.
    assert {:error, {:key_not_found, @domain_key_id}} = result
  end

  # ---------------------------------------------------------------------
  # Act-as refresh (ActAs/refresh-grant over the same pinned path)
  # ---------------------------------------------------------------------

  defp run_act_as_refresh(dispatch_reply) do
    test_pid = self()
    now = DateTime.utc_now()
    key_material = fixed_key_material(now)
    domain_key = domain_public_key(now)

    dispatch = fn service, op, payload ->
      send(test_pid, {:rpc, service, op, payload})
      dispatch_reply.(service, op)
    end

    tcp_addr = spawn_fake_idp(@domain_signing_seed, 1, dispatch)

    dns = fn
      "_linkkeys." <> @user_domain -> {:ok, ["v=lk1 fp=#{Crypto.fingerprint(domain_key.public_key)}"]}
      "_linkkeys_apis." <> @user_domain -> {:ok, ["v=lk1 tcp=#{tcp_addr}"]}
      name -> {:error, {:no_fake_record, name}}
    end

    result =
      ActAs.refresh_act_as_grant(
        key_material: key_material,
        user_domain: @user_domain,
        grant_id: "grant-1",
        now: now,
        transport: &Transport.dial/1,
        dns: dns
      )

    {result, key_material, now}
  end

  # A grant as a home domain stores it. Only the identifying fields matter to
  # the grantee; the audience checks the signature.
  defp served_grant(grant_id, fingerprint, subject_domain) do
    grant =
      Cbor.encode(%{
        "grant_id" => grant_id,
        "user_id" => "user-1",
        "subject_domain" => subject_domain,
        "grantee" => %{"local_rp_descriptor_fingerprint" => fingerprint},
        "audience" => %{
          "subject_user_id" => "audience-owner",
          "subject_domain" => "audience.test",
          "application_id" => "audience-app"
        },
        "scope_set" => %{
          "scope_set" => Cbor.bytes(<<0xA0>>),
          "signer_instance_id" => "audience-inst",
          "signatures" => [
            %{"signed_by_key_id" => "audience-key", "signature" => Cbor.bytes(:binary.copy(<<0>>, 64))}
          ]
        },
        "approved_scope" => ["read"],
        "issued_at" => Timeutil.to_wire(~U[2026-10-06 12:00:00Z]),
        "expires_at" => Timeutil.to_wire(~U[2026-10-06 13:00:00Z]),
        "series_issued_at" => Timeutil.to_wire(~U[2026-10-06 12:00:00Z]),
        "renewable_until" => Timeutil.to_wire(~U[2026-10-06 13:00:00Z])
      })

    %Types.SignedActAsGrant{
      grant: grant,
      signatures: [
        %Types.ClaimSignature{
          domain: subject_domain,
          signed_by_key_id: @domain_key_id,
          signature: :binary.copy(<<9>>, 64)
        }
      ]
    }
  end

  defp own_fingerprint, do: fixed_key_material(DateTime.utc_now()).fingerprint

  test "act-as refresh refuses a grant for another grant id, grantee, or domain" do
    for {served, field} <- [
          {served_grant("grant-2", own_fingerprint(), @user_domain), :grant_id},
          {served_grant("grant-1", "another-local-rp", @user_domain), :grantee},
          {served_grant("grant-1", own_fingerprint(), "other.test"), :subject_domain}
        ] do
      {result, _, _} =
        run_act_as_refresh(fn _service, _op ->
          encode_ok_response(
            Types.refresh_act_as_grant_response_to_cbor(%Types.RefreshActAsGrantResponse{grant: served, signed: false})
          )
        end)

      assert {:error, {:grant_mismatch, ^field}} = result
    end
  end

  test "act-as refresh sends a verifiable signed request and decodes the grant" do
    grant = served_grant("grant-1", own_fingerprint(), @user_domain)

    {result, key_material, now} =
      run_act_as_refresh(fn _service, _op ->
        encode_ok_response(
          Types.refresh_act_as_grant_response_to_cbor(%Types.RefreshActAsGrantResponse{grant: grant, signed: true})
        )
      end)

    assert {:ok, {^grant, true}} = result
    assert_received {:rpc, "ActAs", "refresh-grant", payload}

    signed = Types.refresh_act_as_grant_request_from_cbor(payload)
    request = Types.act_as_refresh_request_from_cbor(signed.request)
    assert request.grant_id == "grant-1"
    assert request.grantee.local_rp_descriptor_fingerprint == key_material.fingerprint
    assert request.requested_at == Timeutil.whole_seconds(now)
    assert request.expires_at == Timeutil.whole_seconds(DateTime.add(now, 300, :second))
    assert byte_size(Encoding.b64url_decode(request.nonce)) == 32
    assert signed.proof.local_rp_descriptor == key_material.descriptor
    assert signed.proof.signature.signed_by_key_id == key_material.fingerprint

    assert Crypto.verify(
             "ml_dsa_65",
             LocalRp.envelope_signature_input(ActAs.refresh_request_tag(), signed.request),
             signed.proof.signature.signature,
             key_material.signing_public_key
           )
  end

  test "act-as refresh surfaces a transport error" do
    {result, _, _} = run_act_as_refresh(fn _service, _op -> encode_error_response(5, "grant not found") end)
    assert {:error, %LinkkeysLocalRp.Rpc.ServerError{status: 5}} = result
  end

  test "act-as refresh fails closed on an undecodable response" do
    {result, _, _} = run_act_as_refresh(fn _service, _op -> encode_ok_response(Cbor.encode(%{"signed" => true})) end)
    assert {:error, %LinkkeysLocalRp.Rpc.ProtocolError{}} = result
  end
end
