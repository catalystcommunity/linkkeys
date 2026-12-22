defmodule LinkkeysLocalRp.ConformanceChannelBindingTest do
  use ExUnit.Case, async: true

  alias LinkkeysLocalRp.ChannelBinding
  alias LinkkeysLocalRp.Crypto
  alias LinkkeysLocalRp.Test.Vectors
  alias LinkkeysLocalRp.Types
  alias LinkkeysLocalRp.Types.ChannelBindRequest

  import Vectors, only: [hex: 1]

  @v Vectors.load("channel_binding.json")

  test "constants match" do
    assert ChannelBinding.tag() == @v["tag"]
    assert ChannelBinding.exporter_label() == :erlang.list_to_binary(@v["exporter_label"])
    assert ChannelBinding.exporter_len() == @v["exporter_len"]
    assert @v["exporter_context"] == nil
    assert Types.channel_binding_role_number("server") == @v["roles"]["server"]
    assert Types.channel_binding_role_number("client") == @v["roles"]["client"]
  end

  test "binding payloads are byte-exact" do
    exporter = hex(@v["exporter_hex"])
    assert ChannelBinding.binding_payload(@v["domain"], "server", exporter) == hex(@v["server_payload_hex"])
    assert ChannelBinding.binding_payload(@v["domain"], "client", exporter) == hex(@v["client_payload_hex"])
  end

  test "the SDK bind request is byte-exact (no client proof)" do
    assert Types.channel_bind_request_to_cbor(%ChannelBindRequest{}) == hex(@v["bind_request_cbor_hex"])
  end

  test "the bind response decodes, re-encodes byte-exact, and its server proof verifies" do
    response_bytes = hex(@v["bind_response_cbor_hex"])
    response = Types.channel_bind_response_from_cbor(response_bytes)
    assert Types.channel_bind_response_to_cbor(response) == response_bytes

    proof = response.server_proof
    assert response.client_domain == nil
    assert proof.role == "server"
    assert proof.domain == @v["domain"]
    assert proof.algorithm == "ml_dsa_65"
    assert proof.public_key == hex(@v["server_public_key_hex"])
    assert proof.signature == hex(@v["server_signature_hex"])
    assert Crypto.fingerprint(proof.public_key) == @v["server_fingerprint"]

    assert {:ok, "conformance.example"} =
             ChannelBinding.verify_proof(proof, "server", hex(@v["exporter_hex"]), [@v["server_fingerprint"]])

    # The pinned set may hold the fingerprint in upper case (DNS is case-insensitive hex).
    assert {:ok, _} =
             ChannelBinding.verify_proof(proof, "server", hex(@v["exporter_hex"]), [
               String.upcase(@v["server_fingerprint"])
             ])
  end

  describe "negative cases" do
    setup do
      %{proof: Types.channel_bind_response_from_cbor(hex(@v["bind_response_cbor_hex"])).server_proof}
    end

    test "a relayed session (other exporter) fails", %{proof: proof} do
      other = hex(@v["negative"]["other_exporter_hex"])

      assert {:error, :bad_signature} =
               ChannelBinding.verify_proof(proof, "server", other, [@v["server_fingerprint"]])
    end

    test "the signature does not verify over the client payload (wrong role)", %{proof: proof} do
      refute Crypto.verify("ml_dsa_65", hex(@v["client_payload_hex"]), proof.signature, proof.public_key)

      assert {:error, :wrong_role} =
               ChannelBinding.verify_proof(proof, "client", hex(@v["exporter_hex"]), [@v["server_fingerprint"]])

      relabeled = %{proof | role: "client"}

      assert {:error, :wrong_role} =
               ChannelBinding.verify_proof(relabeled, "server", hex(@v["exporter_hex"]), [@v["server_fingerprint"]])
    end

    test "a fingerprint set without the server key fails", %{proof: proof} do
      other_fp = String.duplicate("ab", 32)

      assert {:error, :key_not_pinned} =
               ChannelBinding.verify_proof(proof, "server", hex(@v["exporter_hex"]), [other_fp])

      assert {:error, :key_not_pinned} = ChannelBinding.verify_proof(proof, "server", hex(@v["exporter_hex"]), [])
    end

    test "a KEM algorithm is refused", %{proof: proof} do
      assert {:error, {:unsupported_algorithm, "x_wing"}} =
               ChannelBinding.verify_proof(%{proof | algorithm: "x_wing"}, "server", hex(@v["exporter_hex"]), [
                 @v["server_fingerprint"]
               ])
    end

    test "another domain name under the same key fails", %{proof: proof} do
      assert {:error, :bad_signature} =
               ChannelBinding.verify_proof(%{proof | domain: "other.example"}, "server", hex(@v["exporter_hex"]), [
                 @v["server_fingerprint"]
               ])
    end
  end
end
