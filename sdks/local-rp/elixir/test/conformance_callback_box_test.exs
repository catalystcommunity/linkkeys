defmodule LinkkeysLocalRp.ConformanceCallbackBoxTest do
  use ExUnit.Case, async: true

  alias LinkkeysLocalRp.Crypto
  alias LinkkeysLocalRp.LocalRp
  alias LinkkeysLocalRp.Test.Vectors
  alias LinkkeysLocalRp.Types
  alias LinkkeysLocalRp.Types.LocalRpEncryptedCallback

  @callback_box Vectors.load("callback_box.json")

  defp allowed_suites(case_) do
    case_["allowed_suites"] |> Enum.map(&Crypto.parse_suite/1) |> Enum.filter(& &1)
  end

  test "positive cases open" do
    cases = @callback_box["positive_cases"]
    assert length(cases) == 2

    for case_ <- cases do
      header_bytes = Vectors.hex(case_["header_cbor_hex"])
      ciphertext = Vectors.hex(case_["ciphertext_hex"])
      decrypt_key = Vectors.hex(case_["decrypt_private_key_hex"])
      allowed = allowed_suites(case_)

      encrypted = %LocalRpEncryptedCallback{header: header_bytes, ciphertext: ciphertext}

      assert {:ok, header, signed_payload} = LocalRp.open_local_rp_callback(encrypted, decrypt_key, allowed)

      assert header.suite == case_["suite"]
      assert header.kem == case_["kem"]
      assert header.kem_ciphertext == Vectors.hex(case_["kem_ciphertext_hex"])
      assert header.fingerprint == case_["fingerprint"]
      assert header.nonce == Vectors.hex(case_["nonce_hex"])
      assert header.state == Vectors.hex(case_["state_hex"])
      assert DateTime.compare(header.issued_at, Vectors.ts(case_["issued_at"])) == :eq
      assert DateTime.compare(header.expires_at, Vectors.ts(case_["expires_at"])) == :eq

      plaintext = Types.signed_local_rp_callback_payload_to_cbor(signed_payload)
      assert plaintext == Vectors.hex(case_["plaintext_cbor_hex"])
    end
  end

  test "the X-Wing shared secret and the KDF context match the vector" do
    for case_ <- @callback_box["positive_cases"] do
      kem_ct = Vectors.hex(case_["kem_ciphertext_hex"])
      seed = Vectors.hex(case_["decrypt_private_key_hex"])
      recipient = Vectors.hex(case_["recipient_public_key_hex"])

      assert {:ok, ss, ^recipient} = LinkkeysLocalRp.Pq.x_wing_decapsulate(kem_ct, seed)
      assert ss == Vectors.hex(case_["kem_shared_secret_hex"])

      context =
        "linkkeys-local-rp-callback-box-v1alpha" <> case_["suite"] <> case_["kem"] <> kem_ct <> recipient

      assert context == Vectors.hex(case_["kdf_context_hex"])
      assert context <> Vectors.hex(case_["header_cbor_hex"]) == Vectors.hex(case_["aad_hex"])
    end
  end

  test "negative cases fail" do
    cases = @callback_box["negative_cases"]
    assert length(cases) == 17

    for case_ <- cases do
      header_bytes = Vectors.hex(case_["header_cbor_hex"])
      ciphertext = Vectors.hex(case_["ciphertext_hex"])
      decrypt_key = Vectors.hex(case_["decrypt_private_key_hex"])
      allowed = allowed_suites(case_)

      encrypted = %LocalRpEncryptedCallback{header: header_bytes, ciphertext: ciphertext}

      result =
        try do
          LocalRp.open_local_rp_callback(encrypted, decrypt_key, allowed)
        rescue
          _ -> {:error, :raised}
        end

      assert match?({:error, _}, result), case_["name"]
    end
  end
end
