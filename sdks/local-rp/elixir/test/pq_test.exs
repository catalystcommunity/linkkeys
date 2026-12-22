defmodule LinkkeysLocalRp.PqTest do
  @moduledoc """
  `LinkkeysLocalRp.Pq` against published known answers: NIST ACVP
  ML-DSA-65 key generation and the X-Wing draft test vectors
  (`crates/liblinkkeys/tests/data/pq_known_answers.json`, the same file the
  Rust implementation checks).
  """

  use ExUnit.Case, async: true

  alias LinkkeysLocalRp.Crypto
  alias LinkkeysLocalRp.Pq

  @kat Path.expand("../../../../crates/liblinkkeys/tests/data/pq_known_answers.json", __DIR__)
       |> File.read!()
       |> :json.decode()

  defp hex(s), do: Base.decode16!(s, case: :mixed)

  test "ML-DSA-65 key generation matches every ACVP case" do
    cases = @kat["ml_dsa_65_keygen"]["cases"]
    assert cases != []

    for c <- cases do
      assert Pq.ml_dsa_65_public_key(hex(c["seed"])) == hex(c["pk"]), "tcId #{c["tcId"]}"
    end
  end

  test "ML-DSA-65 signature verification matches the ACVP empty-context cases" do
    # OTP :crypto exposes no ML-DSA context string; this SDK signs and
    # verifies with the empty context only, so only those cases apply.
    cases = Enum.filter(@kat["ml_dsa_65_sigver"]["cases"], &(&1["context"] in [nil, ""]))
    assert cases != []

    for c <- cases do
      assert Pq.ml_dsa_65_verify(hex(c["message"]), hex(c["signature"]), hex(c["pk"])) == c["testPassed"],
             "tcId #{c["tcId"]}"
    end
  end

  test "ML-DSA-65 signs in hedged mode and verifies; tampering fails" do
    seed = :binary.copy(<<0x21>>, 32)
    pk = Pq.ml_dsa_65_public_key(seed)
    sig1 = Pq.ml_dsa_65_sign("message", seed)
    sig2 = Pq.ml_dsa_65_sign("message", seed)

    assert byte_size(pk) == 1952
    assert byte_size(sig1) == 3309
    assert sig1 != sig2, "a hedged signer gives a new signature each time"
    assert Pq.ml_dsa_65_verify("message", sig1, pk)
    assert Pq.ml_dsa_65_verify("message", sig2, pk)
    refute Pq.ml_dsa_65_verify("messagf", sig1, pk)
    refute Pq.ml_dsa_65_verify("message", binary_part(sig1, 0, 3308), pk)
    refute Pq.ml_dsa_65_verify("message", sig1, Pq.ml_dsa_65_public_key(:binary.copy(<<0x22>>, 32)))
  end

  test "X-Wing key derivation and decapsulation match every draft test vector" do
    cases = @kat["x_wing"]["cases"]
    assert cases != []

    for c <- cases do
      assert Pq.x_wing_public_key(hex(c["sk"])) == hex(c["pk"])
      assert {:ok, ss, pk} = Pq.x_wing_decapsulate(hex(c["ct"]), hex(c["sk"]))
      assert ss == hex(c["ss"])
      assert pk == hex(c["pk"])
    end
  end

  test "X-Wing encapsulation round-trips" do
    {pk, seed} = Pq.x_wing_generate()
    assert byte_size(pk) == 1216
    assert {:ok, ct, ss} = Pq.x_wing_encapsulate(pk)
    assert byte_size(ct) == 1120
    assert {:ok, ^ss, ^pk} = Pq.x_wing_decapsulate(ct, seed)

    {_other_pk, other_seed} = Pq.x_wing_generate()
    assert {:ok, other_ss, _} = Pq.x_wing_decapsulate(ct, other_seed)
    assert other_ss != ss, "a wrong key gives another secret (implicit rejection)"
  end

  test "X-Wing refuses a non-contributory X25519 part and a wrong ciphertext length" do
    c = hd(@kat["x_wing"]["cases"])
    <<ct_m::binary-size(1088), _ct_x::binary-size(32)>> = hex(c["ct"])
    assert {:error, _} = Pq.x_wing_decapsulate(ct_m <> <<0::256>>, hex(c["sk"]))
    assert {:error, :invalid_kem_ciphertext} = Pq.x_wing_decapsulate(binary_part(hex(c["ct"]), 0, 1119), hex(c["sk"]))
    assert {:error, :invalid_kem_ciphertext} = Pq.x_wing_decapsulate(<<0::256>>, hex(c["sk"]))
  end

  describe "Crypto.verify/5 algorithm rules" do
    setup do
      seed = :binary.copy(<<0x31>>, 32)
      {ed_pub, _} = :crypto.generate_key(:eddsa, :ed25519, seed)
      ed_sig = :crypto.sign(:eddsa, :none, "m", [seed, :ed25519])
      %{ed_pub: ed_pub, ed_sig: ed_sig}
    end

    test "Ed25519 verifies only before the classical sunset", ctx do
      before = DateTime.from_unix!(Crypto.classical_sunset_unix() - 1)
      at = DateTime.from_unix!(Crypto.classical_sunset_unix())
      assert Crypto.verify("ed25519", "m", ctx.ed_sig, ctx.ed_pub, before)
      refute Crypto.verify("ed25519", "m", ctx.ed_sig, ctx.ed_pub, at)
    end

    test "a KEM or unknown algorithm never verifies", ctx do
      refute Crypto.verify("x_wing", "m", ctx.ed_sig, ctx.ed_pub)
      refute Crypto.verify("x25519", "m", ctx.ed_sig, ctx.ed_pub)
      refute Crypto.verify("rsa", "m", ctx.ed_sig, ctx.ed_pub)
    end

    test "an ML-DSA-65 signature does not verify as Ed25519 and the reverse", ctx do
      seed = :binary.copy(<<0x32>>, 32)
      sig = Crypto.sign("m", seed)
      refute Crypto.verify("ed25519", "m", sig, Crypto.signing_public_key(seed), ~U[2026-12-21 00:00:00Z])
      refute Crypto.verify("ml_dsa_65", "m", ctx.ed_sig, ctx.ed_pub)
    end
  end
end
