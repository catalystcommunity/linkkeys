defmodule LinkkeysLocalRp.ConformanceKeysTest do
  use ExUnit.Case, async: true

  alias LinkkeysLocalRp.Crypto
  alias LinkkeysLocalRp.Identity
  alias LinkkeysLocalRp.Test.Vectors

  @keys Vectors.load("keys.json")

  test "fingerprints match and round trip through SDK helpers" do
    for path <- [@keys["local_rp"]["signing"], @keys["domain_signing_key"]] do
      public = Vectors.hex(path["public_key_hex"])
      expected_fp = path["fingerprint_hex"]

      computed = Crypto.fingerprint(public)
      assert computed == expected_fp

      s = Identity.fingerprint_to_string(computed)
      assert Identity.fingerprint_from_string(s) == expected_fp
    end
  end

  test "public keys derive from the 32-byte seeds" do
    signing = @keys["local_rp"]["signing"]
    assert signing["algorithm"] in [nil, "ml_dsa_65"]
    assert Crypto.signing_public_key(Vectors.hex(signing["seed_hex"])) == Vectors.hex(signing["public_key_hex"])

    domain = @keys["domain_signing_key"]
    assert Crypto.signing_public_key(Vectors.hex(domain["private_key_hex"])) == Vectors.hex(domain["public_key_hex"])

    for enc <- [@keys["local_rp"]["encryption"], @keys["domain_encryption_recipient"]] do
      assert Crypto.kem_public_key(Vectors.hex(enc["private_key_hex"])) == Vectors.hex(enc["public_key_hex"])
    end
  end

  test "fingerprint_from_string rejects non-fingerprint" do
    assert_raise Identity.IdentityError, fn -> Identity.fingerprint_from_string("deadbeef") end
  end
end
