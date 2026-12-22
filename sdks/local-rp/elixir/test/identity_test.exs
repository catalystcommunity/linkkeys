defmodule LinkkeysLocalRp.IdentityTest do
  @moduledoc """
  Identity storage and the re-key of a classical identity on upgrade
  (docs/post-quantum-migration.md, D14).
  """

  use ExUnit.Case, async: true

  alias LinkkeysLocalRp.Cbor
  alias LinkkeysLocalRp.Crypto
  alias LinkkeysLocalRp.Identity
  alias LinkkeysLocalRp.LocalRp
  alias LinkkeysLocalRp.Timeutil
  alias LinkkeysLocalRp.Types

  @now ~U[2026-12-21 12:00:00Z]

  # A bundle as the SDK stored it before the post-quantum release: an
  # Ed25519 signing seed, an X25519 private key, and a descriptor with no
  # algorithm fields and 32-byte keys, signed with Ed25519.
  defp classical_bundle(app_name, hint) do
    sk = :binary.copy(<<0x41>>, 32)
    ek = :binary.copy(<<0x42>>, 32)
    {sign_pub, _} = :crypto.generate_key(:eddsa, :ed25519, sk)
    {enc_pub, _} = :crypto.generate_key(:ecdh, :x25519, ek)

    descriptor =
      %{
        "app_name" => app_name,
        "signing_public_key" => Cbor.bytes(sign_pub),
        "encryption_public_key" => Cbor.bytes(enc_pub),
        "fingerprint" => Crypto.fingerprint(sign_pub),
        "supported_suites" => [2],
        "created_at" => Timeutil.to_wire(~U[2026-01-01 00:00:00Z]),
        "expires_at" => Timeutil.to_wire(~U[2036-01-01 00:00:00Z])
      }
      |> then(fn d -> if hint, do: Map.put(d, "local_domain_hint", hint), else: d end)
      |> Cbor.encode()

    input = LocalRp.envelope_signature_input(LocalRp.ctx_descriptor(), descriptor)
    sig = :crypto.sign(:eddsa, :none, input, [sk, :ed25519])

    signed =
      Types.signed_local_rp_descriptor_to_cbor(%Types.SignedLocalRpDescriptor{descriptor: descriptor, signature: sig})

    {"LKI1" <> sk <> ek <> <<byte_size(signed)::32>> <> signed, Crypto.fingerprint(sign_pub)}
  end

  test "a new identity is ML-DSA-65 + X-Wing and round-trips through bytes" do
    id = Identity.generate_local_rp_identity(app_name: "PQ App", now: @now)
    d = Identity.descriptor(id)

    assert d.signing_algorithm == "ml_dsa_65"
    assert d.encryption_algorithm == "x_wing"
    assert byte_size(id.signing_public_key) == 1952
    assert byte_size(id.encryption_public_key) == 1216
    assert byte_size(id.signing_private_key) == 32
    assert byte_size(id.encryption_private_key) == 32
    assert id.fingerprint == Crypto.fingerprint(id.signing_public_key)

    input = LocalRp.envelope_signature_input(LocalRp.ctx_descriptor(), id.descriptor.descriptor)
    assert Crypto.verify("ml_dsa_65", input, id.descriptor.signature, id.signing_public_key)

    assert Identity.local_rp_identity_from_bytes(Identity.local_rp_identity_to_bytes(id)) == id
    assert {:current, ^id} = Identity.load_identity(Identity.local_rp_identity_to_bytes(id), now: @now)
  end

  test "a bundle whose private key does not match its descriptor is refused" do
    id = Identity.generate_local_rp_identity(app_name: "PQ App", now: @now)
    bytes = Identity.local_rp_identity_to_bytes(%{id | signing_private_key: :binary.copy(<<9>>, 32)})
    assert_raise Identity.IdentityError, fn -> Identity.local_rp_identity_from_bytes(bytes) end

    bytes = Identity.local_rp_identity_to_bytes(%{id | encryption_private_key: :binary.copy(<<9>>, 32)})
    assert_raise Identity.IdentityError, fn -> Identity.local_rp_identity_from_bytes(bytes) end
  end

  test "a classical bundle is refused by local_rp_identity_from_bytes/1" do
    {bytes, _} = classical_bundle("Old App", nil)
    assert_raise Identity.ClassicalIdentityError, fn -> Identity.local_rp_identity_from_bytes(bytes) end
  end

  test "load_identity/2 re-keys a classical identity and keeps its metadata" do
    {bytes, old_fp} = classical_bundle("Old App", "jukebox.lan")

    assert {:rekeyed, id, ^old_fp} = Identity.load_identity(bytes, now: @now)
    d = Identity.descriptor(id)
    assert d.app_name == "Old App"
    assert d.local_domain_hint == "jukebox.lan"
    assert d.supported_suites == ["chacha20-poly1305"]
    assert d.signing_algorithm == "ml_dsa_65"
    assert d.encryption_algorithm == "x_wing"
    assert id.fingerprint != old_fp
    assert d.created_at == @now
  end

  @tag :tmp_dir
  test "load_or_create_identity_file/2 creates, loads, and re-keys in place", %{tmp_dir: dir} do
    path = Path.join(dir, "identity.bin")

    assert {:created, created} = Identity.load_or_create_identity_file(path, app_name: "File App", now: @now)
    assert File.stat!(path).mode |> Bitwise.band(0o777) == 0o600
    assert {:current, ^created} = Identity.load_or_create_identity_file(path, now: @now)

    {classical, old_fp} = classical_bundle("Old File App", nil)
    File.write!(path, classical)

    assert {:rekeyed, rekeyed, ^old_fp} = Identity.load_or_create_identity_file(path, now: @now)
    assert Identity.descriptor(rekeyed).app_name == "Old File App"
    # The new identity replaced the old file, and no temporary file is left.
    assert {:current, ^rekeyed} = Identity.load_or_create_identity_file(path, now: @now)
    assert File.ls!(dir) == ["identity.bin"]
  end
end
