# frozen_string_literal: true

# Identity generation, the LKI2 bundle, and the re-key of a classical
# (LKI1, Ed25519 + X25519) bundle on upgrade (docs/post-quantum-migration.md
# D14).

require_relative 'test_helper'

class TestIdentity < Minitest::Test
  Identity = LinkkeysLocalRp::Identity
  Crypto = LinkkeysLocalRp::Crypto
  T = LinkkeysLocalRp::Types

  NOW = Time.utc(2026, 12, 1)

  def config(name = 'Test App') = Identity::GenerateLocalRpIdentityConfig.new(app_name: name, now: NOW)
  def generate = LinkkeysLocalRp.generate_local_rp_identity(config)

  # A bundle as an SDK before the post-quantum release wrote it: `LKI1`, an
  # Ed25519 seed, an X25519 key, and a descriptor.
  def classical_bundle(seed)
    descriptor = 'old descriptor bytes'.b
    'LKI1'.b + seed + ("\x09" * 32).b + [descriptor.bytesize].pack('N') + descriptor
  end

  def test_generated_identity_is_ml_dsa_and_x_wing
    material = generate
    assert_equal Crypto::ML_DSA_65_PUBLIC_KEY_LEN, material.signing_public_key.bytesize
    assert_equal Crypto::X_WING_PUBLIC_KEY_LEN, material.encryption_public_key.bytesize
    assert_equal 32, material.signing_private_key.bytesize
    assert_equal 32, material.encryption_private_key.bytesize
    descriptor = T::LocalRpDescriptor.from_cbor(material.descriptor.descriptor)
    assert_equal 'ml_dsa_65', descriptor.signing_algorithm
    assert_equal 'x_wing', descriptor.encryption_algorithm
    assert_equal Crypto.fingerprint(material.signing_public_key), material.fingerprint
    Crypto.verify_with_algorithm(
      'ml_dsa_65',
      LinkkeysLocalRp::LocalRp.envelope_signature_input(
        LinkkeysLocalRp::LocalRp::CTX_LOCAL_RP_DESCRIPTOR, material.descriptor.descriptor
      ),
      material.descriptor.signature, material.signing_public_key
    )
  end

  def test_bundle_round_trips
    material = generate
    bytes = LinkkeysLocalRp.local_rp_identity_to_bytes(material)
    assert_equal 'LKI2', bytes.byteslice(0, 4)
    loaded = LinkkeysLocalRp.local_rp_identity_from_bytes(bytes)
    assert_equal material.fingerprint, loaded.fingerprint
    assert_equal material.signing_public_key, loaded.signing_public_key
    assert_equal material.encryption_public_key, loaded.encryption_public_key
    assert_equal material.descriptor.to_cbor, loaded.descriptor.to_cbor
  end

  def test_classical_bundle_is_refused_by_from_bytes
    assert_raises(Identity::ClassicalIdentity) do
      LinkkeysLocalRp.local_rp_identity_from_bytes(classical_bundle(("\x05" * 32).b))
    end
  end

  def test_load_rekeys_a_classical_bundle_and_reports_the_old_fingerprint
    seed = ("\x05" * 32).b
    old_fingerprint = Crypto.fingerprint(OpenSSL::PKey.new_raw_private_key('ED25519', seed).raw_public_key)
    stored = classical_bundle(seed)
    loaded = LinkkeysLocalRp.load_local_rp_identity(stored, config)
    assert loaded.rekeyed?
    assert_equal old_fingerprint, loaded.replaced_fingerprint
    refute_equal old_fingerprint, loaded.identity.fingerprint
    assert_equal 'LKI1', stored.byteslice(0, 4), 'the old bundle is not changed'
    descriptor = T::LocalRpDescriptor.from_cbor(loaded.identity.descriptor.descriptor)
    assert_equal 'Test App', descriptor.app_name
    assert_equal 'ml_dsa_65', descriptor.signing_algorithm

    # The new identity saves and loads again with no second re-key.
    saved = LinkkeysLocalRp.local_rp_identity_to_bytes(loaded.identity)
    again = LinkkeysLocalRp.load_local_rp_identity(saved, config('Other Name'))
    refute again.rekeyed?
    assert_equal loaded.identity.fingerprint, again.identity.fingerprint
  end

  def test_load_does_not_replace_a_damaged_bundle
    bytes = LinkkeysLocalRp.local_rp_identity_to_bytes(generate)
    bytes.setbyte(0, bytes.getbyte(0) ^ 0xff)
    error = assert_raises(Identity::Error) { LinkkeysLocalRp.load_local_rp_identity(bytes, config) }
    refute_kind_of Identity::ClassicalIdentity, error
  end

  def test_bundle_with_a_wrong_seed_is_refused
    bytes = LinkkeysLocalRp.local_rp_identity_to_bytes(generate)
    bytes[4, 32] = ("\x07" * 32).b
    assert_raises(Identity::Error) { LinkkeysLocalRp.local_rp_identity_from_bytes(bytes) }
  end

  def test_seed_storage_helpers_take_32_bytes
    seed = ("\x01" * 32).b
    assert_equal seed, LinkkeysLocalRp.signing_key_from_bytes(LinkkeysLocalRp.signing_key_to_bytes(seed))
    assert_equal seed, LinkkeysLocalRp.encryption_key_from_bytes(LinkkeysLocalRp.encryption_key_to_bytes(seed))
    assert_raises(Identity::Error) { LinkkeysLocalRp.signing_key_from_bytes(("\x01" * 1952).b) }
    assert_raises(Identity::Error) { LinkkeysLocalRp.encryption_key_from_bytes(("\x01" * 31).b) }
  end
end
