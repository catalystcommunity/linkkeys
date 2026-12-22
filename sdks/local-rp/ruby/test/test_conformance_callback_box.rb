# frozen_string_literal: true

require_relative 'test_helper'

class TestConformanceCallbackBox < Minitest::Test
  include ConformanceHelper

  def open_case(c)
    encrypted = LinkkeysLocalRp::Types::LocalRpEncryptedCallback.new(
      header: ConformanceHelper.hex(c['header_cbor_hex']),
      ciphertext: ConformanceHelper.hex(c['ciphertext_hex'])
    )
    allowed_suites = c['allowed_suites']
    decrypt_key = ConformanceHelper.hex(c['decrypt_private_key_hex'])
    LinkkeysLocalRp::LocalRp.open_local_rp_callback(encrypted, decrypt_key, allowed_suites)
  end

  def test_positive_cases
    callback_box_vector['positive_cases'].each do |c|
      _header, signed_payload = open_case(c)
      assert_equal c['plaintext_cbor_hex'], signed_payload.to_cbor.unpack1('H*'), "suite #{c['suite']}"
    end
  end

  def test_negative_cases
    callback_box_vector['negative_cases'].each do |c|
      assert_raises(LinkkeysLocalRp::LocalRp::Error, c['name']) { open_case(c) }
    end
  end

  def test_kem_decapsulation_matches_shared_secret
    callback_box_vector['positive_cases'].each do |c|
      assert_equal 'x_wing', c['kem']
      shared_secret, recipient_public = LinkkeysLocalRp::Crypto.kem_decapsulate(
        'x_wing', ConformanceHelper.hex(c['kem_ciphertext_hex']), ConformanceHelper.hex(c['decrypt_private_key_hex'])
      )
      assert_equal c['kem_shared_secret_hex'], shared_secret.unpack1('H*')
      assert_equal c['recipient_public_key_hex'], recipient_public.unpack1('H*')
      header = LinkkeysLocalRp::Types::LocalRpCallbackHeader.from_cbor(ConformanceHelper.hex(c['header_cbor_hex']))
      assert_equal c['kem_ciphertext_hex'], header.kem_ciphertext.unpack1('H*')
      assert_equal c['header_cbor_hex'], header.to_cbor.unpack1('H*')
    end
  end

  def test_kdf_context_matches
    callback_box_vector['positive_cases'].each do |c|
      key, context = LinkkeysLocalRp::Crypto.kem_box_kdf(
        LinkkeysLocalRp::LocalRp::LOCAL_RP_CALLBACK_BOX_TAG, c['suite'], c['kem'],
        ConformanceHelper.hex(c['kem_ciphertext_hex']), ConformanceHelper.hex(c['recipient_public_key_hex']),
        ConformanceHelper.hex(c['kem_shared_secret_hex'])
      )
      assert_equal 32, key.bytesize
      assert_equal c['kdf_context_hex'], context.unpack1('H*')
      assert_equal c['aad_hex'], (context + ConformanceHelper.hex(c['header_cbor_hex'])).unpack1('H*')
    end
  end

  # A box this SDK seals (as the fake IDP does) opens again.
  def test_seal_then_open_round_trips
    c = callback_box_vector['positive_cases'].first
    keys = keys_vector['local_rp']['encryption']
    signed = LinkkeysLocalRp::Types::SignedLocalRpCallbackPayload.from_cbor(ConformanceHelper.hex(c['plaintext_cbor_hex']))
    header = LinkkeysLocalRp::Types::LocalRpCallbackHeader.from_cbor(ConformanceHelper.hex(c['header_cbor_hex']))
    sealed = LinkkeysLocalRp::LocalRp.seal_local_rp_callback(
      signed, 'aes-256-gcm', ConformanceHelper.hex(keys['public_key_hex']), header.fingerprint,
      header.nonce, header.state, header.issued_at, header.expires_at
    )
    _h, opened = LinkkeysLocalRp::LocalRp.open_local_rp_callback(
      sealed, ConformanceHelper.hex(keys['private_key_hex']), ['aes-256-gcm']
    )
    assert_equal c['plaintext_cbor_hex'], opened.to_cbor.unpack1('H*')
  end
end
