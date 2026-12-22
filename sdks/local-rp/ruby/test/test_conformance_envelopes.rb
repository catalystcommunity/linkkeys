# frozen_string_literal: true

require_relative 'test_helper'

class TestConformanceEnvelopes < Minitest::Test
  include ConformanceHelper

  def verify_case(c)
    payload = ConformanceHelper.hex(c['payload_cbor_hex'])
    signature = ConformanceHelper.hex(c['signature_hex'])
    verify_key = ConformanceHelper.hex(c['verify_key_hex'])

    signature_input = LinkkeysLocalRp::LocalRp.envelope_signature_input(c['context'], payload)
    assert_equal c['signature_input_cbor_hex'], signature_input.unpack1('H*'),
                 "signature_input mismatch for #{c['name'] || c['structure']}"

    begin
      LinkkeysLocalRp::Crypto.verify_with_algorithm(
        LinkkeysLocalRp::Crypto::SigningAlgorithm::ML_DSA_65, signature_input, signature, verify_key
      )
      true
    rescue LinkkeysLocalRp::Crypto::VerificationFailed
      false
    end
  end

  def test_positive_cases
    envelopes_vector['cases'].each do |c|
      assert verify_case(c) == c['expected_valid'], "positive case failed: #{c['structure']}"
    end
  end

  # The vectors are signed in the FIPS 204 deterministic variant. With that
  # variant, this SDK's signer gives the same bytes.
  def test_deterministic_signer_reproduces_vector_signatures
    keys = keys_vector
    seeds = {
      keys['local_rp']['signing']['public_key_hex'] => keys['local_rp']['signing']['seed_hex'],
      keys['domain_signing_key']['public_key_hex'] => keys['domain_signing_key']['seed_hex']
    }
    envelopes_vector['cases'].each do |c|
      seed = ConformanceHelper.hex(seeds.fetch(c['verify_key_hex']))
      signature = LinkkeysLocalRp::Crypto.with_deterministic_signatures do
        LinkkeysLocalRp::Crypto.sign_with_algorithm(
          LinkkeysLocalRp::Crypto::SigningAlgorithm::ML_DSA_65, ConformanceHelper.hex(c['signature_input_cbor_hex']), seed
        )
      end
      assert_equal c['signature_hex'], signature.unpack1('H*'), c['structure']
    end
  end

  def test_production_signatures_are_hedged_and_verify
    seed = ConformanceHelper.hex(keys_vector['local_rp']['signing']['seed_hex'])
    public_key = ConformanceHelper.hex(keys_vector['local_rp']['signing']['public_key_hex'])
    alg = LinkkeysLocalRp::Crypto::SigningAlgorithm::ML_DSA_65
    a = LinkkeysLocalRp::Crypto.sign_with_algorithm(alg, 'm', seed)
    b = LinkkeysLocalRp::Crypto.sign_with_algorithm(alg, 'm', seed)
    refute_equal a, b
    assert_equal LinkkeysLocalRp::Crypto::ML_DSA_65_SIGNATURE_LEN, a.bytesize
    assert_nil LinkkeysLocalRp::Crypto.verify_with_algorithm(alg, 'm', a, public_key)
  end

  def test_negative_cases
    envelopes_vector['negative_cases'].each do |c|
      assert verify_case(c) == c['expected_valid'], "negative case failed: #{c['name']}"
    end
  end
end
