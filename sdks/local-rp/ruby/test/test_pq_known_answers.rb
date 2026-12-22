# frozen_string_literal: true

# Known-answer tests for the post-quantum primitives, from
# crates/liblinkkeys/tests/data/pq_known_answers.json: NIST ACVP ML-DSA-65
# keyGen and sigVer, and the X-Wing draft-06 vectors.
#
# X-Wing encapsulation in OpenSSL takes no caller randomness, so the `eseed`
# encapsulation step cannot be reproduced here. Key generation and
# decapsulation are checked against every vector.

require_relative 'test_helper'

class TestPqKnownAnswers < Minitest::Test
  Crypto = LinkkeysLocalRp::Crypto
  DATA = JSON.parse(File.read(File.expand_path('../../../../crates/liblinkkeys/tests/data/pq_known_answers.json', __dir__)))

  def hex(str) = [str].pack('H*')

  def test_ml_dsa_65_keygen_from_seed
    cases = DATA['ml_dsa_65_keygen']['cases']
    refute_empty cases
    cases.each do |c|
      assert_equal c['pk'].downcase, Crypto.ml_dsa_65_public_key(hex(c['seed'])).unpack1('H*'), "tcId #{c['tcId']}"
    end
  end

  # The SDK API verifies with an empty context only. The other cases use
  # OpenSSL directly with their own context string, which checks the same
  # primitive.
  def test_ml_dsa_65_sigver
    cases = DATA['ml_dsa_65_sigver']['cases']
    empty_context = 0
    cases.each do |c|
      pk = hex(c['pk'])
      msg = hex(c['message'])
      sig = hex(c['signature'])
      ctx = hex(c['context'])
      if ctx.empty?
        empty_context += 1
        ok = begin
          Crypto.verify_with_algorithm(Crypto::SigningAlgorithm::ML_DSA_65, msg, sig, pk)
          true
        rescue Crypto::Error
          false
        end
      else
        pkey = OpenSSL::PKey.new_raw_public_key('ML-DSA-65', pk)
        ok = begin
          pkey.verify(nil, sig, msg, { 'hexcontext-string' => c['context'] })
        rescue OpenSSL::PKey::PKeyError
          false
        end
      end
      assert_equal c['testPassed'], ok, "tcId #{c['tcId']} (#{c['reason']})"
    end
    assert_operator empty_context, :>=, 1
  end

  def test_x_wing_keygen_and_decapsulation
    cases = DATA['x_wing']['cases']
    refute_empty cases
    cases.each do |c|
      seed = hex(c['seed'])
      assert_equal c['pk'], Crypto.x_wing_public_key(seed).unpack1('H*')
      ss, pk = Crypto.kem_decapsulate('x_wing', hex(c['ct']), seed)
      assert_equal c['ss'], ss.unpack1('H*')
      assert_equal c['pk'], pk.unpack1('H*')
    end
  end

  def test_x_wing_encapsulation_round_trips
    pk, seed = Crypto.generate_kem_keypair
    ct, ss = Crypto.kem_encapsulate('x_wing', pk)
    assert_equal Crypto::X_WING_CIPHERTEXT_LEN, ct.bytesize
    assert_equal ss, Crypto.kem_decapsulate('x_wing', ct, seed).first
  end

  def test_x_wing_rejects_a_low_order_x25519_share
    pk, seed = Crypto.generate_kem_keypair
    ct, _ss = Crypto.kem_encapsulate('x_wing', pk)
    zero_share = ct.byteslice(0, 1088) + ("\x00" * 32).b
    assert_raises(Crypto::DecryptionFailed) { Crypto.kem_decapsulate('x_wing', zero_share, seed) }
  end

  def test_ed25519_is_refused_after_the_classical_sunset
    pkey = OpenSSL::PKey.generate_key('ED25519')
    sig = pkey.sign(nil, 'm')
    before = Time.at(Crypto::CLASSICAL_SUNSET_UNIX - 1)
    at = Time.at(Crypto::CLASSICAL_SUNSET_UNIX)
    assert_nil Crypto.verify_with_algorithm('ed25519', 'm', sig, pkey.raw_public_key, now: before)
    assert_raises(Crypto::UnsupportedAlgorithm) do
      Crypto.verify_with_algorithm('ed25519', 'm', sig, pkey.raw_public_key, now: at)
    end
    assert_raises(Crypto::UnsupportedAlgorithm) { Crypto.sign_with_algorithm('ed25519', 'm', ("\x01" * 32).b) }
  end
end
