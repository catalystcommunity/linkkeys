# frozen_string_literal: true

# TCP channel binding: sdks/local-rp/conformance/channel_binding.json (exact
# bytes, the proof and its negatives), and live connections to FakeIdp
# (good proof; relayed proof; wrong role; fingerprint not in the DNS set; a
# client domain the SDK did not prove). In each failure case the client
# must send no request after the bind frame.

require_relative 'test_helper'
require_relative 'fake_idp'

class TestChannelBinding < Minitest::Test
  include ConformanceHelper

  Tls = LinkkeysLocalRp::Tls
  Types = LinkkeysLocalRp::Types
  Crypto = LinkkeysLocalRp::Crypto
  Rpc = LinkkeysLocalRp::Rpc

  DOMAIN = 'example.test'
  SEED = ("\x03" * 32).b

  def vector = @vector ||= ConformanceHelper.load_vector('channel_binding.json')
  def hex(str) = ConformanceHelper.hex(str)

  def test_constants_match_the_vector
    assert_equal vector['tag'], Tls::CHANNEL_BINDING_TAG
    assert_equal vector['exporter_label'].pack('C*'), Tls::EXPORTER_LABEL
    assert_equal vector['exporter_len'], Tls::EXPORTER_LEN
    assert_nil vector['exporter_context']
    assert_equal({ 'server' => 1, 'client' => 2 }, vector['roles'])
  end

  def test_binding_payloads_match
    exporter = hex(vector['exporter_hex'])
    assert_equal vector['server_payload_hex'], Tls.binding_payload(vector['domain'], 'server', exporter).unpack1('H*')
    assert_equal vector['client_payload_hex'], Tls.binding_payload(vector['domain'], 'client', exporter).unpack1('H*')
  end

  def test_bind_request_and_response_codecs
    assert_equal vector['bind_request_cbor_hex'], Types::ChannelBindRequest.new.to_cbor.unpack1('H*')
    response = Types::ChannelBindResponse.from_cbor(hex(vector['bind_response_cbor_hex']))
    assert_nil response.client_domain
    proof = response.server_proof
    assert_equal vector['domain'], proof.domain
    assert_equal 'server', proof.role
    assert_equal 'ml_dsa_65', proof.algorithm
    assert_equal vector['server_public_key_hex'], proof.public_key.unpack1('H*')
    assert_equal vector['server_signature_hex'], proof.signature.unpack1('H*')
    assert_equal vector['bind_response_cbor_hex'], response.to_cbor.unpack1('H*')
  end

  def vector_proof = Types::ChannelBindResponse.from_cbor(hex(vector['bind_response_cbor_hex'])).server_proof

  def test_vector_proof_verifies
    domain = Tls.verify_proof(vector_proof, 'server', hex(vector['exporter_hex']), [vector['server_fingerprint']])
    assert_equal vector['domain'], domain
  end

  def test_vector_proof_negatives
    exporter = hex(vector['exporter_hex'])
    pinned = [vector['server_fingerprint']]
    # A relayed session: another exporter.
    assert_raises(Tls::BindingFailed) do
      Tls.verify_proof(vector_proof, 'server', hex(vector['negative']['other_exporter_hex']), pinned)
    end
    # The wrong role: the client payload is not what the server signed.
    as_client = vector_proof.dup
    as_client.role = 'client'
    assert_raises(Tls::BindingFailed) { Tls.verify_proof(as_client, 'client', exporter, pinned) }
    assert_raises(Tls::BindingFailed) { Tls.verify_proof(vector_proof, 'client', exporter, pinned) }
    # A fingerprint set that lacks the server key.
    assert_raises(Tls::BindingFailed) { Tls.verify_proof(vector_proof, 'server', exporter, ['ab' * 32]) }
    # A KEM key algorithm cannot sign.
    kem = vector_proof.dup
    kem.algorithm = 'x_wing'
    assert_raises(Tls::BindingFailed) { Tls.verify_proof(kem, 'server', exporter, pinned) }
  end

  # ---------------------------------------------------------------
  # Live connections
  # ---------------------------------------------------------------

  class Dns
    def initialize(fingerprints, tcp) = (@fingerprints, @tcp = fingerprints, tcp)

    def txt_lookup(name)
      return ["v=lk1 #{@fingerprints.map { |fp| "fp=#{fp}" }.join(' ')}"] if name == "_linkkeys.#{DOMAIN}"
      return ["v=lk1 tcp=#{@tcp}"] if name == "_linkkeys_apis.#{DOMAIN}"

      raise "no fake record for #{name}"
    end
  end

  def public_key = Crypto.ml_dsa_65_public_key(SEED)

  def domain_key
    now = Time.now.utc
    Types::DomainPublicKey.new(
      key_id: 'k1', public_key: public_key, fingerprint: Crypto.fingerprint(public_key),
      algorithm: 'ml_dsa_65', key_usage: 'sign',
      created_at: LinkkeysLocalRp::Timeutil.to_rfc3339(now - 60),
      expires_at: LinkkeysLocalRp::Timeutil.to_rfc3339(now + 3600)
    )
  end

  def dispatch
    lambda do |service, op, _payload|
      case [service, op]
      when %w[DomainKeys get-domain-keys]
        FakeIdp.encode_ok_response(Types::GetDomainKeysResponse.new(domain: DOMAIN, keys: [domain_key]).to_cbor)
      when %w[DomainKeys get-revocations]
        FakeIdp.encode_ok_response(Types::GetRevocationsResponse.new(revocations: []).to_cbor)
      else
        FakeIdp.encode_error_response(2, 'no handler')
      end
    end
  end

  def fetch(idp, fingerprints: [Crypto.fingerprint(public_key)])
    Rpc.fetch_domain_keys(LinkkeysLocalRp::Transport::StdTransport.new, Dns.new(fingerprints, idp.address), DOMAIN)
  ensure
    idp.join
  end

  def test_good_proof_binds_and_requests_follow
    idp = FakeIdp.new(domain: DOMAIN, public_key: public_key, seed: SEED, connections: 2, &dispatch)
    keys = fetch(idp)
    assert_equal ['k1'], keys.map(&:key_id)
    bind_frames = []
    bind_frames << idp.bind_frames.pop until idp.bind_frames.empty?
    assert_equal [%w[Handshake bind]] * 2, bind_frames.map { |s, o, _| [s, o] }
    assert_equal ['a0'], bind_frames.map { |_, _, p| p.unpack1('H*') }.uniq
    assert_equal [%w[DomainKeys get-domain-keys], %w[DomainKeys get-revocations]], idp.request_list
  end

  def assert_refused_before_any_request(mode, fingerprints: [Crypto.fingerprint(public_key)])
    idp = FakeIdp.new(domain: DOMAIN, public_key: public_key, seed: SEED, connections: 1, proof_mode: mode, &dispatch)
    assert_raises(Tls::BindingFailed) { fetch(idp, fingerprints: fingerprints) }
    assert_equal 1, idp.bind_frames.size
    assert_empty idp.request_list
  end

  def test_relayed_proof_over_another_exporter_is_refused
    assert_refused_before_any_request(:other_exporter)
  end

  def test_proof_with_the_client_role_is_refused
    assert_refused_before_any_request(:client_role)
  end

  def test_fingerprint_not_in_the_dns_set_is_refused
    assert_refused_before_any_request(:good, fingerprints: ['ab' * 32])
  end

  def test_unproved_client_domain_is_refused
    assert_refused_before_any_request(:client_domain)
  end

  def test_tls_1_3_and_hybrid_group_are_offered
    ctx = Tls.client_context
    assert_equal OpenSSL::SSL::VERIFY_NONE, ctx.verify_mode
    assert_equal 'X25519MLKEM768:X25519', Tls::TLS_GROUPS
  end

  def test_tls_1_2_server_is_refused
    cert, pkey = FakeIdp.throwaway_certificate
    ctx = OpenSSL::SSL::SSLContext.new
    ctx.cert = cert
    ctx.key = pkey
    ctx.max_version = OpenSSL::SSL::TLS1_2_VERSION
    listener = TCPServer.new('127.0.0.1', 0)
    server = Thread.new do
      conn = listener.accept
      tls = OpenSSL::SSL::SSLSocket.new(conn, ctx)
      begin
        tls.accept
      rescue OpenSSL::SSL::SSLError
        nil
      ensure
        conn.close
      end
    end
    raw = TCPSocket.new('127.0.0.1', listener.addr[1])
    assert_raises(Tls::Error) { Tls.open_bound(raw, 'localhost', ['ab' * 32], ->(*) { flunk 'no frame expected' }) }
  ensure
    server&.join(5)
    listener&.close
  end
end
