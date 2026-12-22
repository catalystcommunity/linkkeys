# frozen_string_literal: true

require 'socket'
require_relative '../lib/linkkeys_local_rp'

# A local fake LinkKeys IDP for the TCP tests. It speaks the real wire: TLS
# 1.3 with a throwaway self-signed ECDSA P-256 certificate (as a LinkKeys
# server does), the `Handshake/bind` channel binding as the first frame,
# then one CSIL-RPC request for each connection.
#
# `proof_mode` makes the server send a bad proof, for the negative tests:
#
# - :good          -- a correct server proof over this session's exporter.
# - :other_exporter -- a proof over another session's exporter (a relayed
#                     or replayed proof).
# - :client_role   -- a proof with role `client`.
# - :client_domain -- a correct proof, plus a `client_domain` the client
#                     did not prove.
#
# `requests` records every [service, op] that arrived after the bind frame,
# so a test can assert that the client sent nothing.
class FakeIdp
  Cbor = LinkkeysLocalRp::Cbor
  Tls = LinkkeysLocalRp::Tls
  Types = LinkkeysLocalRp::Types

  attr_reader :address, :requests, :bind_frames

  def self.throwaway_certificate
    pkey = OpenSSL::PKey::EC.generate('prime256v1')
    name = OpenSSL::X509::Name.parse('/CN=linkkeys-throwaway')
    cert = OpenSSL::X509::Certificate.new
    cert.version = 2
    cert.serial = OpenSSL::BN.rand(64)
    cert.subject = name
    cert.issuer = name
    cert.public_key = pkey
    cert.not_before = Time.now - 60
    cert.not_after = Time.now + 3600
    cert.sign(pkey, OpenSSL::Digest.new('SHA256'))
    [cert, pkey]
  end

  def self.encode_ok_response(payload)
    Cbor.encode({ 'v' => 1, 'status' => 0, 'payload' => Cbor::CborTag.new(24, payload) })
  end

  def self.encode_error_response(status, message)
    Cbor.encode({ 'v' => 1, 'status' => status, 'error' => message, 'payload' => Cbor::CborTag.new(24, ''.b) })
  end

  # `domain`, `public_key`, `seed`: the domain signing key that proves the
  # server. `connections`: how many connections to accept. `dispatch`:
  # called with (service, op, payload); returns the reply frame bytes, or
  # raises to drop the connection.
  def initialize(domain:, public_key:, seed:, connections:, proof_mode: :good, &dispatch)
    @domain = domain
    @public_key = public_key
    @seed = seed
    @proof_mode = proof_mode
    @dispatch = dispatch || ->(_s, _o, _p) { FakeIdp.encode_error_response(2, 'no handler') }
    @requests = Queue.new
    @bind_frames = Queue.new
    cert, pkey = FakeIdp.throwaway_certificate
    @ctx = OpenSSL::SSL::SSLContext.new
    @ctx.cert = cert
    @ctx.key = pkey
    @ctx.min_version = OpenSSL::SSL::TLS1_3_VERSION
    @listener = TCPServer.new('127.0.0.1', 0)
    @address = "127.0.0.1:#{@listener.addr[1]}"
    @thread = Thread.new { connections.times { serve_one } }
  end

  def join(timeout = 5)
    @thread.join(timeout)
    @listener.close unless @listener.closed?
  end

  def request_list
    out = []
    out << @requests.pop until @requests.empty?
    out
  end

  private

  def read_frame(tls)
    len_bytes = tls.read(4)
    return nil if len_bytes.nil? || len_bytes.bytesize < 4

    length = len_bytes.unpack1('N')
    buf = tls.read(length)
    buf.nil? || buf.bytesize != length ? nil : buf
  end

  def write_frame(tls, data)
    tls.write([data.bytesize].pack('N'))
    tls.write(data)
  end

  def decode_request(data)
    value = Cbor.decode(data)
    payload_tag = value['payload']
    payload = payload_tag.is_a?(Cbor::CborTag) ? payload_tag.value : ''.b
    [value['service'], value['op'], payload]
  end

  def proof_for(exporter)
    case @proof_mode
    when :other_exporter
      Tls.make_proof(@domain, Tls::ROLE_SERVER, exporter.bytes.map { |b| b ^ 0xff }.pack('C*'), @public_key, @seed)
    when :client_role
      Tls.make_proof(@domain, Tls::ROLE_CLIENT, exporter, @public_key, @seed)
    else
      Tls.make_proof(@domain, Tls::ROLE_SERVER, exporter, @public_key, @seed)
    end
  end

  def serve_one
    conn = @listener.accept
    tls = OpenSSL::SSL::SSLSocket.new(conn, @ctx)
    tls.sync_close = true
    begin
      tls.accept
    rescue OpenSSL::SSL::SSLError
      conn.close
      return
    end
    begin
      bind = read_frame(tls)
      return if bind.nil?

      service, op, payload = decode_request(bind)
      @bind_frames << [service, op, payload]
      return unless [service, op] == [Tls::BIND_SERVICE, Tls::BIND_OP]

      exporter = Tls.exporter(tls)
      response = Types::ChannelBindResponse.new(
        server_proof: proof_for(exporter),
        client_domain: @proof_mode == :client_domain ? 'evil.example' : nil
      )
      write_frame(tls, FakeIdp.encode_ok_response(response.to_cbor))

      request = read_frame(tls)
      return if request.nil?

      service, op, payload = decode_request(request)
      @requests << [service, op]
      write_frame(tls, @dispatch.call(service, op, payload))
    rescue StandardError
      nil
    ensure
      tls.close
    end
  rescue IOError, SystemCallError
    nil
  end
end
