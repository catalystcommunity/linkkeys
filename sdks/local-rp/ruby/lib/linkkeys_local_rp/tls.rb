# frozen_string_literal: true

require_relative 'openssl_gem'
require_relative 'cbor'
require_relative 'crypto'
require_relative 'types'

module LinkkeysLocalRp
  # TLS 1.3 and the TCP channel binding (docs/post-quantum-migration.md
  # §2.1, spec trust-and-anchors §5). Mirrors
  # `crates/linkkeys-rpc-client/src/binding.rs` (client side) and
  # `crates/liblinkkeys/src/channel_binding.rs` (the proof).
  #
  # The server's TLS certificate is a throwaway self-signed certificate. It
  # carries no trust, so this module does not check the certificate chain,
  # the host name or a pin (VERIFY_NONE). OpenSSL still verifies the TLS 1.3
  # handshake itself, including the CertificateVerify signature with the
  # certificate key.
  #
  # Trust comes from the binding: after the handshake both sides read 32
  # bytes of TLS exporter output (label EXPORTER_LABEL, no context). The
  # client's first frame is `Handshake/bind` with an empty
  # ChannelBindRequest (an SDK speaks for no domain). The server answers
  # with a proof: an ML-DSA-65 signature by a domain signing key over
  # `binding_payload(domain, server, exporter)`. The client checks that the
  # key's fingerprint is in the DNS `fp=` set of the domain, and only then
  # sends a request on the same connection. A relayed or replayed proof is
  # over another session's exporter, so it does not verify.
  module Tls
    CHANNEL_BINDING_TAG = 'linkkeys-tls-binding-v1alpha'
    EXPORTER_LABEL = 'EXPORTER-linkkeys-binding'
    EXPORTER_LEN = 32
    BIND_SERVICE = 'Handshake'
    BIND_OP = 'bind'
    ROLE_SERVER = 'server'
    ROLE_CLIENT = 'client'

    # Key exchange groups, in preference order: the hybrid post-quantum
    # group first, then X25519.
    TLS_GROUPS = 'X25519MLKEM768:X25519'

    class Error < StandardError; end
    # The server's binding proof did not verify. No request was sent.
    class BindingFailed < Error; end

    module_function

    def extract_hostname(host_port)
      idx = host_port.rindex(':')
      return host_port if idx.nil?

      host = host_port[0...idx]
      host.empty? ? host_port : host
    end

    # The client TLS context: TLS 1.3 only, X25519MLKEM768 first, and no
    # certificate check (see the module docs).
    def client_context
      ctx = OpenSSL::SSL::SSLContext.new
      ctx.min_version = OpenSSL::SSL::TLS1_3_VERSION
      ctx.max_version = OpenSSL::SSL::TLS1_3_VERSION
      ctx.verify_mode = OpenSSL::SSL::VERIFY_NONE
      ctx.groups = TLS_GROUPS
      ctx
    end

    # The 32-byte exporter value of an established TLS 1.3 connection:
    # label EXPORTER_LABEL and NO context (`context = nil`; RFC 8446 §7.5).
    def exporter(tls_sock)
      tls_sock.export_keying_material(EXPORTER_LABEL, EXPORTER_LEN)
    rescue OpenSSL::SSL::SSLError => e
      raise Error, "TLS exporter: #{e.message}"
    end

    # The bytes a binding proof signs: the deterministic CBOR array
    # `[tag, domain, role_number, bstr(exporter)]`.
    def binding_payload(domain, role, exporter)
      role_number = Types::Wire.enum(Types::Wire::CHANNEL_BINDING_ROLE, role, 'role')
      Cbor.encode([CHANNEL_BINDING_TAG, domain.dup.force_encoding(::Encoding::UTF_8), role_number, exporter.b])
    end

    # Make a proof (the server side; this SDK's tests use it as a fake
    # IDP). `private_key` is the 32-byte ML-DSA-65 seed.
    def make_proof(domain, role, exporter, public_key, private_key)
      signature = Crypto.sign_with_algorithm(
        Crypto::ALGORITHM_ML_DSA_65, binding_payload(domain, role, exporter), private_key
      )
      Types::ChannelBindingProof.new(
        domain: domain, role: role, algorithm: Crypto::ALGORITHM_ML_DSA_65,
        public_key: public_key, signature: signature
      )
    end

    # Verify a proof (`channel_binding::verify_proof`): the role, the
    # fingerprint of `proof.public_key` in `pinned_fingerprints`, a signing
    # algorithm, and the signature over this session's `exporter`. Returns
    # the proved domain. Raises BindingFailed.
    def verify_proof(proof, expected_role, exporter, pinned_fingerprints)
      raise BindingFailed, 'channel binding proof has the wrong role' unless proof.role == expected_role

      fingerprint = Crypto.fingerprint(proof.public_key)
      unless pinned_fingerprints.any? { |f| f.casecmp?(fingerprint) }
        raise BindingFailed, 'channel binding key is not DNS-pinned'
      end

      if Crypto::SigningAlgorithm.parse_str(proof.algorithm).nil?
        raise BindingFailed, "channel binding algorithm #{proof.algorithm} refused"
      end

      begin
        Crypto.resolve_and_verify(
          proof.algorithm, binding_payload(proof.domain, proof.role, exporter), proof.signature, proof.public_key
        )
      rescue Crypto::UnsupportedAlgorithm => e
        raise BindingFailed, "channel binding algorithm refused: #{e.message}"
      rescue Crypto::Error
        raise BindingFailed, 'channel binding signature does not verify'
      end
      proof.domain
    end

    # Do the TLS handshake on `raw_sock` and bind the session to a key in
    # `fingerprints` (the DNS `fp=` set of the domain the caller wants to
    # reach). `exchange` sends one request frame and returns the decoded
    # [status, error, payload] of the reply; Rpc passes its framing here.
    # Returns the TLS socket, ready for requests. On any failure the socket
    # is closed and no request was sent.
    def open_bound(raw_sock, server_hostname, fingerprints, exchange)
      raise BindingFailed, 'no pinned fingerprints for the server' if fingerprints.empty?

      tls_sock = OpenSSL::SSL::SSLSocket.new(raw_sock, client_context)
      tls_sock.sync_close = true
      tls_sock.hostname = server_hostname
      begin
        tls_sock.connect
      rescue StandardError => e
        raw_sock.close
        raise Error, "TLS handshake: #{e.message}"
      end

      begin
        bind!(tls_sock, fingerprints, exchange)
      rescue StandardError
        tls_sock.close
        raise
      end
      tls_sock
    end

    def bind!(tls_sock, fingerprints, exchange)
      raise Error, 'TLS 1.3 is required' unless tls_sock.ssl_version == 'TLSv1.3'

      exporter_value = exporter(tls_sock)
      status, error, payload = exchange.call(tls_sock, BIND_SERVICE, BIND_OP, Types::ChannelBindRequest.new.to_cbor)
      raise BindingFailed, "bind refused by the server (#{status}): #{error || 'unknown error'}" unless status.zero?

      response = begin
        Types::ChannelBindResponse.from_cbor(payload)
      rescue StandardError => e
        raise BindingFailed, "decode bind response: #{e.message}"
      end
      verify_proof(response.server_proof, ROLE_SERVER, exporter_value, fingerprints)
      return if response.client_domain.nil?

      raise BindingFailed, "the server confirmed client domain #{response.client_domain} that this client did not prove"
    end
    private_class_method :bind!
  end
end
