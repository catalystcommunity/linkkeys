# frozen_string_literal: true

require_relative 'crypto'
require_relative 'local_rp'
require_relative 'timeutil'
require_relative 'dns'
require_relative 'types'

module LinkkeysLocalRp
  # `generate_local_rp_identity` and the raw-byte storage helpers (design
  # doc: "SDK API Shape", "Byte Storage Helpers").
  #
  # A local RP identity is one ML-DSA-65 signing key pair, one X-Wing
  # encryption key pair, and a self-signed SignedLocalRpDescriptor that
  # binds them together. Each private key is its 32-byte seed; the public
  # key comes from the seed. There is no continuity across rotation: a new
  # identity has a new fingerprint.
  #
  # Upgrade (docs/post-quantum-migration.md, D14): an identity that an older
  # SDK made has Ed25519 and X25519 keys. The IDP refuses it.
  # `load_local_rp_identity` sees such a bundle and makes a new post-quantum
  # identity. The app saves the new bundle, and only then deletes the old
  # one. The operator approves the new fingerprint at the IDP again.
  #
  # Security note (design doc, "Byte Storage Helpers"): the private key
  # fields in LocalRpKeyMaterial do not directly identify a user, but they
  # control this app's entire local RP identity -- anyone holding them can
  # sign login requests and redeem claim tickets as this app. Store them
  # with ordinary application-secret care (the same care as a database
  # credential or API key), not merely as configuration.
  module Identity
    # Default local RP key lifetime: 10 years (design doc, "One Signing Key
    # and One Encryption Key").
    DEFAULT_LIFETIME = 3650 * 86_400

    class Error < StandardError; end

    # The stored identity bundle holds classical keys (Ed25519 signing,
    # X25519 encryption). The IDP refuses them. Use load_local_rp_identity
    # to make a new post-quantum identity.
    class ClassicalIdentity < Error
      def initialize(msg = 'stored local RP identity has classical keys; make a new identity') = super
    end

    # Input to generate_local_rp_identity. Big-config, single struct, per
    # the design doc's "SDK API Shape".
    GenerateLocalRpIdentityConfig = Struct.new(
      :app_name, :now, :local_domain_hint, :supported_suites, :lifetime,
      keyword_init: true
    )

    # A local RP's full key material: signing keypair, encryption keypair,
    # the self-signed descriptor binding them (which also carries app_name,
    # local_domain_hint, supported_suites, and the created/expires
    # timestamps), and the identity fingerprint.
    #
    # Private key fields are the raw 32-byte seeds -- see the module docs'
    # security note before persisting them. The public keys are ML-DSA-65
    # (1952 bytes) and X-Wing (1216 bytes).
    LocalRpKeyMaterial = Struct.new(
      :signing_private_key, :signing_public_key,
      :encryption_private_key, :encryption_public_key,
      :descriptor, :fingerprint,
      keyword_init: true
    )

    module_function

    # `generate_local_rp_identity(config) -> LocalRpKeyMaterial` (design
    # doc, "SDK API Shape"). Generates a fresh ML-DSA-65 signing keypair and
    # a SEPARATE X-Wing encryption keypair (never algebraically derived --
    # design doc's "Encryption Key Is Separate, Not Derived"), builds and
    # self-signs the SignedLocalRpDescriptor binding them, and returns
    # everything the app needs to persist.
    def generate_local_rp_identity(config)
      raise Error, 'app_name must not be empty' if config.app_name.nil? || config.app_name.strip.empty?

      signing_public_key, signing_private_key = Crypto.generate_signing_keypair
      encryption_public_key, encryption_private_key = Crypto.generate_kem_keypair

      suites = config.supported_suites || Crypto::AeadSuite.all_supported
      raise Error, 'supported_suites must not be empty' if suites.empty?

      lifetime = config.lifetime || DEFAULT_LIFETIME
      created_at = Timeutil.to_rfc3339(config.now)
      expires_at = Timeutil.to_rfc3339(config.now + lifetime)

      descriptor = LocalRp.build_local_rp_descriptor(
        config.app_name, config.local_domain_hint, signing_public_key, encryption_public_key,
        suites.dup, created_at, expires_at
      )
      fingerprint = descriptor.fingerprint
      signed_descriptor = LocalRp.sign_local_rp_descriptor(descriptor, signing_private_key)

      LocalRpKeyMaterial.new(
        signing_private_key: signing_private_key,
        signing_public_key: signing_public_key,
        encryption_private_key: encryption_private_key,
        encryption_public_key: encryption_public_key,
        descriptor: signed_descriptor,
        fingerprint: fingerprint
      )
    end

    # ---------------------------------------------------------------
    # Byte storage helpers (design doc: "Byte Storage Helpers")
    # ---------------------------------------------------------------

    # Signing private key (its 32-byte seed) -> bytes. The public key
    # travels in the descriptor; it is not stored separately.
    def signing_key_to_bytes(key) = key.dup

    def signing_key_from_bytes(data)
      raise Error, "signing private key must be 32 bytes, got #{data.bytesize}" unless data.bytesize == 32

      data.dup
    end

    # Encryption private key (its 32-byte X-Wing seed) -> bytes.
    def encryption_key_to_bytes(key) = key.dup

    def encryption_key_from_bytes(data)
      raise Error, "encryption private key must be 32 bytes, got #{data.bytesize}" unless data.bytesize == 32

      data.dup
    end

    # The canonical fingerprint string form -- a pass-through, since in
    # this SDK the fingerprint IS a hex string already.
    def fingerprint_to_string(fp) = fp

    # Parse/validate a fingerprint string: exactly 64 lowercase-normalized
    # hex characters (a SHA-256 digest). Rejects anything else so a
    # malformed value can never silently pass as a pin or an identity.
    def fingerprint_from_string(str)
      return str.downcase if Dns.valid_fingerprint?(str)

      raise Error, "not a valid fingerprint (want 64 hex chars): #{str.inspect}"
    end

    # Magic prefix for the identity-bundle byte format below. This is an
    # SDK-local storage convenience, NOT a protocol wire format -- nothing
    # in the design doc's Wire Precision governs it, and no conformance
    # vector covers it. `LKI2` holds ML-DSA-65 + X-Wing seeds.
    IDENTITY_BUNDLE_MAGIC = 'LKI2'.b

    # The magic of a bundle from an SDK before the post-quantum release:
    # Ed25519 + X25519 keys, same layout. load_local_rp_identity re-keys it.
    CLASSICAL_IDENTITY_BUNDLE_MAGIC = 'LKI1'.b

    BUNDLE_HEADER_LEN = 4 + 32 + 32 + 4

    # `local_rp_identity_to_bytes(identity) -> bytes` (design doc, "SDK API
    # Shape" + "Byte Storage Helpers": "identity bundle"). Packs both
    # private keys and the signed descriptor (which already carries both
    # public keys, app_name, local_domain_hint, supported_suites, and the
    # created/expires timestamps) into one opaque blob an app can store as
    # a single secret/config value. Layout: MAGIC(4) ||
    # signing_private_key(32) || encryption_private_key(32) ||
    # descriptor_len(4, BE) || descriptor_cbor.
    def local_rp_identity_to_bytes(identity)
      descriptor_bytes = identity.descriptor.to_cbor
      out = IDENTITY_BUNDLE_MAGIC.dup
      out << identity.signing_private_key
      out << identity.encryption_private_key
      out << [descriptor_bytes.bytesize].pack('N')
      out << descriptor_bytes
      out
    end

    # The inverse of local_rp_identity_to_bytes. The public keys and the
    # fingerprint come from the embedded descriptor. The function checks
    # that the descriptor names ML-DSA-65 and X-Wing and that both public
    # keys come from the stored seeds, so a damaged or mixed-up bundle fails
    # here and not at first use. It does no signature or expiry check (that
    # is check_expirations's and the protocol verification chain's job).
    #
    # A classical bundle (from an SDK before the post-quantum release)
    # raises ClassicalIdentity. Use load_local_rp_identity to re-key it.
    def local_rp_identity_from_bytes(data)
      raise Error, 'identity bundle too short' if data.bytesize < BUNDLE_HEADER_LEN

      magic = data.byteslice(0, 4)
      raise ClassicalIdentity if magic == CLASSICAL_IDENTITY_BUNDLE_MAGIC
      raise Error, 'identity bundle has an unrecognized magic prefix' unless magic == IDENTITY_BUNDLE_MAGIC

      signing_private_key = data.byteslice(4, 32)
      encryption_private_key = data.byteslice(36, 32)
      descriptor_len = data.byteslice(68, 4).unpack1('N')
      descriptor_bytes = data.byteslice(BUNDLE_HEADER_LEN, descriptor_len)
      if descriptor_bytes.nil? || descriptor_bytes.bytesize != descriptor_len
        raise Error, 'identity bundle descriptor length exceeds available bytes'
      end

      signed_descriptor =
        begin
          Types::SignedLocalRpDescriptor.from_cbor(descriptor_bytes)
        rescue StandardError => e
          raise Error, "identity bundle descriptor: #{e.message}"
        end

      descriptor =
        begin
          Types::LocalRpDescriptor.from_cbor(signed_descriptor.descriptor)
        rescue StandardError => e
          raise Error, "identity bundle descriptor payload: #{e.message}"
        end

      if descriptor.signing_algorithm != LocalRp::LOCAL_RP_SIGNING_ALGORITHM ||
         descriptor.encryption_algorithm != LocalRp::LOCAL_RP_ENCRYPTION_ALGORITHM
        raise ClassicalIdentity
      end

      begin
        signing_public_key = Crypto.ml_dsa_65_public_key(signing_private_key)
        encryption_public_key = Crypto.x_wing_public_key(encryption_private_key)
      rescue Crypto::Error => e
        raise Error, "identity bundle private key: #{e.message}"
      end
      if signing_public_key != descriptor.signing_public_key || encryption_public_key != descriptor.encryption_public_key
        raise Error, 'identity bundle private keys do not match its descriptor'
      end

      LocalRpKeyMaterial.new(
        signing_private_key: signing_private_key.dup,
        signing_public_key: signing_public_key,
        encryption_private_key: encryption_private_key.dup,
        encryption_public_key: encryption_public_key,
        descriptor: signed_descriptor,
        fingerprint: descriptor.fingerprint
      )
    end

    # What load_local_rp_identity returns. `replaced_fingerprint` is set
    # when the stored bundle was classical and this call made a new
    # identity: it is the fingerprint of the old identity, so the operator
    # can revoke it at the IDP. When it is set, the app must save `identity`
    # (local_rp_identity_to_bytes) and only then delete the old bundle.
    LoadedLocalRpIdentity = Struct.new(:identity, :replaced_fingerprint, keyword_init: true) do
      def rekeyed? = !replaced_fingerprint.nil?
    end

    # Load a stored identity bundle, and re-key it when it is classical
    # (docs/post-quantum-migration.md, D14). Call it at each start of the
    # app.
    #
    # - A post-quantum bundle loads as local_rp_identity_from_bytes loads
    #   it, and `config` is not used.
    # - A classical bundle (Ed25519 + X25519, from an older SDK) is not
    #   changed. The function makes a new ML-DSA-65 + X-Wing identity from
    #   `config` and returns it with the old fingerprint. The app saves the
    #   new bundle first, then deletes the old one. On the next login, the
    #   IDP shows the new descriptor, and the operator approves it again.
    # - Any other bad bundle is an error. The function never replaces a
    #   bundle that it cannot read: that can be damage, not an old format.
    def load_local_rp_identity(data, config)
      LoadedLocalRpIdentity.new(identity: local_rp_identity_from_bytes(data), replaced_fingerprint: nil)
    rescue ClassicalIdentity
      LoadedLocalRpIdentity.new(
        identity: generate_local_rp_identity(config),
        replaced_fingerprint: classical_bundle_fingerprint(data)
      )
    end

    # The fingerprint of a classical bundle's Ed25519 signing key. nil when
    # the bundle is too short to hold a seed.
    def classical_bundle_fingerprint(data)
      seed = data.byteslice(4, 32)
      return nil if seed.nil? || seed.bytesize != 32

      Crypto.fingerprint(OpenSSL::PKey.new_raw_private_key('ED25519', seed).raw_public_key)
    rescue OpenSSL::PKey::PKeyError
      nil
    end
    private_class_method :classical_bundle_fingerprint
  end
end
