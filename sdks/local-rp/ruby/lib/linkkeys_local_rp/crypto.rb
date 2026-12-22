# frozen_string_literal: true

require_relative 'openssl_gem'
require 'digest'
require 'securerandom'
require_relative 'timeutil'

module LinkkeysLocalRp
  # Crypto primitives for the local-RP SDK, all from the `openssl` gem:
  #
  # - Signing: ML-DSA-65 (FIPS 204, pure mode, empty context). The private
  #   key is the 32-byte seed (xi); the key pair comes from the seed.
  #   Signing is hedged (randomized). Ed25519 is verify-only, and only
  #   before CLASSICAL_SUNSET_UNIX (as `liblinkkeys::crypto`).
  # - Encryption: the X-Wing hybrid KEM (draft-connolly-cfrg-xwing-kem-06),
  #   built here from OpenSSL's ML-KEM-768, X25519, SHAKE256 and SHA3-256.
  #   The private key is the 32-byte X-Wing seed.
  # - AEAD: AES-256-GCM and ChaCha20-Poly1305. KDF: HKDF-SHA256.
  #
  # Every function here is pure: no I/O, no network, no filesystem. A
  # function that depends on the time takes `now` (the Ed25519 sunset check
  # defaults it to the system clock, as liblinkkeys does).
  module Crypto
    ALGORITHM_ML_DSA_65 = 'ml_dsa_65'
    ALGORITHM_X_WING = 'x_wing'
    # Classical labels. They decode, but this SDK makes no such keys.
    ALGORITHM_ED25519 = 'ed25519'
    ALGORITHM_X25519 = 'x25519'

    AEAD_SUITE_AES_256_GCM = 'aes-256-gcm'
    AEAD_SUITE_CHACHA20_POLY1305 = 'chacha20-poly1305'

    # Ed25519 signatures fail at and after this instant
    # (2027-01-21T00:00:00Z; `liblinkkeys::crypto::CLASSICAL_SUNSET_UNIX`).
    CLASSICAL_SUNSET_UNIX = 1_800_489_600

    ML_DSA_65_PUBLIC_KEY_LEN = 1952
    ML_DSA_65_SIGNATURE_LEN = 3309
    X_WING_PUBLIC_KEY_LEN = 1216
    X_WING_CIPHERTEXT_LEN = 1120
    PRIVATE_KEY_SEED_LEN = 32

    ML_KEM_768_PUBLIC_KEY_LEN = 1184
    ML_KEM_768_CIPHERTEXT_LEN = 1088
    # draft-connolly-cfrg-xwing-kem-06 §5: the 6-byte combiner label `\.//^\`.
    X_WING_LABEL = "\\.//^\\".b

    ML_DSA_65_OID = '2.16.840.1.101.3.4.3.18'
    ML_KEM_768_OID = '2.16.840.1.101.3.4.4.2'

    class Error < StandardError; end
    class SigningFailed < Error; end
    class VerificationFailed < Error; end

    class UnsupportedAlgorithm < Error
      attr_reader :algorithm

      def initialize(algorithm)
        @algorithm = algorithm
        super("unsupported algorithm: #{algorithm}")
      end
    end

    class EncryptionFailed < Error; end
    class DecryptionFailed < Error; end
    class InvalidKeyLength < Error; end

    # ---------------------------------------------------------------
    # Signing / AEAD suite registries
    # ---------------------------------------------------------------

    module SigningAlgorithm
      ML_DSA_65 = ALGORITHM_ML_DSA_65
      ED25519 = ALGORITHM_ED25519

      module_function

      # The signing algorithm of a key algorithm label, or nil when the key
      # cannot sign (a KEM key) or the label is unknown.
      def parse_str(s) = [ML_DSA_65, ED25519].include?(s) ? s : nil

      # The algorithms this SDK can verify at `now`, in preference order.
      def all_supported(now = Time.now)
        Crypto.classical_accepted_at?(now) ? [ML_DSA_65, ED25519].freeze : [ML_DSA_65].freeze
      end
    end

    module AeadSuite
      AES_256_GCM = AEAD_SUITE_AES_256_GCM
      CHACHA20_POLY1305 = AEAD_SUITE_CHACHA20_POLY1305
      ALL = [AES_256_GCM, CHACHA20_POLY1305].freeze

      module_function

      def parse_str(s) = ALL.include?(s) ? s : nil
      def all_supported = ALL

      # Pick the first suite in `advertised` (preference order) this
      # implementation supports. Used by whichever side chooses among an
      # advertised list, so a suite outside the advertised list can never be
      # selected.
      def select_supported(advertised)
        advertised.each do |s|
          suite = parse_str(s)
          return suite unless suite.nil?
        end
        nil
      end
    end

    module_function

    # True while Ed25519 signatures are still accepted at `now`.
    def classical_accepted_at?(now) = now.to_i < CLASSICAL_SUNSET_UNIX

    # ---------------------------------------------------------------
    # Deterministic signatures (tests only)
    # ---------------------------------------------------------------

    # Run the block with FIPS 204 deterministic ML-DSA signing (rnd = 32
    # zero bytes), so a test can compare its signatures with the fixed
    # conformance vectors. Production code must never call this: hedged
    # signing is the default. The setting is per thread.
    def with_deterministic_signatures
      previous = Thread.current[:linkkeys_deterministic_signatures]
      Thread.current[:linkkeys_deterministic_signatures] = true
      yield
    ensure
      Thread.current[:linkkeys_deterministic_signatures] = previous
    end

    # ---------------------------------------------------------------
    # ML-DSA-65
    # ---------------------------------------------------------------

    # A PKCS#8 PrivateKeyInfo in the seed-only form of
    # draft-ietf-lamps-dilithium-certificates / -kyber-certificates: the
    # privateKey OCTET STRING holds `[0] IMPLICIT OCTET STRING` (the seed).
    # OpenSSL derives the full key from it.
    def pkcs8_seed_der(oid, seed)
      inner = [0x80, seed.bytesize].pack('C2') + seed.b
      OpenSSL::ASN1::Sequence.new([
                                    OpenSSL::ASN1::Integer.new(0),
                                    OpenSSL::ASN1::Sequence.new([OpenSSL::ASN1::ObjectId.new(oid)]),
                                    OpenSSL::ASN1::OctetString.new(inner)
                                  ]).to_der
    end
    private_class_method :pkcs8_seed_der

    def ml_dsa_65_private_pkey(seed)
      raise InvalidKeyLength, 'ML-DSA-65 private key must be a 32-byte seed' unless seed.bytesize == PRIVATE_KEY_SEED_LEN

      OpenSSL::PKey.read(pkcs8_seed_der(ML_DSA_65_OID, seed))
    rescue OpenSSL::PKey::PKeyError => e
      raise InvalidKeyLength, "ML-DSA-65 seed rejected: #{e.message}"
    end
    private_class_method :ml_dsa_65_private_pkey

    # The ML-DSA-65 public key (1952 bytes) of a 32-byte seed.
    def ml_dsa_65_public_key(seed) = ml_dsa_65_private_pkey(seed).raw_public_key

    # A new ML-DSA-65 key pair: [public_key (1952 bytes), seed (32 bytes)].
    def generate_signing_keypair
      seed = SecureRandom.random_bytes(PRIVATE_KEY_SEED_LEN)
      [ml_dsa_65_public_key(seed), seed]
    end

    # Sign `message`. Only ML-DSA-65 signs: this SDK makes no classical
    # signatures.
    def sign_with_algorithm(algorithm, message, private_key_bytes)
      raise UnsupportedAlgorithm, algorithm unless algorithm == SigningAlgorithm::ML_DSA_65

      pkey = ml_dsa_65_private_pkey(private_key_bytes)
      options = Thread.current[:linkkeys_deterministic_signatures] ? { 'deterministic' => '1' } : {}
      pkey.sign(nil, message, options)
    rescue OpenSSL::PKey::PKeyError => e
      raise SigningFailed, e.message
    end

    # Raises VerificationFailed (or InvalidKeyLength / UnsupportedAlgorithm)
    # on failure; returns nil on success. An Ed25519 signature fails at and
    # after the classical sunset (`now`).
    def verify_with_algorithm(algorithm, message, signature, public_key_bytes, now: Time.now)
      case algorithm
      when SigningAlgorithm::ML_DSA_65
        unless public_key_bytes.bytesize == ML_DSA_65_PUBLIC_KEY_LEN
          raise InvalidKeyLength, 'ML-DSA-65 public key must be 1952 bytes'
        end
        raise VerificationFailed, 'ML-DSA-65 signature must be 3309 bytes' unless signature.bytesize == ML_DSA_65_SIGNATURE_LEN

        pkey = OpenSSL::PKey.new_raw_public_key('ML-DSA-65', public_key_bytes)
      when SigningAlgorithm::ED25519
        raise UnsupportedAlgorithm, 'ed25519 (classical sunset passed)' unless classical_accepted_at?(now)
        raise InvalidKeyLength, 'Ed25519 public key must be 32 bytes' unless public_key_bytes.bytesize == 32

        pkey = OpenSSL::PKey.new_raw_public_key('ED25519', public_key_bytes)
      else
        raise UnsupportedAlgorithm, algorithm
      end
      raise VerificationFailed, 'signature verification failed' unless pkey.verify(nil, signature, message)

      nil
    rescue OpenSSL::PKey::PKeyError => e
      raise VerificationFailed, e.message
    end

    # Parse a wire-format key algorithm label before verifying -- the entry
    # point for every signed-object verifier. A KEM key algorithm cannot
    # sign and is UnsupportedAlgorithm.
    def resolve_and_verify(algorithm, message, signature, public_key_bytes, now: Time.now)
      alg = SigningAlgorithm.parse_str(algorithm)
      raise UnsupportedAlgorithm, algorithm if alg.nil?

      verify_with_algorithm(alg, message, signature, public_key_bytes, now: now)
    end

    # sha256(public_key_bytes) lowercase hex -- the canonical LinkKeys
    # fingerprint format used everywhere (DNS fp=, local RP identity).
    def fingerprint(public_key_bytes)
      Digest::SHA256.hexdigest(public_key_bytes)
    end

    module KeyValidity
      VALID = :valid
      REVOKED = :revoked
      EXPIRED = :expired
      BAD_EXPIRY = :bad_expiry
    end

    # `now` is an explicit Time (never read from the system clock in this
    # function, mirroring liblinkkeys's WASM-viable discipline).
    def signing_key_validity(expires_at, revoked_at, now)
      return KeyValidity::REVOKED unless revoked_at.nil?

      begin
        expires = Timeutil.parse_rfc3339(expires_at)
      rescue ArgumentError
        return KeyValidity::BAD_EXPIRY
      end
      now > expires ? KeyValidity::EXPIRED : KeyValidity::VALID
    end

    # ---------------------------------------------------------------
    # X-Wing (draft-connolly-cfrg-xwing-kem-06)
    # ---------------------------------------------------------------

    # The expanded key of an X-Wing seed: [ML-KEM-768 private PKey,
    # X25519 private PKey]. Draft §5.2: expanded = SHAKE256(seed, 96);
    # ML-KEM-768 key from expanded[0, 64] (d || z), X25519 key
    # expanded[64, 32].
    def x_wing_expand(seed)
      raise InvalidKeyLength, 'X-Wing private key must be a 32-byte seed' unless seed.bytesize == PRIVATE_KEY_SEED_LEN

      shake = OpenSSL::Digest.new('SHAKE256')
      shake.update(seed)
      expanded = shake.squeeze(96)
      ml_kem = OpenSSL::PKey.read(pkcs8_seed_der(ML_KEM_768_OID, expanded.byteslice(0, 64)))
      x25519 = OpenSSL::PKey.new_raw_private_key('X25519', expanded.byteslice(64, 32))
      [ml_kem, x25519]
    rescue OpenSSL::PKey::PKeyError => e
      raise InvalidKeyLength, "X-Wing seed rejected: #{e.message}"
    end
    private_class_method :x_wing_expand

    # SHA3-256(ss_M || ss_X || ct_X || pk_X || label), draft §5.3.
    def x_wing_combiner(ss_m, ss_x, ct_x, pk_x)
      OpenSSL::Digest.digest('SHA3-256', ss_m + ss_x + ct_x + pk_x + X_WING_LABEL)
    end
    private_class_method :x_wing_combiner

    def reject_non_contributory(ss_x)
      raise DecryptionFailed, 'non-contributory X25519 share rejected' if ss_x == ("\x00" * 32).b
    end
    private_class_method :reject_non_contributory

    # The X-Wing public key (1216 bytes: pk_M(1184) || pk_X(32)) of a seed.
    def x_wing_public_key(seed)
      ml_kem, x25519 = x_wing_expand(seed)
      ml_kem.raw_public_key + x25519.raw_public_key
    end

    # A new X-Wing key pair: [public_key (1216 bytes), seed (32 bytes)].
    def generate_kem_keypair
      seed = SecureRandom.random_bytes(PRIVATE_KEY_SEED_LEN)
      [x_wing_public_key(seed), seed]
    end

    # The public key of a KEM private key. Only `x_wing`.
    def kem_public_key(algorithm, private_key_bytes)
      raise UnsupportedAlgorithm, algorithm.to_s unless algorithm == ALGORITHM_X_WING

      x_wing_public_key(private_key_bytes)
    end

    # X-Wing encapsulation to `recipient_public` with OS randomness.
    # Returns [kem_ciphertext (1120 bytes), shared_secret (32 bytes)].
    # OpenSSL takes no caller randomness here, so this SDK cannot reproduce
    # the draft's deterministic encapsulation vectors (it checks key
    # generation and decapsulation against them instead).
    def kem_encapsulate(algorithm, recipient_public)
      raise UnsupportedAlgorithm, algorithm.to_s unless algorithm == ALGORITHM_X_WING
      raise InvalidKeyLength, 'X-Wing public key must be 1216 bytes' unless recipient_public.bytesize == X_WING_PUBLIC_KEY_LEN

      pk_m = recipient_public.byteslice(0, ML_KEM_768_PUBLIC_KEY_LEN)
      pk_x = recipient_public.byteslice(ML_KEM_768_PUBLIC_KEY_LEN, 32)
      ct_m, ss_m = OpenSSL::PKey.new_raw_public_key('ML-KEM-768', pk_m).encapsulate
      ephemeral = OpenSSL::PKey.generate_key('X25519')
      ct_x = ephemeral.raw_public_key
      ss_x = ephemeral.derive(OpenSSL::PKey.new_raw_public_key('X25519', pk_x))
      raise EncryptionFailed, 'non-contributory X25519 recipient key rejected' if ss_x == ("\x00" * 32).b

      [ct_m + ct_x, x_wing_combiner(ss_m, ss_x, ct_x, pk_x)]
    rescue OpenSSL::PKey::PKeyError => e
      raise EncryptionFailed, "X-Wing encapsulation failed: #{e.message}"
    end

    # X-Wing decapsulation with the 32-byte seed. Returns
    # [shared_secret, recipient_public_key]. Rejects a ciphertext that is
    # not 1120 bytes, and a non-contributory X25519 part (an all-zero
    # X25519 shared secret), as liblinkkeys does. A wrong key gives a
    # different shared secret (ML-KEM implicit rejection); the AEAD tag
    # check then fails.
    def kem_decapsulate(algorithm, kem_ciphertext, recipient_private)
      raise UnsupportedAlgorithm, algorithm.to_s unless algorithm == ALGORITHM_X_WING
      unless kem_ciphertext.bytesize == X_WING_CIPHERTEXT_LEN
        raise DecryptionFailed, 'invalid KEM ciphertext length'
      end

      ml_kem, x25519 = x_wing_expand(recipient_private)
      ct_m = kem_ciphertext.byteslice(0, ML_KEM_768_CIPHERTEXT_LEN)
      ct_x = kem_ciphertext.byteslice(ML_KEM_768_CIPHERTEXT_LEN, 32)
      ss_m = ml_kem.decapsulate(ct_m)
      ss_x =
        begin
          x25519.derive(OpenSSL::PKey.new_raw_public_key('X25519', ct_x))
        rescue OpenSSL::PKey::PKeyError
          # OpenSSL refuses a low-order point at derive(): the same
          # non-contributory case as an all-zero result.
          raise DecryptionFailed, 'non-contributory X25519 share rejected'
        end
      reject_non_contributory(ss_x)
      pk_x = x25519.raw_public_key
      [x_wing_combiner(ss_m, ss_x, ct_x, pk_x), ml_kem.raw_public_key + pk_x]
    rescue OpenSSL::PKey::PKeyError => e
      raise DecryptionFailed, "X-Wing decapsulation failed: #{e.message}"
    end

    # The KEM box KDF (`liblinkkeys::crypto::kem_box_kdf`). Context:
    # `tag || suite_id_utf8 || kem_id_utf8 || kem_ciphertext ||
    # recipient_public`, raw concatenation. AEAD key =
    # HKDF-SHA256(salt none, ikm shared_secret).expand(context, 32). The
    # context is also the AEAD AAD prefix. Returns [aead_key, context].
    def kem_box_kdf(tag, suite, kem, kem_ciphertext, recipient_public, shared_secret)
      context = tag.b + suite.b + kem.b + kem_ciphertext.b + recipient_public.b
      [hkdf_sha256_expand(shared_secret, context, 32), context]
    end

    # ---------------------------------------------------------------
    # AEAD / HKDF
    # ---------------------------------------------------------------

    def aead_encrypt(suite, key, nonce, aad, plaintext)
      cipher = OpenSSL::Cipher.new(cipher_name_for(suite))
      cipher.encrypt
      cipher.key = key
      cipher.iv = nonce
      cipher.auth_data = aad
      ciphertext = cipher.update(plaintext) + cipher.final
      ciphertext + cipher.auth_tag
    rescue OpenSSL::Cipher::CipherError => e
      raise EncryptionFailed, e.message
    end

    def aead_decrypt(suite, key, nonce, aad, ciphertext)
      raise DecryptionFailed, 'ciphertext too short to contain an AEAD tag' if ciphertext.bytesize < 16

      tag = ciphertext.byteslice(-16, 16)
      body = ciphertext.byteslice(0, ciphertext.bytesize - 16)

      cipher = OpenSSL::Cipher.new(cipher_name_for(suite))
      cipher.decrypt
      cipher.key = key
      cipher.iv = nonce
      cipher.auth_tag = tag
      cipher.auth_data = aad
      cipher.update(body) + cipher.final
    rescue OpenSSL::Cipher::CipherError => e
      raise DecryptionFailed, "AEAD authentication failed: #{e.message}"
    end

    def cipher_name_for(suite)
      case suite
      when AeadSuite::AES_256_GCM then 'aes-256-gcm'
      when AeadSuite::CHACHA20_POLY1305 then 'chacha20-poly1305'
      else raise UnsupportedAlgorithm, suite.to_s
      end
    end
    private_class_method :cipher_name_for

    # Full HKDF-SHA256 (extract-then-expand), no salt. RFC 5869: an absent
    # salt is HashLen zero bytes; HMAC zero-pads a short key, so an empty
    # salt gives the same result.
    def hkdf_sha256_expand(shared_secret, info, length = 32)
      OpenSSL::KDF.hkdf(shared_secret, salt: '', info: info, length: length, hash: 'SHA256')
    end
  end
end
