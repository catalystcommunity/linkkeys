defmodule LinkkeysLocalRp.Crypto do
  @moduledoc """
  Signature, KEM, AEAD, HKDF and fingerprint primitives over Erlang/OTP's
  stdlib `:crypto` (OTP 28.1+ linked to OpenSSL 3.5+), with no hex
  dependency.

  - Signatures: ML-DSA-65 (FIPS 204, pure, empty context). Every key this
    SDK makes is ML-DSA-65. `verify/5` also accepts a domain's classical
    Ed25519 key, but only before `classical_sunset_unix/0`
    (2027-01-21T00:00:00Z), the same rule as liblinkkeys
    `crypto::resolve_and_verify`.
  - Encryption: the X-Wing KEM (`LinkkeysLocalRp.Pq`) plus HKDF-SHA256 and
    `aes-256-gcm` or `chacha20-poly1305` (`:crypto_one_time_aead`).
  - HKDF is hand-rolled over `:crypto.mac(:hmac, :sha256, ...)`.
  """

  alias LinkkeysLocalRp.Pq

  @aead_suite_aes_256_gcm "aes-256-gcm"
  @aead_suite_chacha20_poly1305 "chacha20-poly1305"
  @algorithm_ed25519 "ed25519"
  @algorithm_ml_dsa_65 "ml_dsa_65"
  @algorithm_x_wing "x_wing"

  # End of the classical migration window (liblinkkeys
  # crypto::CLASSICAL_SUNSET_UNIX): no Ed25519 signature verifies at or
  # after this instant.
  @classical_sunset_unix 1_800_489_600

  def aead_suite_aes_256_gcm, do: @aead_suite_aes_256_gcm
  def aead_suite_chacha20_poly1305, do: @aead_suite_chacha20_poly1305
  def algorithm_ed25519, do: @algorithm_ed25519
  def algorithm_ml_dsa_65, do: @algorithm_ml_dsa_65
  def algorithm_x_wing, do: @algorithm_x_wing
  def classical_sunset_unix, do: @classical_sunset_unix

  @doc "True while a classical (Ed25519) signature is still accepted at `now`."
  def classical_accepted_at?(%DateTime{} = now), do: DateTime.to_unix(now) < @classical_sunset_unix

  @doc "All AEAD suite ids this SDK supports, in preference order."
  def all_supported_suites, do: [@aead_suite_aes_256_gcm, @aead_suite_chacha20_poly1305]

  @doc "Parse a wire suite id string; returns nil for anything outside the registry (never case-folded, never 'close enough')."
  def parse_suite(@aead_suite_aes_256_gcm), do: @aead_suite_aes_256_gcm
  def parse_suite(@aead_suite_chacha20_poly1305), do: @aead_suite_chacha20_poly1305
  def parse_suite(_), do: nil

  @doc "Pick the first suite in `advertised` (preference order) that is a registry member. Used so a suite outside the advertised list can never be selected."
  def select_supported_suite(advertised) when is_list(advertised) do
    Enum.find_value(advertised, fn s -> parse_suite(s) end)
  end

  @doc "sha256(public_key_bytes) lowercase hex — the canonical LinkKeys fingerprint format."
  def fingerprint(public_key_bytes) when is_binary(public_key_bytes) do
    :crypto.hash(:sha256, public_key_bytes) |> Base.encode16(case: :lower)
  end

  @doc "A new ML-DSA-65 signing key pair. Returns `{public_key(1952), private_seed(32)}`."
  def generate_signing_keypair, do: Pq.ml_dsa_65_generate()

  @doc "The ML-DSA-65 public key of a 32-byte private seed."
  def signing_public_key(seed), do: Pq.ml_dsa_65_public_key(seed)

  @doc "A new X-Wing encryption key pair. Returns `{public_key(1216), private_seed(32)}`."
  def generate_kem_keypair, do: Pq.x_wing_generate()

  @doc "The X-Wing public key of a 32-byte private seed."
  def kem_public_key(seed), do: Pq.x_wing_public_key(seed)

  @doc "Sign `message` with ML-DSA-65 (hedged) and a 32-byte private seed."
  def sign(message, private_seed), do: Pq.ml_dsa_65_sign(message, private_seed)

  @doc """
  Verify a signature by a key of `algorithm` (a `KeyAlgorithm` text id) at
  `now`. Returns a boolean and never raises. `ml_dsa_65` always verifies;
  `ed25519` verifies only before the classical sunset; every other
  algorithm (a KEM key, an unknown id) is refused.
  """
  def verify(algorithm, message, signature, public_key, now \\ DateTime.utc_now())

  def verify(@algorithm_ml_dsa_65, message, signature, public_key, _now),
    do: Pq.ml_dsa_65_verify(message, signature, public_key)

  def verify(@algorithm_ed25519, message, signature, public_key, %DateTime{} = now) do
    classical_accepted_at?(now) and ed25519_verify(message, signature, public_key)
  end

  def verify(_algorithm, _message, _signature, _public_key, _now), do: false

  defp ed25519_verify(message, signature, public_key)
       when byte_size(public_key) == 32 and byte_size(signature) == 64 do
    :crypto.verify(:eddsa, :none, message, signature, [public_key, :ed25519])
  rescue
    _ -> false
  catch
    _, _ -> false
  end

  defp ed25519_verify(_message, _signature, _public_key), do: false

  @doc "HKDF-SHA256 extract-then-expand, salt = none (RFC 5869 defaults an absent salt to a zero-filled block)."
  def hkdf_sha256_expand(shared_secret, info, length \\ 32) do
    prk = :crypto.mac(:hmac, :sha256, <<>>, shared_secret)
    hkdf_expand(prk, info, length)
  end

  defp hkdf_expand(prk, info, length), do: do_expand(prk, info, length, 1, <<>>, <<>>)

  defp do_expand(_prk, _info, length, _i, _prev, acc) when byte_size(acc) >= length,
    do: binary_part(acc, 0, length)

  defp do_expand(prk, info, length, i, prev, acc) do
    block = :crypto.mac(:hmac, :sha256, prk, prev <> info <> <<i>>)
    do_expand(prk, info, length, i + 1, block, acc <> block)
  end

  @doc """
  AEAD encrypt. `suite` is `"aes-256-gcm"` or `"chacha20-poly1305"`.
  Returns ciphertext with the 16-byte auth tag appended (matching the
  RustCrypto `aes-gcm`/`chacha20poly1305` crates' output shape the
  conformance vectors were generated against).
  """
  def aead_encrypt(suite, key, nonce, aad, plaintext) do
    erlang_cipher = suite_to_erlang_cipher!(suite)
    {ciphertext, tag} = :crypto.crypto_one_time_aead(erlang_cipher, key, nonce, plaintext, aad, true)
    ciphertext <> tag
  end

  @doc "AEAD decrypt. Returns `{:ok, plaintext}` or `{:error, :decryption_failed}` — never raises on a bad tag."
  def aead_decrypt(suite, key, nonce, aad, ciphertext_and_tag) when byte_size(ciphertext_and_tag) >= 16 do
    erlang_cipher = suite_to_erlang_cipher!(suite)
    tag_len = 16
    ct_len = byte_size(ciphertext_and_tag) - tag_len
    <<ct::binary-size(^ct_len), tag::binary-size(^tag_len)>> = ciphertext_and_tag

    case :crypto.crypto_one_time_aead(erlang_cipher, key, nonce, ct, aad, tag, false) do
      :error -> {:error, :decryption_failed}
      plaintext when is_binary(plaintext) -> {:ok, plaintext}
    end
  rescue
    _ -> {:error, :decryption_failed}
  end

  def aead_decrypt(_suite, _key, _nonce, _aad, _too_short), do: {:error, :decryption_failed}

  defp suite_to_erlang_cipher!(@aead_suite_aes_256_gcm), do: :aes_256_gcm
  defp suite_to_erlang_cipher!(@aead_suite_chacha20_poly1305), do: :chacha20_poly1305
  defp suite_to_erlang_cipher!(other), do: raise(ArgumentError, "unsupported AEAD suite: #{inspect(other)}")

  @doc """
  `sha256(bytes)` — used to hash a claim ticket the same way a key is
  fingerprinted (same routine as `fingerprint/1`, kept as a synonym for
  readability at call sites that hash a ticket rather than a key).
  """
  def sha256_hex(bytes), do: fingerprint(bytes)

  @doc """
  Constant-time byte-string equality, hand-rolled over `:erlang`/`Bitwise`
  (this package has zero hex dependencies, so `Plug.Crypto.secure_compare/2`
  isn't available). Used wherever a security-relevant decision compares two
  attacker-influenceable byte strings (e.g. `LocalRp.verify_nonce_state/4`'s
  nonce/state check) so the comparison never leaks, via wall-clock timing,
  how many leading bytes of a guess happened to match.

  Every byte pair is XORed and OR-accumulated across the *entire* length —
  deliberately never a `cond`/`case`/early `{:halt, ...}` that stops as soon
  as a mismatch is found, since that shape is exactly what turns an
  equality check into a timing oracle. Returns `false` immediately for a
  length mismatch: the values this SDK compares this way are always
  fixed-size (32-byte nonce/state), so leaking that a wrong-length value
  was even wrong-length carries no exploitable information.
  """
  @spec constant_time_equal?(binary, binary) :: boolean
  def constant_time_equal?(a, b) when is_binary(a) and is_binary(b) do
    if byte_size(a) != byte_size(b) do
      false
    else
      diff =
        0..(byte_size(a) - 1)
        |> Enum.reduce(0, fn i, acc ->
          Bitwise.bor(acc, Bitwise.bxor(:binary.at(a, i), :binary.at(b, i)))
        end)

      diff == 0
    end
  end
end
