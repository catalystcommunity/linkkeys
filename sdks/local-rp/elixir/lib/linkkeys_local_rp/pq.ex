defmodule LinkkeysLocalRp.Pq do
  @moduledoc """
  Post-quantum primitives: ML-DSA-65 (FIPS 204) and the X-Wing hybrid KEM
  (ML-KEM-768 + X25519, draft-connolly-cfrg-xwing-kem-06).

  OTP `:crypto` (OpenSSL 3.5+) does the operations that use a secret or
  check a value: ML-DSA-65 sign and verify, ML-KEM-768 encapsulation and
  decapsulation, X25519, SHA3 and SHAKE. This module adds only what OTP
  does not expose: the derivation of a public key from a 32-byte seed.

  Why: on OTP 29 with OpenSSL 4.1, `:crypto.generate_key(:mldsa65, [],
  {:seed, seed})` and the ML-KEM equivalent fail ("Can't get max size" /
  "Can't EVP_PKEY_new_raw_private_key"), but `:crypto.sign(:mldsa65, :none,
  msg, {:seed, seed})` works and `:crypto.decapsulate_key(:mlkem768, dk,
  ct)` works with the 2400-byte expanded key. So this module runs the
  FIPS 204 and FIPS 203 key generation (`KeyGen_internal`) in Elixir to get
  the public key (and, for ML-KEM, the expanded decapsulation key) from the
  seed. Key generation handles the seed, but the result is only public
  data plus the expanded ML-KEM key that OpenSSL then checks on import
  (it rejects a key whose `H(ek)` does not match). The NIST ACVP and
  X-Wing known-answer tests in `test/pq_test.exs` prove these functions.
  """

  # ------------------------------------------------------------------
  # ML-DSA-65 (FIPS 204)
  # ------------------------------------------------------------------

  @dsa_q 8_380_417
  @dsa_k 6
  @dsa_l 5

  @ml_dsa_65_public_key_len 1952
  @ml_dsa_65_signature_len 3309

  def ml_dsa_65_public_key_len, do: @ml_dsa_65_public_key_len
  def ml_dsa_65_signature_len, do: @ml_dsa_65_signature_len

  # zeta_k = 1753^BitRev8(k) mod q.
  @dsa_zetas (for k <- 0..255 do
                rev = for(<<(bit::1 <- <<k::8>>)>>, do: bit) |> Enum.reverse() |> Integer.undigits(2)
                Enum.reduce(List.duplicate(1753, rev), 1, fn g, acc -> rem(acc * g, 8_380_417) end)
              end)
             |> List.to_tuple()

  @doc "The ML-DSA-65 public key (1952 bytes) of a 32-byte seed (FIPS 204 `ML-DSA.KeyGen_internal`)."
  def ml_dsa_65_public_key(<<xi::binary-size(32)>>) do
    <<rho::binary-size(32), rho_prime::binary-size(64), _k::binary-size(32)>> =
      shake256(xi <> <<@dsa_k, @dsa_l>>, 128)

    s1 = for r <- 0..(@dsa_l - 1), do: dsa_rej_bounded_poly(rho_prime <> <<r::little-16>>)
    s2 = for r <- 0..(@dsa_k - 1), do: dsa_rej_bounded_poly(rho_prime <> <<r + @dsa_l::little-16>>)
    s1_hat = Enum.map(s1, &dsa_ntt/1)

    t1 =
      for {s2_r, r} <- Enum.with_index(s2) do
        acc =
          s1_hat
          |> Enum.with_index()
          |> Enum.map(fn {s1_s, s} -> dsa_pointwise(dsa_rej_ntt_poly(rho <> <<s, r>>), s1_s) end)
          |> Enum.reduce(fn a, b -> Enum.zip_with(a, b, &rem(&1 + &2, @dsa_q)) end)

        acc
        |> dsa_ntt_inverse()
        |> Enum.zip_with(s2_r, fn a, b -> Integer.mod(a + b, @dsa_q) end)
        |> Enum.map(&dsa_power2round_high/1)
      end

    rho <> Enum.map_join(t1, &pack_bits(&1, 10))
  end

  @doc "Sign with ML-DSA-65 (pure, empty context). OpenSSL uses the hedged (randomized) variant."
  def ml_dsa_65_sign(message, <<seed::binary-size(32)>>) do
    :crypto.sign(:mldsa65, :none, message, {:seed, seed})
  end

  @doc "Verify an ML-DSA-65 signature (pure, empty context). Returns a boolean and never raises."
  def ml_dsa_65_verify(message, signature, public_key)
      when is_binary(message) and byte_size(signature) == @ml_dsa_65_signature_len and
             byte_size(public_key) == @ml_dsa_65_public_key_len do
    :crypto.verify(:mldsa65, :none, message, signature, public_key) == true
  rescue
    _ -> false
  catch
    _, _ -> false
  end

  def ml_dsa_65_verify(_message, _signature, _public_key), do: false

  defp dsa_power2round_high(r) do
    r0 = rem(r, 8192)
    r0 = if r0 > 4096, do: r0 - 8192, else: r0
    div(r - r0, 8192)
  end

  # RejNTTPoly (FIPS 204 Algorithm 30): 3-byte samples from SHAKE128.
  defp dsa_rej_ntt_poly(seed), do: dsa_rej_ntt_poly(seed, 1008)

  defp dsa_rej_ntt_poly(seed, len) do
    case take_coeffs(shake128(seed, len), 256, &dsa_ntt_sample/1, []) do
      {:ok, coeffs} -> coeffs
      :short -> dsa_rej_ntt_poly(seed, len * 2)
    end
  end

  defp dsa_ntt_sample(<<b0, b1, b2, rest::binary>>) do
    z = b0 + 256 * b1 + 65_536 * Bitwise.band(b2, 127)
    {if(z < @dsa_q, do: [z], else: []), rest}
  end

  defp dsa_ntt_sample(_), do: :short

  # RejBoundedPoly (FIPS 204 Algorithm 31), eta = 4: two half-bytes per byte.
  defp dsa_rej_bounded_poly(seed), do: dsa_rej_bounded_poly(seed, 544)

  defp dsa_rej_bounded_poly(seed, len) do
    case take_coeffs(shake256(seed, len), 256, &dsa_bounded_sample/1, []) do
      {:ok, coeffs} -> coeffs
      :short -> dsa_rej_bounded_poly(seed, len * 2)
    end
  end

  defp dsa_bounded_sample(<<z, rest::binary>>) do
    z0 = Bitwise.band(z, 15)
    z1 = Bitwise.bsr(z, 4)
    take = for b <- [z0, z1], b < 9, do: Integer.mod(4 - b, @dsa_q)
    {take, rest}
  end

  defp dsa_bounded_sample(_), do: :short

  defp dsa_pointwise(a, b), do: Enum.zip_with(a, b, &rem(&1 * &2, @dsa_q))

  # NTT (FIPS 204 Algorithm 41). Each layer works on blocks of 2*len; block
  # i of the layer with length len uses zeta index 128/len + i.
  defp dsa_ntt(w) do
    Enum.reduce([128, 64, 32, 16, 8, 4, 2, 1], w, fn len, acc ->
      acc
      |> Enum.chunk_every(2 * len)
      |> Enum.with_index()
      |> Enum.flat_map(fn {block, i} ->
        z = elem(@dsa_zetas, div(128, len) + i)
        {a, b} = Enum.split(block, len)
        t = Enum.map(b, &rem(z * &1, @dsa_q))
        Enum.zip_with(a, t, &rem(&1 + &2, @dsa_q)) ++ Enum.zip_with(a, t, &Integer.mod(&1 - &2, @dsa_q))
      end)
    end)
  end

  # Inverse NTT (FIPS 204 Algorithm 42). Block i of the layer with length
  # len uses zeta index 256/len - 1 - i, negated.
  defp dsa_ntt_inverse(w) do
    out =
      Enum.reduce([1, 2, 4, 8, 16, 32, 64, 128], w, fn len, acc ->
        acc
        |> Enum.chunk_every(2 * len)
        |> Enum.with_index()
        |> Enum.flat_map(fn {block, i} ->
          z = elem(@dsa_zetas, div(256, len) - 1 - i)
          {a, b} = Enum.split(block, len)

          Enum.zip_with(a, b, &rem(&1 + &2, @dsa_q)) ++
            Enum.zip_with(a, b, fn x, y -> Integer.mod(z * (y - x), @dsa_q) end)
        end)
      end)

    Enum.map(out, &rem(&1 * 8_347_681, @dsa_q))
  end

  # ------------------------------------------------------------------
  # ML-KEM-768 (FIPS 203) key generation
  # ------------------------------------------------------------------

  @kem_q 3329
  @kem_k 3

  # zeta_i = 17^BitRev7(i) mod q; gamma_i = 17^(2*BitRev7(i)+1) mod q.
  @kem_bitrev7 for(i <- 0..127, do: for(<<(bit::1 <- <<i::7>>)>>, do: bit) |> Enum.reverse() |> Integer.undigits(2))
  @kem_zetas @kem_bitrev7
             |> Enum.map(fn rev -> Enum.reduce(List.duplicate(17, rev), 1, fn g, acc -> rem(acc * g, 3329) end) end)
             |> List.to_tuple()
  @kem_gammas @kem_bitrev7
              |> Enum.map(fn rev ->
                Enum.reduce(List.duplicate(17, 2 * rev + 1), 1, fn g, acc -> rem(acc * g, 3329) end)
              end)
              |> List.to_tuple()

  @doc """
  ML-KEM-768 `KeyGen_internal(d, z)`. Returns `{ek, dk}`: the 1184-byte
  encapsulation key and the 2400-byte expanded decapsulation key.
  """
  def ml_kem_768_keygen(<<d::binary-size(32)>>, <<z::binary-size(32)>>) do
    <<rho::binary-size(32), sigma::binary-size(32)>> = :crypto.hash(:sha3_512, d <> <<@kem_k>>)

    s = for n <- 0..(@kem_k - 1), do: kem_cbd2(shake256(sigma <> <<n>>, 128)) |> kem_ntt()
    e = for n <- @kem_k..(2 * @kem_k - 1), do: kem_cbd2(shake256(sigma <> <<n>>, 128)) |> kem_ntt()

    t =
      for {e_i, i} <- Enum.with_index(e) do
        s
        |> Enum.with_index()
        |> Enum.map(fn {s_j, j} -> kem_multiply_ntts(kem_sample_ntt(rho <> <<j, i>>), s_j) end)
        |> Enum.reduce(e_i, fn a, b -> Enum.zip_with(a, b, &rem(&1 + &2, @kem_q)) end)
      end

    ek = Enum.map_join(t, &pack_bits(&1, 12)) <> rho
    dk_pke = Enum.map_join(s, &pack_bits(&1, 12))
    {ek, dk_pke <> ek <> :crypto.hash(:sha3_256, ek) <> z}
  end

  # SampleNTT (FIPS 203 Algorithm 7).
  defp kem_sample_ntt(seed), do: kem_sample_ntt(seed, 840)

  defp kem_sample_ntt(seed, len) do
    case take_coeffs(shake128(seed, len), 256, &kem_ntt_sample/1, []) do
      {:ok, coeffs} -> coeffs
      :short -> kem_sample_ntt(seed, len * 2)
    end
  end

  defp kem_ntt_sample(<<c0, c1, c2, rest::binary>>) do
    d1 = c0 + 256 * Bitwise.band(c1, 15)
    d2 = Bitwise.bsr(c1, 4) + 16 * c2
    {for(v <- [d1, d2], v < @kem_q, do: v), rest}
  end

  defp kem_ntt_sample(_), do: :short

  # SamplePolyCBD with eta = 2 (FIPS 203 Algorithm 8): bits are read
  # least-significant first in each byte; 4 bits give one coefficient.
  defp kem_cbd2(bytes) do
    for <<byte <- bytes>>, half <- [Bitwise.band(byte, 15), Bitwise.bsr(byte, 4)] do
      x = Bitwise.band(half, 1) + Bitwise.band(Bitwise.bsr(half, 1), 1)
      y = Bitwise.band(Bitwise.bsr(half, 2), 1) + Bitwise.band(Bitwise.bsr(half, 3), 1)
      Integer.mod(x - y, @kem_q)
    end
  end

  # NTT (FIPS 203 Algorithm 9).
  defp kem_ntt(f) do
    Enum.reduce([128, 64, 32, 16, 8, 4, 2], f, fn len, acc ->
      acc
      |> Enum.chunk_every(2 * len)
      |> Enum.with_index()
      |> Enum.flat_map(fn {block, i} ->
        z = elem(@kem_zetas, div(128, len) + i)
        {a, b} = Enum.split(block, len)
        t = Enum.map(b, &rem(z * &1, @kem_q))
        Enum.zip_with(a, t, &rem(&1 + &2, @kem_q)) ++ Enum.zip_with(a, t, &Integer.mod(&1 - &2, @kem_q))
      end)
    end)
  end

  # MultiplyNTTs (FIPS 203 Algorithm 11) with BaseCaseMultiply; gamma for
  # pair i is zeta^(2*BitRev7(i)+1).
  defp kem_multiply_ntts(f, g) do
    Enum.zip(Enum.chunk_every(f, 2), Enum.chunk_every(g, 2))
    |> Enum.with_index()
    |> Enum.flat_map(fn {{[a0, a1], [b0, b1]}, i} ->
      gamma = elem(@kem_gammas, i)
      [rem(a0 * b0 + rem(a1 * b1, @kem_q) * gamma, @kem_q), rem(a0 * b1 + a1 * b0, @kem_q)]
    end)
  end

  # ------------------------------------------------------------------
  # X-Wing (draft-connolly-cfrg-xwing-kem-06)
  # ------------------------------------------------------------------

  @x_wing_label <<0x5C, 0x2E, 0x2F, 0x2F, 0x5E, 0x5C>>
  @x_wing_public_key_len 1216
  @x_wing_ciphertext_len 1120

  def x_wing_public_key_len, do: @x_wing_public_key_len
  def x_wing_ciphertext_len, do: @x_wing_ciphertext_len

  @doc """
  Expand a 32-byte X-Wing seed. Returns `{public_key(1216), ml_kem_dk(2400),
  x25519_private(32), x25519_public(32)}`.
  """
  def x_wing_expand(<<seed::binary-size(32)>>) do
    <<d::binary-size(32), z::binary-size(32), sk_x::binary-size(32)>> = shake256(seed, 96)
    {pk_m, dk_m} = ml_kem_768_keygen(d, z)
    {pk_x, _} = :crypto.generate_key(:ecdh, :x25519, sk_x)
    {pk_m <> pk_x, dk_m, sk_x, pk_x}
  end

  @doc "The X-Wing public key (1216 bytes) of a 32-byte seed."
  def x_wing_public_key(seed) do
    {pk, _dk, _sk_x, _pk_x} = x_wing_expand(seed)
    pk
  end

  @doc "A new random X-Wing key pair: `{public_key(1216), seed(32)}`."
  def x_wing_generate do
    seed = :crypto.strong_rand_bytes(32)
    {x_wing_public_key(seed), seed}
  end

  @doc "A new random ML-DSA-65 key pair: `{public_key(1952), seed(32)}`."
  def ml_dsa_65_generate do
    seed = :crypto.strong_rand_bytes(32)
    {ml_dsa_65_public_key(seed), seed}
  end

  @doc """
  X-Wing encapsulation to a 1216-byte public key. Returns
  `{:ok, ciphertext(1120), shared_secret(32)}` or `{:error, reason}`.
  """
  def x_wing_encapsulate(<<pk_m::binary-size(1184), pk_x::binary-size(32)>>) do
    {ss_m, ct_m} = :crypto.encapsulate_key(:mlkem768, pk_m)
    {ct_x, ek_x} = :crypto.generate_key(:ecdh, :x25519)

    case x25519(ek_x, pk_x) do
      {:ok, ss_x} -> {:ok, ct_m <> ct_x, combine(ss_m, ss_x, ct_x, pk_x)}
      error -> error
    end
  rescue
    _ -> {:error, :encapsulation_failed}
  end

  def x_wing_encapsulate(_), do: {:error, :invalid_key_length}

  @doc """
  X-Wing decapsulation with a 32-byte seed. Returns
  `{:ok, shared_secret, recipient_public_key}`. Rejects a ciphertext that is
  not 1120 bytes, and a non-contributory X25519 part (an all-zero X25519
  shared secret), as liblinkkeys does.
  """
  def x_wing_decapsulate(<<ct_m::binary-size(1088), ct_x::binary-size(32)>>, <<seed::binary-size(32)>>) do
    {pk, dk_m, sk_x, pk_x} = x_wing_expand(seed)

    with {:ok, ss_x} <- x25519(sk_x, ct_x) do
      ss_m = :crypto.decapsulate_key(:mlkem768, dk_m, ct_m)
      {:ok, combine(ss_m, ss_x, ct_x, pk_x), pk}
    end
  rescue
    _ -> {:error, :decapsulation_failed}
  end

  def x_wing_decapsulate(_ct, _seed), do: {:error, :invalid_kem_ciphertext}

  defp combine(ss_m, ss_x, ct_x, pk_x),
    do: :crypto.hash(:sha3_256, ss_m <> ss_x <> ct_x <> pk_x <> @x_wing_label)

  defp x25519(private, public) do
    case :crypto.compute_key(:ecdh, public, private, :x25519) do
      <<0::256>> -> {:error, :non_contributory}
      shared -> {:ok, shared}
    end
  rescue
    _ -> {:error, :non_contributory}
  catch
    _, _ -> {:error, :non_contributory}
  end

  # ------------------------------------------------------------------
  # Shared helpers
  # ------------------------------------------------------------------

  defp shake128(data, bytes), do: :crypto.hash_xof(:shake128, data, bytes * 8)
  defp shake256(data, bytes), do: :crypto.hash_xof(:shake256, data, bytes * 8)

  # Read `n` coefficients from an XOF stream with `sample`, which returns
  # `{accepted_list, rest}` or `:short` when the stream ran out.
  defp take_coeffs(_stream, 0, _sample, acc), do: {:ok, Enum.reverse(acc)}

  defp take_coeffs(stream, n, sample, acc) do
    case sample.(stream) do
      :short ->
        :short

      {take, rest} ->
        take = Enum.take(take, n)
        take_coeffs(rest, n - length(take), sample, Enum.reverse(take, acc))
    end
  end

  # SimpleBitPack / ByteEncode: coefficient j occupies bits [bits*j,
  # bits*(j+1)) of a little-endian bit string.
  defp pack_bits(coeffs, bits) do
    {int, _} = Enum.reduce(coeffs, {0, 0}, fn c, {acc, shift} -> {acc + Bitwise.bsl(c, shift), shift + bits} end)
    size = bits * length(coeffs)
    <<int::little-size(size)>>
  end
end
