defmodule LinkkeysLocalRp.ChannelBinding do
  @moduledoc """
  TCP channel binding (docs/post-quantum-migration.md §2.1; reference
  `crates/liblinkkeys/src/channel_binding.rs` and
  `crates/linkkeys-rpc-client/src/binding.rs`).

  The TLS certificate of a LinkKeys TCP endpoint is a throwaway,
  self-signed certificate. It carries no trust. Trust comes from the
  server proof: an ML-DSA-65 signature by a DNS-pinned domain signing key
  over the TLS 1.3 exporter of this connection. A man in the middle has a
  different TLS session (and thus a different exporter value) on each
  side, so it cannot relay a proof.

  This module is pure: no I/O, no clock. `LinkkeysLocalRp.Rpc` does the
  wire steps.
  """

  alias LinkkeysLocalRp.Cbor
  alias LinkkeysLocalRp.Crypto
  alias LinkkeysLocalRp.Types
  alias LinkkeysLocalRp.Types.ChannelBindingProof

  @tag "linkkeys-tls-binding-v1alpha"
  @exporter_label "EXPORTER-linkkeys-binding"
  @exporter_len 32

  def tag, do: @tag
  def exporter_label, do: @exporter_label
  def exporter_len, do: @exporter_len

  @doc """
  The signed bytes: the deterministic CBOR array
  `[tag, domain, role_number, bstr(exporter)]`.
  """
  def binding_payload(domain, role, <<exporter::binary-size(@exporter_len)>>) do
    Cbor.encode([@tag, domain, Types.channel_binding_role_number(role), Cbor.bytes(exporter)])
  end

  @doc """
  Verify `proof` for `expected_role` over `exporter`. The key must be in
  `pinned_fingerprints` (the DNS `fp=` set of the domain), the algorithm
  must be a signing algorithm, and the signature must verify. `now` gates
  a classical (Ed25519) proof key, as in `LinkkeysLocalRp.Crypto.verify/5`.

  Returns `{:ok, proof.domain}` or `{:error, reason}` with reason
  `:wrong_role`, `:key_not_pinned`, `{:unsupported_algorithm, alg}` or
  `:bad_signature`.
  """
  def verify_proof(
        %ChannelBindingProof{} = proof,
        expected_role,
        exporter,
        pinned_fingerprints,
        now \\ DateTime.utc_now()
      ) do
    fingerprint = Crypto.fingerprint(proof.public_key)
    pinned = MapSet.new(pinned_fingerprints, &String.downcase/1)

    cond do
      proof.role != expected_role ->
        {:error, :wrong_role}

      not MapSet.member?(pinned, fingerprint) ->
        {:error, :key_not_pinned}

      proof.algorithm not in [Crypto.algorithm_ml_dsa_65(), Crypto.algorithm_ed25519()] ->
        {:error, {:unsupported_algorithm, proof.algorithm}}

      byte_size(exporter) != @exporter_len ->
        {:error, :bad_signature}

      Crypto.verify(
        proof.algorithm,
        binding_payload(proof.domain, proof.role, exporter),
        proof.signature,
        proof.public_key,
        now
      ) ->
        {:ok, proof.domain}

      true ->
        {:error, :bad_signature}
    end
  end
end
