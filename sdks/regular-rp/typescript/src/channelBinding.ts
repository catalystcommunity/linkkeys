// TCP channel binding: the pure part (no I/O). The TypeScript twin of
// `crates/liblinkkeys/src/channel_binding.rs`, client side as in
// `crates/linkkeys-rpc-client/src/binding.rs` (spec trust-and-anchors §5,
// docs/post-quantum-migration.md §2.1).
//
// The TLS certificate carries no trust. After the TLS 1.3 handshake both
// sides read 32 bytes of exporter output (label `EXPORTER-linkkeys-binding`,
// no context). The client's first frame is `Handshake/bind`. The server
// answers with a proof: a domain signing key's signature over
// `CBOR(["linkkeys-tls-binding-v1alpha", domain, role, bstr(exporter)])`.
// The client accepts the connection only when the key is in the DNS `fp=`
// set of the domain that it wants to reach. A proof from another TLS session
// (a relay) signs another exporter value and does not verify.

import { encodeCborTuple, bytes, int, text } from "./cborTuple.ts";
import { fingerprint, isSigningAlgorithm, signMlDsa65, verifySignature, ALG_ML_DSA_65 } from "./crypto.ts";
import {
  ChannelBindingRole,
  ChannelBindingRoleNumbers,
  type ChannelBindingProof,
  type ChannelBindResponse,
} from "../generated/types.gen.ts";

export const CHANNEL_BINDING_TAG = "linkkeys-tls-binding-v1alpha";
export const EXPORTER_LABEL = "EXPORTER-linkkeys-binding";
export const EXPORTER_LEN = 32;
/** The service and operation of the bind frame, the first frame on every connection. */
export const BIND_SERVICE = "Handshake";
export const BIND_OP = "bind";

export type ChannelBindingErrorCode =
  | "wrong-role"
  | "key-not-pinned"
  | "unsupported-algorithm"
  | "bad-signature"
  | "unexpected-client-domain"
  | "bad-exporter";

export class ChannelBindingError extends Error {
  readonly code: ChannelBindingErrorCode;
  constructor(code: ChannelBindingErrorCode, message?: string) {
    super(message ?? `channel binding refused: ${code}`);
    this.name = "ChannelBindingError";
    this.code = code;
  }
}

/** `binding_payload(domain, role, exporter)`: deterministic CBOR `[tag, domain, role_number, bstr(exporter)]`. */
export function bindingPayload(domain: string, role: ChannelBindingRole, exporter: Uint8Array): Uint8Array {
  if (exporter.length !== EXPORTER_LEN) {
    throw new ChannelBindingError("bad-exporter", `exporter must be ${EXPORTER_LEN} bytes`);
  }
  const roleNumber = Number(ChannelBindingRoleNumbers.numberFromEnum(role));
  return encodeCborTuple([text(CHANNEL_BINDING_TAG), text(domain), int(roleNumber), bytes(exporter)]);
}

/**
 * `make_proof`: sign the binding payload with an ML-DSA-65 domain key. An SDK
 * never speaks for a domain; tests use this to play the server.
 */
export function makeChannelBindingProof(
  domain: string,
  role: ChannelBindingRole,
  exporter: Uint8Array,
  publicKey: Uint8Array,
  privateKeySeed: Uint8Array,
): ChannelBindingProof {
  return {
    domain,
    role,
    algorithm: ALG_ML_DSA_65,
    publicKey,
    signature: signMlDsa65(bindingPayload(domain, role, exporter), privateKeySeed),
  };
}

/**
 * Verify the server's `ChannelBindResponse` for an anonymous client: the
 * proof has role `server`, its key's fingerprint is in `pinnedFingerprints`
 * (the DNS `fp=` set of the domain this client wants to reach), its
 * algorithm can sign, and its signature verifies over this session's
 * exporter. `clientDomain` must be absent, because this client proved no
 * domain. Returns the domain that the server proved.
 */
export function verifyServerBinding(
  response: ChannelBindResponse,
  exporter: Uint8Array,
  pinnedFingerprints: readonly string[],
  now: Date = new Date(),
): string {
  const proof = response.serverProof;
  if (proof.role !== ChannelBindingRole.SERVER) {
    throw new ChannelBindingError("wrong-role");
  }
  const fp = fingerprint(proof.publicKey);
  if (!pinnedFingerprints.some((pinned) => pinned.toLowerCase() === fp)) {
    throw new ChannelBindingError("key-not-pinned", `binding key ${fp} is not in the pinned set`);
  }
  if (!isSigningAlgorithm(proof.algorithm)) {
    throw new ChannelBindingError("unsupported-algorithm", `binding algorithm ${proof.algorithm} refused`);
  }
  const payload = bindingPayload(proof.domain, proof.role, exporter);
  if (!verifySignature(proof.algorithm, payload, proof.signature, proof.publicKey, now)) {
    throw new ChannelBindingError("bad-signature");
  }
  if (response.clientDomain !== undefined) {
    throw new ChannelBindingError(
      "unexpected-client-domain",
      `the server confirmed client domain ${response.clientDomain} that this client did not prove`,
    );
  }
  return proof.domain;
}
