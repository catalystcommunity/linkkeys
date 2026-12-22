// node:crypto-only signature primitives, mirroring the subset of
// `crates/liblinkkeys/src/crypto.rs` that this SDK needs: ML-DSA-65 sign and
// verify, Ed25519 verify (classical, until the sunset), and SHA-256
// fingerprints. Node 26 `crypto` (OpenSSL 3.5) has ML-DSA-65.
//
// Every private key is a 32-byte seed. Node imports an ML-DSA-65 seed (FIPS
// 204 `xi`) with `format: "raw-seed"`, and an Ed25519 seed through the RFC
// 8410 PKCS8 DER prefix. ML-DSA signatures are hedged (OpenSSL draws a
// fresh `rnd`). The conformance vectors are deterministic (`rnd` = 0); a
// verifier accepts both.

import * as nodeCrypto from "node:crypto";

export class CryptoError extends Error {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = "CryptoError";
  }
}

/** `KeyAlgorithm` text id of the current signing algorithm. */
export const ALG_ML_DSA_65 = "ml_dsa_65";
/** `KeyAlgorithm` text id of the current KEM (application `agree` keys). */
export const ALG_X_WING = "x_wing";
/** `KeyAlgorithm` text id of the classical signing algorithm. */
export const ALG_ED25519 = "ed25519";

/**
 * End of the classical migration window: 2027-01-21T00:00:00Z
 * (`crypto::CLASSICAL_SUNSET_UNIX`). From this instant no Ed25519 signature
 * verifies.
 */
export const CLASSICAL_SUNSET_UNIX = 1_800_489_600;

/** True while classical (Ed25519) signatures are still accepted at `now`. */
export function classicalAcceptedAt(now: Date): boolean {
  return Math.floor(now.getTime() / 1000) < CLASSICAL_SUNSET_UNIX;
}

export const ML_DSA_65_PUBLIC_KEY_LEN = 1952;
export const ML_DSA_65_SIGNATURE_LEN = 3309;
export const X_WING_PUBLIC_KEY_LEN = 1216;
export const X_WING_CIPHERTEXT_LEN = 1120;
export const PRIVATE_KEY_SEED_LEN = 32;

/** The expected public-key length of a key algorithm (`crypto::public_key_len`), or `undefined` for an unknown one. */
export function publicKeyLength(algorithm: string): number | undefined {
  switch (algorithm) {
    case ALG_ML_DSA_65:
      return ML_DSA_65_PUBLIC_KEY_LEN;
    case ALG_X_WING:
      return X_WING_PUBLIC_KEY_LEN;
    case ALG_ED25519:
    case "x25519":
      return 32;
    default:
      return undefined;
  }
}

/** True for a `KeyAlgorithm` id that can sign (`SigningAlgorithm::from_key_algorithm`). */
export function isSigningAlgorithm(algorithm: string): boolean {
  return algorithm === ALG_ML_DSA_65 || algorithm === ALG_ED25519;
}

/**
 * Verify a signature by a key of `algorithm` (`crypto::resolve_and_verify`).
 * `ml_dsa_65` always verifies; `ed25519` verifies only before the classical
 * sunset at `now` (wall clock by default, like the Rust reference). Any other
 * algorithm (a KEM key, an unknown id) is refused. Never throws.
 */
export function verifySignature(
  algorithm: string,
  message: Uint8Array,
  signature: Uint8Array,
  publicKey: Uint8Array,
  now: Date = new Date(),
): boolean {
  switch (algorithm) {
    case ALG_ML_DSA_65:
      return verifyMlDsa65(message, signature, publicKey);
    case ALG_ED25519:
      return classicalAcceptedAt(now) && verifyEd25519(message, signature, publicKey);
    default:
      return false;
  }
}

/** Return the LinkKeys SHA-256 fingerprint for raw public-key bytes. */
export function fingerprint(publicKeyBytes: Uint8Array): string {
  return nodeCrypto.createHash("sha256").update(publicKeyBytes).digest("hex");
}

function requireLength(bytes: Uint8Array, length: number, name: string): void {
  if (bytes.length !== length) throw new CryptoError(`${name} must be ${length} bytes`);
}

// ---------------------------------------------------------------------
// ML-DSA-65 (FIPS 204, pure, empty context)
// ---------------------------------------------------------------------

function mlDsa65PrivateKey(seed: Uint8Array): nodeCrypto.KeyObject {
  requireLength(seed, PRIVATE_KEY_SEED_LEN, "ML-DSA-65 private key seed");
  return nodeCrypto.createPrivateKey({ key: Buffer.from(seed), format: "raw-seed", asymmetricKeyType: "ml-dsa-65" });
}

function mlDsa65PublicKey(raw: Uint8Array): nodeCrypto.KeyObject {
  requireLength(raw, ML_DSA_65_PUBLIC_KEY_LEN, "ML-DSA-65 public key");
  return nodeCrypto.createPublicKey({ key: Buffer.from(raw), format: "raw-public", asymmetricKeyType: "ml-dsa-65" });
}

/** A new ML-DSA-65 key pair from a fresh random seed. */
export function generateMlDsa65KeyPair(): { publicKey: Uint8Array; privateKey: Uint8Array } {
  const privateKey = new Uint8Array(nodeCrypto.randomBytes(PRIVATE_KEY_SEED_LEN));
  return { publicKey: mlDsa65PublicKeyFromSeed(privateKey), privateKey };
}

/** The 1952-byte ML-DSA-65 public key of a 32-byte seed. Deterministic. */
export function mlDsa65PublicKeyFromSeed(seed: Uint8Array): Uint8Array {
  return new Uint8Array(nodeCrypto.createPublicKey(mlDsa65PrivateKey(seed)).export({ format: "raw-public" }));
}

/** Sign with an ML-DSA-65 seed, hedged, empty context. Returns a 3309-byte signature. */
export function signMlDsa65(message: Uint8Array, seed: Uint8Array): Uint8Array {
  return new Uint8Array(nodeCrypto.sign(null, message, mlDsa65PrivateKey(seed)));
}

/** Verify an ML-DSA-65 signature (empty context). Return false for malformed input. */
export function verifyMlDsa65(message: Uint8Array, signature: Uint8Array, rawPublicKey: Uint8Array): boolean {
  try {
    if (signature.length !== ML_DSA_65_SIGNATURE_LEN) return false;
    return nodeCrypto.verify(null, message, mlDsa65PublicKey(rawPublicKey), signature);
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------
// Ed25519 (classical). Verify only before the sunset (`verifySignature`).
// Sign exists for tests that build pre-migration fixtures.
// ---------------------------------------------------------------------

const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

function ed25519PrivateKey(seed: Uint8Array): nodeCrypto.KeyObject {
  requireLength(seed, 32, "Ed25519 private key seed");
  return nodeCrypto.createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, seed]),
    format: "der",
    type: "pkcs8",
  });
}

function ed25519PublicKey(raw: Uint8Array): nodeCrypto.KeyObject {
  requireLength(raw, 32, "Ed25519 public key");
  return nodeCrypto.createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, raw]),
    format: "der",
    type: "spki",
  });
}

/** Derive a raw Ed25519 public key from a raw 32-byte seed. */
export function derivePublicKeyFromEd25519PrivateKey(seed: Uint8Array): Uint8Array {
  const key = nodeCrypto.createPublicKey(ed25519PrivateKey(seed));
  const jwk = key.export({ format: "jwk" }) as { x?: string };
  if (!jwk.x) throw new CryptoError("the public key export has no x value");
  return new Uint8Array(Buffer.from(jwk.x, "base64url"));
}

/** Sign bytes with a raw Ed25519 seed. Classical: test fixtures only. */
export function signEd25519(message: Uint8Array, seed: Uint8Array): Uint8Array {
  return new Uint8Array(nodeCrypto.sign(null, message, ed25519PrivateKey(seed)));
}

/** Verify an Ed25519 signature, with no sunset check. Return false for malformed input. Callers go through `verifySignature`. */
export function verifyEd25519(
  message: Uint8Array,
  signature: Uint8Array,
  rawPublicKey: Uint8Array,
): boolean {
  try {
    return nodeCrypto.verify(null, message, ed25519PublicKey(rawPublicKey), signature);
  } catch {
    return false;
  }
}
