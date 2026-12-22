// node:crypto-only cryptographic primitives, mirroring the subset of
// `crates/liblinkkeys/src/crypto.rs` that this SDK needs: ML-DSA-65 sign and
// verify, the X-Wing KEM, Ed25519 verify (classical, until the sunset), the
// AEAD suite registry, HKDF-SHA256, AES-256-GCM / ChaCha20-Poly1305, SHA-256
// fingerprints, and CSPRNG bytes. The SDK has no runtime npm dependencies:
// Node 26 `crypto` (OpenSSL 3.5) has ML-DSA-65, ML-KEM-768, X25519, SHA3-256
// and SHAKE256.
//
// ## Keys are 32-byte seeds
//
// Every private key is a 32-byte seed (conformance README):
//
// - ML-DSA-65: the FIPS 204 seed `xi`. Node imports it with
//   `format: "raw-seed"` and derives the key pair.
// - X-Wing: the draft-connolly-cfrg-xwing-kem-06 decapsulation seed. Node has
//   no X-Wing, so `xWing*` below build it from ML-KEM-768 + X25519 + SHA3-256
//   exactly as the draft specifies. The test suite proves it with the draft's
//   own vectors (`crates/liblinkkeys/tests/data/pq_known_answers.json`).
// - Ed25519 (classical): RFC 8410 DER wrapping of the raw seed.
//
// ML-DSA signatures are hedged (OpenSSL draws a fresh `rnd`). The conformance
// vectors are deterministic (`rnd` = 0); a verifier accepts both.

import * as nodeCrypto from "node:crypto";
import { AeadSuite as WireAeadSuite } from "./generated/types.gen.ts";

export class CryptoError extends Error {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = "CryptoError";
  }
}

// ---------------------------------------------------------------------
// Fingerprint (crypto::fingerprint)
// ---------------------------------------------------------------------

/** `sha256(public_key_bytes)`, lowercase hex — the existing LinkKeys fingerprint format, everywhere. */
export function fingerprint(publicKeyBytes: Uint8Array): string {
  return nodeCrypto.createHash("sha256").update(publicKeyBytes).digest("hex");
}

/** CSPRNG bytes (`rand::random`/`OsRng` equivalent). */
export function randomBytes(length: number): Uint8Array {
  return new Uint8Array(nodeCrypto.randomBytes(length));
}

/**
 * Constant-time byte equality (`crypto.timingSafeEqual`) for comparing
 * security-relevant values (nonce/state) where a length-then-byte-by-byte
 * short-circuiting compare could leak how many leading bytes matched via
 * timing. Length is checked first and short-circuits — `timingSafeEqual`
 * itself throws (rather than returning `false`) on a length mismatch, and a
 * length difference is not secret data worth hiding here.
 */
export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  return nodeCrypto.timingSafeEqual(a, b);
}

// ---------------------------------------------------------------------
// Algorithms (crypto::SigningAlgorithm, CURRENT_KEM_ALGORITHM)
// ---------------------------------------------------------------------

/** `KeyAlgorithm` text id of the current signing algorithm. */
export const ALG_ML_DSA_65 = "ml_dsa_65";
/** `KeyAlgorithm` text id of the current KEM. Bound into KDF contexts: exact text. */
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

/** The expected public-key length of a key algorithm, or `undefined` for an unknown one. */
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

/** True for a `KeyAlgorithm` id that can sign (`SigningAlgorithm::from_key_algorithm`). */
export function isSigningAlgorithm(algorithm: string): boolean {
  return algorithm === ALG_ML_DSA_65 || algorithm === ALG_ED25519;
}

// ---------------------------------------------------------------------
// ML-DSA-65 (FIPS 204, pure, empty context)
// ---------------------------------------------------------------------

export interface MlDsa65KeyPair {
  publicKey: Uint8Array;
  /** The 32-byte FIPS 204 seed `xi`. */
  privateKey: Uint8Array;
}

function mlDsa65PrivateKeyObject(seed: Uint8Array): nodeCrypto.KeyObject {
  requireLen(seed, PRIVATE_KEY_SEED_LEN, "ML-DSA-65 private key seed");
  return nodeCrypto.createPrivateKey({ key: Buffer.from(seed), format: "raw-seed", asymmetricKeyType: "ml-dsa-65" });
}

function mlDsa65PublicKeyObject(publicKey: Uint8Array): nodeCrypto.KeyObject {
  requireLen(publicKey, ML_DSA_65_PUBLIC_KEY_LEN, "ML-DSA-65 public key");
  return nodeCrypto.createPublicKey({ key: Buffer.from(publicKey), format: "raw-public", asymmetricKeyType: "ml-dsa-65" });
}

/** A new ML-DSA-65 key pair from a fresh random seed. */
export function generateMlDsa65KeyPair(): MlDsa65KeyPair {
  const privateKey = randomBytes(PRIVATE_KEY_SEED_LEN);
  return { publicKey: mlDsa65PublicKeyFromSeed(privateKey), privateKey };
}

/** The 1952-byte ML-DSA-65 public key of a 32-byte seed. Deterministic. */
export function mlDsa65PublicKeyFromSeed(seed: Uint8Array): Uint8Array {
  const pub = nodeCrypto.createPublicKey(mlDsa65PrivateKeyObject(seed));
  return new Uint8Array(pub.export({ format: "raw-public" }));
}

/** Sign with an ML-DSA-65 seed, hedged (random `rnd`), empty context. Returns a 3309-byte signature. */
export function signMlDsa65(message: Uint8Array, seed: Uint8Array): Uint8Array {
  return new Uint8Array(nodeCrypto.sign(null, message, mlDsa65PrivateKeyObject(seed)));
}

/** Verify an ML-DSA-65 signature (empty context). Never throws: malformed input is `false`. */
export function verifyMlDsa65(message: Uint8Array, signature: Uint8Array, publicKey: Uint8Array): boolean {
  try {
    if (signature.length !== ML_DSA_65_SIGNATURE_LEN) return false;
    return nodeCrypto.verify(null, message, mlDsa65PublicKeyObject(publicKey), signature);
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------
// X-Wing KEM (draft-connolly-cfrg-xwing-kem-06)
// ---------------------------------------------------------------------

/** The X-Wing combiner label `\.//^\`. */
const X_WING_LABEL = Buffer.from("5c2e2f2f5e5c", "hex");
const ML_KEM_768_PUBLIC_KEY_LEN = 1184;
const ML_KEM_768_CIPHERTEXT_LEN = 1088;

interface XWingExpandedKey {
  mlKem: nodeCrypto.KeyObject;
  x25519: nodeCrypto.KeyObject;
  publicKey: Uint8Array;
  x25519Public: Uint8Array;
}

/** X-Wing `expandDecapsulationKey`: SHAKE256(seed, 96) = ML-KEM-768 seed (d || z, 64) || X25519 private key (32). */
function xWingExpand(seed: Uint8Array): XWingExpandedKey {
  requireLen(seed, PRIVATE_KEY_SEED_LEN, "X-Wing private key seed");
  const expanded = nodeCrypto.createHash("shake256", { outputLength: 96 }).update(seed).digest();
  const mlKem = nodeCrypto.createPrivateKey({
    key: expanded.subarray(0, 64),
    format: "raw-seed",
    asymmetricKeyType: "ml-kem-768",
  });
  const x25519 = nodeCrypto.createPrivateKey({
    key: expanded.subarray(64, 96),
    format: "raw-private",
    asymmetricKeyType: "x25519",
  });
  expanded.fill(0);
  const mlKemPublic = nodeCrypto.createPublicKey(mlKem).export({ format: "raw-public" });
  const x25519Public = new Uint8Array(nodeCrypto.createPublicKey(x25519).export({ format: "raw-public" }));
  return { mlKem, x25519, publicKey: new Uint8Array(Buffer.concat([mlKemPublic, x25519Public])), x25519Public };
}

function xWingCombiner(ssM: Uint8Array, ssX: Uint8Array, ctX: Uint8Array, pkX: Uint8Array): Uint8Array {
  return new Uint8Array(
    nodeCrypto.createHash("sha3-256").update(ssM).update(ssX).update(ctX).update(pkX).update(X_WING_LABEL).digest(),
  );
}

function x25519Public(raw: Uint8Array): nodeCrypto.KeyObject {
  return nodeCrypto.createPublicKey({ key: Buffer.from(raw), format: "raw-public", asymmetricKeyType: "x25519" });
}

/** X25519 with a non-contributory (all-zero) result refused. */
function x25519Shared(privateKey: nodeCrypto.KeyObject, publicKey: Uint8Array): Uint8Array {
  let shared: Buffer;
  try {
    shared = nodeCrypto.diffieHellman({ privateKey, publicKey: x25519Public(publicKey) });
  } catch (e) {
    throw new CryptoError("non-contributory X25519 share rejected", { cause: e });
  }
  if (shared.every((b) => b === 0)) {
    throw new CryptoError("non-contributory X25519 share rejected");
  }
  return new Uint8Array(shared);
}

export interface XWingKeyPair {
  /** The 1216-byte encapsulation key: ML-KEM-768 public key || X25519 public key. */
  publicKey: Uint8Array;
  /** The 32-byte decapsulation seed. */
  privateKey: Uint8Array;
}

/** A new X-Wing key pair from a fresh random seed. */
export function generateXWingKeyPair(): XWingKeyPair {
  const privateKey = randomBytes(PRIVATE_KEY_SEED_LEN);
  return { publicKey: xWingPublicKeyFromSeed(privateKey), privateKey };
}

/** The X-Wing encapsulation key of a 32-byte seed. Deterministic. */
export function xWingPublicKeyFromSeed(seed: Uint8Array): Uint8Array {
  return xWingExpand(seed).publicKey;
}

/** X-Wing encapsulation to `publicKey` with fresh randomness. Returns the 1120-byte ciphertext and the 32-byte shared secret. */
export function xWingEncapsulate(publicKey: Uint8Array): { ciphertext: Uint8Array; sharedSecret: Uint8Array } {
  requireLen(publicKey, X_WING_PUBLIC_KEY_LEN, "X-Wing public key");
  const pkM = publicKey.subarray(0, ML_KEM_768_PUBLIC_KEY_LEN);
  const pkX = publicKey.subarray(ML_KEM_768_PUBLIC_KEY_LEN);
  const mlKemPublic = nodeCrypto.createPublicKey({
    key: Buffer.from(pkM),
    format: "raw-public",
    asymmetricKeyType: "ml-kem-768",
  });
  const { ciphertext: ctM, sharedKey: ssM } = nodeCrypto.encapsulate(mlKemPublic);
  const ephemeral = nodeCrypto.generateKeyPairSync("x25519");
  const ctX = new Uint8Array(ephemeral.publicKey.export({ format: "raw-public" }));
  const ssX = x25519Shared(ephemeral.privateKey, pkX);
  return {
    ciphertext: new Uint8Array(Buffer.concat([ctM, ctX])),
    sharedSecret: xWingCombiner(ssM, ssX, ctX, pkX),
  };
}

/**
 * X-Wing decapsulation with the 32-byte seed. Returns the shared secret and
 * the recipient's own public key (the KDF binds it). Refuses a ciphertext
 * that is not 1120 bytes and a non-contributory X25519 part, like
 * `crypto::kem_decapsulate` (`DecapsulationKeyRejectNonContrib`).
 */
export function xWingDecapsulate(seed: Uint8Array, ciphertext: Uint8Array): { sharedSecret: Uint8Array; publicKey: Uint8Array } {
  if (ciphertext.length !== X_WING_CIPHERTEXT_LEN) {
    throw new CryptoError(`X-Wing ciphertext must be ${X_WING_CIPHERTEXT_LEN} bytes, got ${ciphertext.length}`);
  }
  const key = xWingExpand(seed);
  const ctM = ciphertext.subarray(0, ML_KEM_768_CIPHERTEXT_LEN);
  const ctX = ciphertext.subarray(ML_KEM_768_CIPHERTEXT_LEN);
  const ssM = nodeCrypto.decapsulate(key.mlKem, Buffer.from(ctM));
  const ssX = x25519Shared(key.x25519, ctX);
  return { sharedSecret: xWingCombiner(ssM, ssX, ctX, key.x25519Public), publicKey: key.publicKey };
}

/**
 * The KDF context and AEAD key of a KEM box (`crypto::kem_box_kdf`):
 * context = `tag || suite_id_utf8 || kem_id_utf8 || kem_ciphertext ||
 * recipient_public`; key = HKDF-SHA256(salt none, ikm shared secret,
 * info context, 32 bytes). The context is also the AAD prefix.
 */
export function kemBoxKdf(
  tag: Uint8Array,
  suite: AeadSuite,
  kem: string,
  kemCiphertext: Uint8Array,
  recipientPublic: Uint8Array,
  sharedSecret: Uint8Array,
): { aeadKey: Uint8Array; context: Uint8Array } {
  const context = new Uint8Array(
    Buffer.concat([tag, Buffer.from(suite, "utf8"), Buffer.from(kem, "utf8"), kemCiphertext, recipientPublic]),
  );
  return { aeadKey: hkdfSha256Expand(sharedSecret, context, 32), context };
}

// ---------------------------------------------------------------------
// DER wrapping for raw Ed25519 key bytes (RFC 8410), classical
// ---------------------------------------------------------------------

const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

function requireLen(bytes: Uint8Array, len: number, what: string): void {
  if (bytes.length !== len) {
    throw new CryptoError(`${what} must be ${len} bytes, got ${bytes.length}`);
  }
}

function ed25519PrivateKeyObject(seed: Uint8Array): nodeCrypto.KeyObject {
  requireLen(seed, 32, "Ed25519 private key seed");
  const der = Buffer.concat([ED25519_PKCS8_PREFIX, seed]);
  return nodeCrypto.createPrivateKey({ key: der, format: "der", type: "pkcs8" });
}

function ed25519PublicKeyObject(publicKey: Uint8Array): nodeCrypto.KeyObject {
  requireLen(publicKey, 32, "Ed25519 public key");
  const der = Buffer.concat([ED25519_SPKI_PREFIX, publicKey]);
  return nodeCrypto.createPublicKey({ key: der, format: "der", type: "spki" });
}

/** Export a KeyObject's raw OKP key bytes (the JWK `x`/`d` field, decoded). */
function rawOkpBytes(key: nodeCrypto.KeyObject, field: "x" | "d"): Uint8Array {
  const jwk = key.export({ format: "jwk" }) as { x?: string; d?: string };
  const value = jwk[field];
  if (!value) {
    throw new CryptoError(`key export did not carry a JWK '${field}' field`);
  }
  return new Uint8Array(Buffer.from(value, "base64url"));
}

// ---------------------------------------------------------------------
// Ed25519 (classical). Verify only before the sunset (`verifySignature`).
// Sign exists for tests that build pre-migration fixtures.
// ---------------------------------------------------------------------

export interface Ed25519KeyPair {
  publicKey: Uint8Array;
  /** The 32-byte seed — "the private key IS the 32-byte seed" (conformance README). */
  privateKey: Uint8Array;
}

export function generateEd25519KeyPair(): Ed25519KeyPair {
  const priv = nodeCrypto.generateKeyPairSync("ed25519").privateKey;
  const pub = nodeCrypto.createPublicKey(priv);
  return {
    publicKey: rawOkpBytes(pub, "x"),
    privateKey: rawOkpBytes(priv, "d"),
  };
}

/** Derive the raw 32-byte Ed25519 public key for a raw 32-byte private key (seed). */
export function derivePublicKeyFromEd25519PrivateKey(privateKeySeed: Uint8Array): Uint8Array {
  const priv = ed25519PrivateKeyObject(privateKeySeed);
  const pub = nodeCrypto.createPublicKey(priv);
  return rawOkpBytes(pub, "x");
}

/** Sign with an Ed25519 seed (raw 32-byte private key). Returns a 64-byte signature. */
export function signEd25519(message: Uint8Array, privateKeySeed: Uint8Array): Uint8Array {
  const key = ed25519PrivateKeyObject(privateKeySeed);
  return new Uint8Array(nodeCrypto.sign(null, message, key));
}

/**
 * Verify an Ed25519 signature. Never throws — returns `false` for any
 * malformed input (wrong-length key/signature) or verification failure, so
 * callers can treat "invalid" uniformly regardless of cause.
 */
export function verifyEd25519(
  message: Uint8Array,
  signature: Uint8Array,
  publicKey: Uint8Array,
): boolean {
  try {
    const key = ed25519PublicKeyObject(publicKey);
    return nodeCrypto.verify(null, message, key, signature);
  } catch {
    return false;
  }
}

// ---------------------------------------------------------------------
// HKDF-SHA256
// ---------------------------------------------------------------------

/**
 * HKDF-SHA256 (RFC 5869) with no salt, expanded to `length` bytes — matches
 * `hkdf::Hkdf::<Sha256>::new(None, ikm).expand(info, ...)`. Written with HMAC
 * because Node's `hkdfSync` refuses an `info` longer than 1024 bytes, and a
 * KEM box binds a 1120-byte ciphertext and a 1216-byte key into `info`.
 */
export function hkdfSha256Expand(ikm: Uint8Array, info: Uint8Array, length: number): Uint8Array {
  if (!Number.isInteger(length) || length < 1 || length > 255 * 32) {
    throw new CryptoError("HKDF-SHA256 output length out of range");
  }
  // Extract: no salt means a salt of HashLen zero bytes.
  const prk = nodeCrypto.createHmac("sha256", Buffer.alloc(32)).update(ikm).digest();
  const out = Buffer.alloc(length);
  let previous: Buffer = Buffer.alloc(0);
  for (let i = 1, offset = 0; offset < length; i++) {
    previous = nodeCrypto.createHmac("sha256", prk).update(previous).update(info).update(Buffer.of(i)).digest();
    previous.copy(out, offset);
    offset += previous.length;
  }
  prk.fill(0);
  return new Uint8Array(out);
}

// ---------------------------------------------------------------------
// AEAD suite registry (crypto::AeadSuite)
// ---------------------------------------------------------------------

export const AEAD_SUITE_AES_256_GCM = "aes-256-gcm";
export const AEAD_SUITE_CHACHA20_POLY1305 = "chacha20-poly1305";

export type AeadSuite = typeof AEAD_SUITE_AES_256_GCM | typeof AEAD_SUITE_CHACHA20_POLY1305;

const ALL_SUITES: readonly AeadSuite[] = [AEAD_SUITE_AES_256_GCM, AEAD_SUITE_CHACHA20_POLY1305];

/** Parse a wire-format suite id string. Returns `undefined` for anything outside the registry — never "close enough". */
export function parseAeadSuite(s: string): AeadSuite | undefined {
  return (ALL_SUITES as readonly string[]).includes(s) ? (s as AeadSuite) : undefined;
}

/**
 * The CSIL wire enum member for a suite id. On the wire (descriptor
 * `supported_suites`, callback header `suite`) a suite is a CBOR number
 * (1 = aes-256-gcm, 2 = chacha20-poly1305). The KDF context and this SDK's
 * public API keep the TEXT id.
 */
export function aeadSuiteToWire(suite: AeadSuite): WireAeadSuite {
  return suite === AEAD_SUITE_AES_256_GCM ? WireAeadSuite.AES_256_GCM : WireAeadSuite.CHACHA20_POLY1305;
}

/** The suite id for a decoded CSIL wire enum member. Returns `undefined` for a member outside this registry. */
export function aeadSuiteFromWire(suite: WireAeadSuite): AeadSuite | undefined {
  switch (suite) {
    case WireAeadSuite.AES_256_GCM:
      return AEAD_SUITE_AES_256_GCM;
    case WireAeadSuite.CHACHA20_POLY1305:
      return AEAD_SUITE_CHACHA20_POLY1305;
    default:
      return undefined;
  }
}

export function allSupportedAeadSuites(): readonly AeadSuite[] {
  return ALL_SUITES;
}

/** First suite in `advertised` (preference order) that is a known registry member. Never picks outside `advertised`. */
export function selectSupportedAeadSuite(advertised: readonly string[]): AeadSuite | undefined {
  for (const s of advertised) {
    const parsed = parseAeadSuite(s);
    if (parsed) return parsed;
  }
  return undefined;
}

const AEAD_TAG_LENGTH = 16;
const AEAD_NONCE_LENGTH = 12;

/** Encrypt under the negotiated suite. Output is `ciphertext || 16-byte tag` (matches RustCrypto's `aes-gcm`/`chacha20poly1305` crate convention). */
export function aeadEncrypt(
  suite: AeadSuite,
  key: Uint8Array,
  nonce: Uint8Array,
  aad: Uint8Array,
  plaintext: Uint8Array,
): Uint8Array {
  requireLen(key, 32, "AEAD key");
  requireLen(nonce, AEAD_NONCE_LENGTH, "AEAD nonce");
  // Branched (rather than passing `suite` straight through) so TypeScript
  // narrows to the matching `createCipheriv` overload: overload resolution
  // does not split a union-typed argument across Node's separate
  // CipherGCMTypes / CipherChaCha20Poly1305Types overloads.
  const cipher =
    suite === AEAD_SUITE_AES_256_GCM
      ? nodeCrypto.createCipheriv(suite, key, nonce, { authTagLength: AEAD_TAG_LENGTH })
      : nodeCrypto.createCipheriv(suite, key, nonce, { authTagLength: AEAD_TAG_LENGTH });
  cipher.setAAD(aad, { plaintextLength: plaintext.length });
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return new Uint8Array(Buffer.concat([ciphertext, tag]));
}

/** Decrypt `ciphertext || tag` under the negotiated suite. Throws `CryptoError` on any authentication failure (tampering, wrong key/nonce/AAD, truncation). */
export function aeadDecrypt(
  suite: AeadSuite,
  key: Uint8Array,
  nonce: Uint8Array,
  aad: Uint8Array,
  ciphertextWithTag: Uint8Array,
): Uint8Array {
  requireLen(key, 32, "AEAD key");
  requireLen(nonce, AEAD_NONCE_LENGTH, "AEAD nonce");
  if (ciphertextWithTag.length < AEAD_TAG_LENGTH) {
    throw new CryptoError("ciphertext shorter than the AEAD tag");
  }
  const tag = ciphertextWithTag.subarray(ciphertextWithTag.length - AEAD_TAG_LENGTH);
  const ciphertext = ciphertextWithTag.subarray(0, ciphertextWithTag.length - AEAD_TAG_LENGTH);
  try {
    const decipher =
      suite === AEAD_SUITE_AES_256_GCM
        ? nodeCrypto.createDecipheriv(suite, key, nonce, { authTagLength: AEAD_TAG_LENGTH })
        : nodeCrypto.createDecipheriv(suite, key, nonce, { authTagLength: AEAD_TAG_LENGTH });
    decipher.setAAD(aad, { plaintextLength: ciphertext.length });
    decipher.setAuthTag(tag);
    const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]);
    return new Uint8Array(plaintext);
  } catch (e) {
    throw new CryptoError("AEAD decryption failed (tampering, wrong key, or wrong AAD)", {
      cause: e,
    });
  }
}
