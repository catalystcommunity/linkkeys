// `generateLocalRpIdentity` and the raw-byte storage helpers (design doc:
// "SDK API Shape", "Byte Storage Helpers"). Mirrors
// `sdks/local-rp/rust/src/identity.rs`.
//
// Security note (design doc, "Byte Storage Helpers"): the private key
// fields in `LocalRpKeyMaterial` do not directly identify a user, but they
// control this app's entire local RP identity — anyone holding them can
// sign login requests and redeem claim tickets as this app. Store them with
// ordinary application-secret care (the same tier as a database credential
// or API key), not merely as configuration.

import {
  ALG_ML_DSA_65,
  ALG_X_WING,
  allSupportedAeadSuites,
  derivePublicKeyFromEd25519PrivateKey,
  fingerprint as keyFingerprint,
  generateMlDsa65KeyPair,
  generateXWingKeyPair,
  mlDsa65PublicKeyFromSeed,
  parseAeadSuite,
  xWingPublicKeyFromSeed,
} from "./crypto.ts";
import * as generated from "./generated/codec.gen.ts";
import type { SignedLocalRpDescriptor } from "./generated/types.gen.ts";
import { isValidFingerprint } from "./dnsRecords.ts";
import { buildLocalRpDescriptor, signLocalRpDescriptor } from "./localRp.ts";

/** Default local RP key lifetime: 10 years (design doc: "Default lifetime: 10 years."). */
export const DEFAULT_LIFETIME_MS = 3650 * 24 * 60 * 60 * 1000;

export class InvalidInputError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "InvalidInputError";
  }
}

/**
 * The stored identity bundle holds classical keys (Ed25519 signing, X25519
 * encryption) from an SDK before the post-quantum release. Use
 * `loadLocalRpIdentity` to make a new identity.
 */
export class ClassicalIdentityError extends Error {
  constructor() {
    super("stored local RP identity has classical keys; make a new identity");
    this.name = "ClassicalIdentityError";
  }
}

/** Input to `generateLocalRpIdentity`. Big-config, single object, per the design doc's "SDK API Shape". */
export interface GenerateLocalRpIdentityConfig {
  /** Display name shown on the IDP's consent screen. NOT identity — display/audit metadata only. */
  appName: string;
  /** Optional local domain/origin hint (e.g. `jukebox.lan`), also display/audit metadata. */
  localDomainHint?: string;
  /** AEAD suites this app can decrypt callbacks with, in preference order. Defaults to both registry suites when omitted. */
  supportedSuites?: readonly string[];
  /** Key/descriptor lifetime from `now`, in milliseconds. Defaults to `DEFAULT_LIFETIME_MS`. */
  lifetimeMs?: number;
  now: Date;
}

/** A local RP's full key material: signing keypair, encryption keypair, the self-signed descriptor, and the identity fingerprint. */
export interface LocalRpKeyMaterial {
  signingPrivateKey: Uint8Array;
  signingPublicKey: Uint8Array;
  encryptionPrivateKey: Uint8Array;
  encryptionPublicKey: Uint8Array;
  descriptor: SignedLocalRpDescriptor;
  fingerprint: string;
}

/**
 * `generate_local_rp_identity(config) -> LocalRpKeyMaterial`. Generates a
 * fresh ML-DSA-65 signing keypair and a SEPARATE X-Wing encryption keypair
 * (never algebraically derived — design doc, "Encryption Key Is Separate,
 * Not Derived"), builds and self-signs the descriptor binding them.
 */
export function generateLocalRpIdentity(config: GenerateLocalRpIdentityConfig): LocalRpKeyMaterial {
  if (config.appName.trim().length === 0) {
    throw new InvalidInputError("appName must not be empty");
  }

  const signing = generateMlDsa65KeyPair();
  const encryption = generateXWingKeyPair();

  const suites = config.supportedSuites ?? allSupportedAeadSuites();
  if (suites.length === 0) {
    throw new InvalidInputError("supportedSuites must not be empty");
  }
  for (const s of suites) {
    if (!parseAeadSuite(s)) throw new InvalidInputError(`unsupported AEAD suite: ${s}`);
  }

  const lifetimeMs = config.lifetimeMs ?? DEFAULT_LIFETIME_MS;
  const createdAt = new Date(config.now.getTime());
  const expiresAt = new Date(config.now.getTime() + lifetimeMs);

  const descriptor = buildLocalRpDescriptor(
    config.appName,
    config.localDomainHint,
    signing.publicKey,
    encryption.publicKey,
    suites,
    createdAt,
    expiresAt,
  );
  const fp = descriptor.fingerprint;
  const signedDescriptor = signLocalRpDescriptor(descriptor, signing.privateKey);

  return {
    signingPrivateKey: signing.privateKey,
    signingPublicKey: signing.publicKey,
    encryptionPrivateKey: encryption.privateKey,
    encryptionPublicKey: encryption.publicKey,
    descriptor: signedDescriptor,
    fingerprint: fp,
  };
}

// ---------------------------------------------------------------------
// Byte storage helpers (design doc: "Byte Storage Helpers")
// ---------------------------------------------------------------------

function requireKeyLength(bytes: Uint8Array, what: string): Uint8Array {
  if (bytes.length !== 32) {
    throw new InvalidInputError(`${what} must be 32 bytes, got ${bytes.length}`);
  }
  return bytes;
}

export function signingKeyToBytes(key: Uint8Array): Uint8Array {
  return key;
}

export function signingKeyFromBytes(bytes: Uint8Array): Uint8Array {
  return requireKeyLength(bytes, "signing key");
}

export function encryptionKeyToBytes(key: Uint8Array): Uint8Array {
  return key;
}

export function encryptionKeyFromBytes(bytes: Uint8Array): Uint8Array {
  return requireKeyLength(bytes, "encryption key");
}

/** The canonical fingerprint string form — a pass-through, since the fingerprint IS a hex string. */
export function fingerprintToString(fp: string): string {
  return fp;
}

/** Parse/validate a fingerprint string: exactly 64 lowercase-normalized hex characters. */
export function fingerprintFromString(s: string): string {
  if (!isValidFingerprint(s)) {
    throw new InvalidInputError(`not a valid fingerprint (want 64 hex chars): ${JSON.stringify(s)}`);
  }
  return s.toLowerCase();
}

/**
 * Magic prefix for the identity-bundle byte format below. SDK-local storage
 * convenience, NOT a protocol wire format — no conformance vector governs
 * it. `LKI2` holds ML-DSA-65 + X-Wing seeds. `LKI1` is the classical bundle
 * (Ed25519 + X25519 seeds, same layout) from an SDK before the post-quantum
 * release.
 */
const IDENTITY_BUNDLE_MAGIC = new TextEncoder().encode("LKI2");
const CLASSICAL_IDENTITY_BUNDLE_MAGIC = new TextEncoder().encode("LKI1");
const HEADER_LEN = 4 + 32 + 32 + 4;

/**
 * `local_rp_identity_to_bytes(identity) -> bytes`. Packs both private keys
 * and the signed descriptor into one opaque blob: `MAGIC(4) ||
 * signing_private_key(32) || encryption_private_key(32) ||
 * descriptor_len(4, BE) || descriptor_cbor`.
 */
export function localRpIdentityToBytes(identity: LocalRpKeyMaterial): Uint8Array {
  const descriptorBytes = generated.toSignedLocalRpDescriptorCbor(identity.descriptor);
  const out = new Uint8Array(HEADER_LEN + descriptorBytes.length);
  let offset = 0;
  out.set(IDENTITY_BUNDLE_MAGIC, offset);
  offset += 4;
  out.set(requireKeyLength(identity.signingPrivateKey, "signing private key"), offset);
  offset += 32;
  out.set(requireKeyLength(identity.encryptionPrivateKey, "encryption private key"), offset);
  offset += 32;
  new DataView(out.buffer, out.byteOffset + offset, 4).setUint32(0, descriptorBytes.length, false);
  offset += 4;
  out.set(descriptorBytes, offset);
  return out;
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

/**
 * The inverse of `localRpIdentityToBytes`. Checks that the descriptor names
 * ML-DSA-65 and X-Wing and that both public keys come from the stored seeds,
 * so a damaged or mixed-up bundle fails here and not at first use. Does no
 * signature/expiry verification — see `checkExpirations` and the protocol
 * verification chain for that.
 *
 * A classical bundle throws `ClassicalIdentityError`. Use
 * `loadLocalRpIdentity` to re-key it.
 */
export function localRpIdentityFromBytes(bytes: Uint8Array): LocalRpKeyMaterial {
  if (bytes.length < HEADER_LEN) {
    throw new InvalidInputError("identity bundle too short");
  }
  const magic = bytes.subarray(0, 4);
  if (bytesEqual(magic, CLASSICAL_IDENTITY_BUNDLE_MAGIC)) {
    throw new ClassicalIdentityError();
  }
  if (!bytesEqual(magic, IDENTITY_BUNDLE_MAGIC)) {
    throw new InvalidInputError("identity bundle has an unrecognized magic prefix");
  }
  const signingPrivateKey = new Uint8Array(bytes.subarray(4, 36));
  const encryptionPrivateKey = new Uint8Array(bytes.subarray(36, 68));
  const descriptorLen = new DataView(bytes.buffer, bytes.byteOffset + 68, 4).getUint32(0, false);
  const descriptorBytes = bytes.subarray(HEADER_LEN, HEADER_LEN + descriptorLen);
  if (descriptorBytes.length !== descriptorLen) {
    throw new InvalidInputError("identity bundle descriptor length exceeds available bytes");
  }

  let signedDescriptor: SignedLocalRpDescriptor;
  let descriptor;
  try {
    signedDescriptor = generated.fromSignedLocalRpDescriptorCbor(descriptorBytes);
    descriptor = generated.fromLocalRpDescriptorCbor(signedDescriptor.descriptor);
  } catch (e) {
    throw new InvalidInputError(`identity bundle descriptor decode failed: ${e}`);
  }

  if (descriptor.signingAlgorithm !== ALG_ML_DSA_65 || descriptor.encryptionAlgorithm !== ALG_X_WING) {
    throw new ClassicalIdentityError();
  }
  const signingPublicKey = mlDsa65PublicKeyFromSeed(signingPrivateKey);
  const encryptionPublicKey = xWingPublicKeyFromSeed(encryptionPrivateKey);
  if (
    !bytesEqual(signingPublicKey, descriptor.signingPublicKey) ||
    !bytesEqual(encryptionPublicKey, descriptor.encryptionPublicKey)
  ) {
    throw new InvalidInputError("identity bundle private keys do not match its descriptor");
  }

  return {
    signingPrivateKey,
    signingPublicKey,
    encryptionPrivateKey,
    encryptionPublicKey,
    descriptor: signedDescriptor,
    fingerprint: descriptor.fingerprint,
  };
}

/** What `loadLocalRpIdentity` returns. */
export interface LoadedLocalRpIdentity {
  /** The identity to use. */
  identity: LocalRpKeyMaterial;
  /**
   * Set when the stored bundle was classical and this call made a new
   * identity: the fingerprint of the old identity, so the operator can revoke
   * it at the IDP. When set, the app must save `identity` (see
   * `localRpIdentityToBytes`) and only then delete the old bundle.
   */
  replacedFingerprint?: string;
}

/**
 * Load a stored identity bundle, and re-key it when it is classical
 * (docs/post-quantum-migration.md, D14). Call it at each start of the app.
 *
 * - A post-quantum bundle loads as `localRpIdentityFromBytes` loads it, and
 *   `config` is not used.
 * - A classical bundle (Ed25519 + X25519, from an older SDK) is not changed.
 *   The function makes a new ML-DSA-65 + X-Wing identity from `config` and
 *   returns it with the old fingerprint. The app saves the new bundle first,
 *   then deletes the old one. On the next login, the IDP shows the new
 *   descriptor, and the operator approves it again.
 * - Any other bad bundle is an error. The function never replaces a bundle
 *   that it cannot read: that can be damage, not an old format.
 */
export function loadLocalRpIdentity(
  bytes: Uint8Array,
  config: GenerateLocalRpIdentityConfig,
): LoadedLocalRpIdentity {
  try {
    return { identity: localRpIdentityFromBytes(bytes) };
  } catch (e) {
    if (!(e instanceof ClassicalIdentityError)) throw e;
  }
  return {
    identity: generateLocalRpIdentity(config),
    replacedFingerprint: classicalBundleFingerprint(bytes),
  };
}

/** The fingerprint of a classical bundle's Ed25519 signing key. `undefined` when the bundle is too short to hold a seed. */
function classicalBundleFingerprint(bytes: Uint8Array): string | undefined {
  if (bytes.length < 36) return undefined;
  try {
    return keyFingerprint(derivePublicKeyFromEd25519PrivateKey(bytes.subarray(4, 36)));
  } catch {
    return undefined;
  }
}
