// Identity bundle storage and the post-quantum re-key on upgrade
// (docs/post-quantum-migration.md, D14).

import assert from "node:assert/strict";
import test from "node:test";

import {
  derivePublicKeyFromEd25519PrivateKey,
  fingerprint,
  ML_DSA_65_PUBLIC_KEY_LEN,
  X_WING_PUBLIC_KEY_LEN,
} from "../src/crypto.ts";
import * as generated from "../src/generated/codec.gen.ts";
import {
  ClassicalIdentityError,
  generateLocalRpIdentity,
  InvalidInputError,
  loadLocalRpIdentity,
  localRpIdentityFromBytes,
  localRpIdentityToBytes,
} from "../src/identity.ts";
import { LocalRpError, verifyLocalRpDescriptor } from "../src/localRp.ts";

const now = new Date("2026-12-21T00:00:00Z");
const config = { appName: "Re-key Test", now };

/** A bundle as an SDK before the post-quantum release wrote it: `LKI1 || ed25519 seed || x25519 key || len || descriptor`. */
function classicalBundle(): { bytes: Uint8Array; fingerprint: string } {
  const signingSeed = new Uint8Array(32).fill(0x11);
  const encryptionKey = new Uint8Array(32).fill(0x22);
  const descriptor = new Uint8Array([0xa2, 0x61, 0x73, 0x40, 0x61, 0x64, 0x40]); // any CBOR; never parsed
  const out = new Uint8Array(4 + 32 + 32 + 4 + descriptor.length);
  out.set(new TextEncoder().encode("LKI1"), 0);
  out.set(signingSeed, 4);
  out.set(encryptionKey, 36);
  new DataView(out.buffer).setUint32(68, descriptor.length, false);
  out.set(descriptor, 72);
  return { bytes: out, fingerprint: fingerprint(derivePublicKeyFromEd25519PrivateKey(signingSeed)) };
}

test("a new identity is ML-DSA-65 + X-Wing and round-trips through LKI2 bytes", () => {
  const identity = generateLocalRpIdentity(config);
  assert.equal(identity.signingPublicKey.length, ML_DSA_65_PUBLIC_KEY_LEN);
  assert.equal(identity.encryptionPublicKey.length, X_WING_PUBLIC_KEY_LEN);
  const descriptor = verifyLocalRpDescriptor(identity.descriptor, now, 0);
  assert.equal(descriptor.signingAlgorithm, "ml_dsa_65");
  assert.equal(descriptor.encryptionAlgorithm, "x_wing");
  assert.equal(descriptor.fingerprint, fingerprint(identity.signingPublicKey));

  const bytes = localRpIdentityToBytes(identity);
  assert.equal(new TextDecoder().decode(bytes.subarray(0, 4)), "LKI2");
  const restored = localRpIdentityFromBytes(bytes);
  assert.equal(restored.fingerprint, identity.fingerprint);
  assert.deepEqual(Buffer.from(restored.signingPublicKey), Buffer.from(identity.signingPublicKey));
  assert.deepEqual(Buffer.from(restored.encryptionPublicKey), Buffer.from(identity.encryptionPublicKey));

  const loaded = loadLocalRpIdentity(bytes, config);
  assert.equal(loaded.identity.fingerprint, identity.fingerprint);
  assert.equal(loaded.replacedFingerprint, undefined);
});

test("a classical bundle is refused as classical, and loadLocalRpIdentity re-keys it", () => {
  const { bytes, fingerprint: oldFingerprint } = classicalBundle();
  const before = Buffer.from(bytes);
  assert.throws(() => localRpIdentityFromBytes(bytes), ClassicalIdentityError);

  const loaded = loadLocalRpIdentity(bytes, config);
  assert.equal(loaded.replacedFingerprint, oldFingerprint);
  assert.notEqual(loaded.identity.fingerprint, oldFingerprint);
  const descriptor = verifyLocalRpDescriptor(loaded.identity.descriptor, now, 0);
  assert.equal(descriptor.appName, "Re-key Test");
  assert.equal(descriptor.signingAlgorithm, "ml_dsa_65");
  // The old bundle is not changed: the app deletes it only after it saves the new one.
  assert.deepEqual(Buffer.from(bytes), before);
  const saved = localRpIdentityToBytes(loaded.identity);
  assert.equal(localRpIdentityFromBytes(saved).fingerprint, loaded.identity.fingerprint);
});

test("an LKI2 bundle whose descriptor is classical is refused as classical", () => {
  const identity = generateLocalRpIdentity(config);
  const descriptor = generated.fromLocalRpDescriptorCbor(identity.descriptor.descriptor);
  const classicalDescriptor = { ...descriptor, signingAlgorithm: "ed25519" as const };
  const bytes = localRpIdentityToBytes({
    ...identity,
    descriptor: { ...identity.descriptor, descriptor: generated.toLocalRpDescriptorCbor(classicalDescriptor) },
  });
  assert.throws(() => localRpIdentityFromBytes(bytes), ClassicalIdentityError);
  // The protocol verifier refuses a classical descriptor too.
  assert.throws(
    () => verifyLocalRpDescriptor({ descriptor: generated.toLocalRpDescriptorCbor(classicalDescriptor), signature: new Uint8Array(3309) }, now, 0),
    (e: unknown) => e instanceof LocalRpError && e.code === "unsupported-algorithm",
  );
});

test("a damaged bundle is an error and is never replaced", () => {
  const identity = generateLocalRpIdentity(config);
  const bytes = localRpIdentityToBytes(identity);

  const wrongSeed = new Uint8Array(bytes);
  wrongSeed[4] ^= 1;
  assert.throws(() => localRpIdentityFromBytes(wrongSeed), InvalidInputError);
  assert.throws(() => loadLocalRpIdentity(wrongSeed, config), InvalidInputError);

  const unknownMagic = new Uint8Array(bytes);
  unknownMagic.set(new TextEncoder().encode("LKI9"), 0);
  assert.throws(() => loadLocalRpIdentity(unknownMagic, config), InvalidInputError);

  assert.throws(() => loadLocalRpIdentity(bytes.subarray(0, 10), config), InvalidInputError);
});
