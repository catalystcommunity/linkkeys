// Known-answer tests for the post-quantum primitives: the NIST ACVP ML-DSA-65
// vectors and the X-Wing draft vectors that the Rust reference also checks
// (`crates/liblinkkeys/tests/data/pq_known_answers.json`). The X-Wing KEM is
// built here from Node's ML-KEM-768, X25519 and SHA3-256, so these vectors
// are the proof that the composition is exact.

import assert from "node:assert/strict";
import * as nodeCrypto from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import test from "node:test";

import * as crypto from "../src/crypto.ts";

const KAT = JSON.parse(
  readFileSync(fileURLToPath(new URL("../../../../crates/liblinkkeys/tests/data/pq_known_answers.json", import.meta.url)), "utf8"),
);

function hex(s: string): Uint8Array {
  return new Uint8Array(Buffer.from(s, "hex"));
}

test("ML-DSA-65 keygen: the public key of each ACVP seed", () => {
  assert.ok(KAT.ml_dsa_65_keygen.cases.length > 0);
  for (const c of KAT.ml_dsa_65_keygen.cases) {
    assert.equal(Buffer.from(crypto.mlDsa65PublicKeyFromSeed(hex(c.seed))).toString("hex"), c.pk.toLowerCase(), `tcId ${c.tcId}`);
  }
});

test("ML-DSA-65 sigver: every ACVP case gives its expected result", () => {
  assert.ok(KAT.ml_dsa_65_sigver.cases.length > 0);
  for (const c of KAT.ml_dsa_65_sigver.cases) {
    // These cases carry a FIPS 204 context string; LinkKeys itself always
    // signs with an empty context. Node takes the context as a key option.
    const key = nodeCrypto.createPublicKey({ key: Buffer.from(c.pk, "hex"), format: "raw-public", asymmetricKeyType: "ml-dsa-65" });
    let ok: boolean;
    try {
      ok = nodeCrypto.verify(null, hex(c.message), { key, context: Buffer.from(c.context, "hex") } as never, hex(c.signature));
    } catch {
      ok = false;
    }
    assert.equal(ok, c.testPassed, `tcId ${c.tcId}`);
  }
});

test("ML-DSA-65: hedged signatures verify, differ, and are refused on any change", () => {
  const { publicKey, privateKey } = crypto.generateMlDsa65KeyPair();
  assert.equal(publicKey.length, crypto.ML_DSA_65_PUBLIC_KEY_LEN);
  const message = new TextEncoder().encode("linkkeys");
  const a = crypto.signMlDsa65(message, privateKey);
  const b = crypto.signMlDsa65(message, privateKey);
  assert.equal(a.length, crypto.ML_DSA_65_SIGNATURE_LEN);
  assert.notDeepEqual(Buffer.from(a), Buffer.from(b));
  assert.ok(crypto.verifyMlDsa65(message, a, publicKey));
  assert.ok(crypto.verifySignature("ml_dsa_65", message, b, publicKey));
  const changed = new Uint8Array(a);
  changed[0] ^= 1;
  assert.equal(crypto.verifyMlDsa65(message, changed, publicKey), false);
  assert.equal(crypto.verifyMlDsa65(message, a.subarray(1), publicKey), false);
  assert.equal(crypto.verifySignature("x_wing", message, a, publicKey), false);
});

test("X-Wing: keygen and decapsulation match the draft vectors", () => {
  assert.ok(KAT.x_wing.cases.length > 0);
  for (const c of KAT.x_wing.cases) {
    assert.equal(Buffer.from(crypto.xWingPublicKeyFromSeed(hex(c.seed))).toString("hex"), c.pk.toLowerCase());
    const { sharedSecret, publicKey } = crypto.xWingDecapsulate(hex(c.seed), hex(c.ct));
    assert.equal(Buffer.from(sharedSecret).toString("hex"), c.ss.toLowerCase());
    assert.equal(Buffer.from(publicKey).toString("hex"), c.pk.toLowerCase());
  }
});

test("X-Wing: encapsulation round-trips and refuses bad ciphertexts", () => {
  const { publicKey, privateKey } = crypto.generateXWingKeyPair();
  assert.equal(publicKey.length, crypto.X_WING_PUBLIC_KEY_LEN);
  const { ciphertext, sharedSecret } = crypto.xWingEncapsulate(publicKey);
  assert.equal(ciphertext.length, crypto.X_WING_CIPHERTEXT_LEN);
  assert.deepEqual(Buffer.from(crypto.xWingDecapsulate(privateKey, ciphertext).sharedSecret), Buffer.from(sharedSecret));

  assert.throws(() => crypto.xWingDecapsulate(privateKey, ciphertext.subarray(1)));
  // A non-contributory X25519 part (the all-zero point) is refused.
  const lowOrder = new Uint8Array(ciphertext);
  lowOrder.fill(0, 1088);
  assert.throws(() => crypto.xWingDecapsulate(privateKey, lowOrder), crypto.CryptoError);
});

test("Ed25519 verifies only before the classical sunset", () => {
  const { publicKey, privateKey } = crypto.generateEd25519KeyPair();
  const message = new TextEncoder().encode("classical");
  const signature = crypto.signEd25519(message, privateKey);
  const before = new Date((crypto.CLASSICAL_SUNSET_UNIX - 1) * 1000);
  const at = new Date(crypto.CLASSICAL_SUNSET_UNIX * 1000);
  assert.equal(crypto.verifySignature("ed25519", message, signature, publicKey, before), true);
  assert.equal(crypto.verifySignature("ed25519", message, signature, publicKey, at), false);
});
