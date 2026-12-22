// Known-answer tests for ML-DSA-65: the NIST ACVP vectors that the Rust
// reference also checks (`crates/liblinkkeys/tests/data/pq_known_answers.json`).
// This SDK signs and verifies with ML-DSA-65 only; it does no KEM operation.

import assert from "node:assert/strict";
import * as nodeCrypto from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import test from "node:test";

import * as crypto from "../src/crypto.ts";

const KAT = JSON.parse(
  readFileSync(resolve(process.cwd(), "../../../crates/liblinkkeys/tests/data/pq_known_answers.json"), "utf8"),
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
  assert.deepEqual(Buffer.from(crypto.mlDsa65PublicKeyFromSeed(privateKey)), Buffer.from(publicKey));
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

test("Ed25519 verifies only before the classical sunset", () => {
  const privateKey = new Uint8Array(32).fill(4);
  const publicKey = crypto.derivePublicKeyFromEd25519PrivateKey(privateKey);
  const message = new TextEncoder().encode("classical");
  const signature = crypto.signEd25519(message, privateKey);
  const before = new Date((crypto.CLASSICAL_SUNSET_UNIX - 1) * 1000);
  const at = new Date(crypto.CLASSICAL_SUNSET_UNIX * 1000);
  assert.equal(crypto.verifySignature("ed25519", message, signature, publicKey, before), true);
  assert.equal(crypto.verifySignature("ed25519", message, signature, publicKey, at), false);
});
