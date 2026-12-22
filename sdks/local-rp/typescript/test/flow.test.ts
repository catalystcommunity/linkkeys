// Flow tests: `completeLocalLogin`'s full verification chain, end to end,
// against a real (but locally spun up, fake-identity) LinkKeys IDP — TLS
// 1.3, the channel binding, CSIL-RPC framing, and all. Only two things are
// faked: the DNS TXT answers (`FakeDnsResolver`, so no real network/DNS is
// touched) and the IDP's identity itself (a throwaway domain signing key,
// not a real LinkKeys deployment). A small custom `Transport` is used
// instead of `NodeTransport` to demonstrate the seam is genuinely
// injectable — the TLS handshake, channel binding, and RPC wire format
// underneath it are all this SDK's real production code paths
// (`src/rpc.ts`).
//
// Uses the same fixed, publicly-known test key seeds as
// `sdks/local-rp/conformance/keys.json` (`local_rp.signing` = 0x01 repeated,
// `local_rp.encryption` = 0x02 repeated, `domain_signing_key` = 0x03
// repeated).
//
// The fake IDP's TLS certificate is a throwaway self-signed ECDSA P-256
// certificate, like the real server's. It carries no trust: the fake IDP
// proves its domain with an ML-DSA-65 signature over the TLS exporter.

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import net from "node:net";
import tls from "node:tls";
import test from "node:test";

import { ACT_AS_REFRESH_REQUEST_TAG, refreshActAsGrant } from "../src/actAs.ts";
import { beginLocalLogin } from "../src/begin.ts";
import { signClaim, ClaimError, type ClaimSigner } from "../src/claims.ts";
import { makeChannelBindingProof } from "../src/channelBinding.ts";
import {
  fingerprint,
  mlDsa65PublicKeyFromSeed,
  signMlDsa65,
  verifyMlDsa65,
  xWingPublicKeyFromSeed,
} from "../src/crypto.ts";
import type { DnsResolver } from "../src/dns.ts";
import { encryptedTokenFromCallback } from "../src/browser.ts";
import { localRpEncryptedCallbackToUrlParam } from "../src/encoding.ts";
import * as generated from "../src/generated/codec.gen.ts";
import type {
  Claim,
  DomainPublicKey,
  LocalRpCallbackPayload,
  LocalRpTicketRedemptionResponse,
  RevocationCertificate,
} from "../src/generated/types.gen.ts";
import type { LocalRpKeyMaterial } from "../src/identity.ts";
import {
  LocalRpError,
  buildLocalRpCallbackPayload,
  buildLocalRpDescriptor,
  envelopeSignatureInput,
  sealLocalRpCallback,
  signLocalRpCallbackPayload,
  signLocalRpDescriptor,
} from "../src/localRp.ts";
import { completeLocalLogin, type VerifiedLocalLogin } from "../src/complete.ts";
import { bindingExporter, RpcServerError } from "../src/rpc.ts";
import { ChannelBindingError } from "../src/channelBinding.ts";
import { revocationPayload } from "../src/revocation.ts";
import { wholeSeconds } from "../src/timestamp.ts";
import type { Transport } from "../src/transport.ts";
import { RpcRequest, RpcResponse, Status } from "../src/vendor/csilgen-transport/index.ts";

// Same fixed seeds as sdks/local-rp/conformance/keys.json.
const LOCAL_RP_SIGNING_SEED = new Uint8Array(32).fill(1);
const LOCAL_RP_ENCRYPTION_PRIVATE = new Uint8Array(32).fill(2);
const DOMAIN_SIGNING_SEED = new Uint8Array(32).fill(3);
const DOMAIN_KEY_ID = "test-domain-key-1";
const USER_DOMAIN = "example.test";
const CALLBACK_URL = "http://localhost/callback";

// ---------------------------------------------------------------------
// Test doubles
// ---------------------------------------------------------------------

/** A `Transport` the test provides itself, proving the seam is genuinely injectable. Still dials a real loopback socket — only the DNS answer steering it there is faked. */
class TestTransport implements Transport {
  dial(hostPort: string): Promise<net.Socket> {
    const idx = hostPort.lastIndexOf(":");
    const host = hostPort.slice(0, idx);
    const port = Number.parseInt(hostPort.slice(idx + 1), 10);
    return new Promise((resolve, reject) => {
      const socket = net.createConnection({ host, port });
      socket.once("connect", () => resolve(socket));
      socket.once("error", reject);
    });
  }
}

/**
 * `beginLocalLogin`'s browser endpoint discovery is exercised in
 * browser.test.ts; these flow tests only need `pending`, so begin gets a
 * resolver that fails (redirect falls back to the identity domain) and the
 * suite stays offline.
 */
const OFFLINE_DNS: DnsResolver = { txtLookup: async () => { throw new Error("offline"); } };

/** Canned DNS answers for exactly one domain. */
class FakeDnsResolver implements DnsResolver {
  private readonly linkkeysTxt: string;
  private readonly apisTxt: string;

  constructor(linkkeysTxt: string, apisTxt: string) {
    this.linkkeysTxt = linkkeysTxt;
    this.apisTxt = apisTxt;
  }

  async txtLookup(name: string): Promise<string[]> {
    if (name === `_linkkeys.${USER_DOMAIN}`) return [this.linkkeysTxt];
    if (name === `_linkkeys_apis.${USER_DOMAIN}`) return [this.apisTxt];
    throw new Error(`no fake record for ${name}`);
  }
}

// ---------------------------------------------------------------------
// Fake IDP TLS certificate: throwaway, self-signed, ECDSA P-256
// ---------------------------------------------------------------------

let throwawayCert: { keyPem: string; certPem: string } | undefined;

/** A throwaway self-signed certificate via the system `openssl` CLI (Node's stdlib has no certificate-issuing API). It carries no trust. */
function throwawayTlsCertPem(): { keyPem: string; certPem: string } {
  if (throwawayCert) return throwawayCert;
  const dir = mkdtempSync(join(tmpdir(), "linkkeys-local-rp-flow-test-"));
  const keyPath = join(dir, "key.pem");
  const certPath = join(dir, "cert.pem");
  execFileSync("openssl", [
    "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
    "-keyout", keyPath, "-out", certPath, "-days", "1", "-subj", "/CN=linkkeys-throwaway",
  ], { stdio: "ignore" });
  throwawayCert = { keyPem: readFileSync(keyPath, "utf8"), certPem: readFileSync(certPath, "utf8") };
  rmSync(dir, { recursive: true, force: true });
  return throwawayCert;
}

// ---------------------------------------------------------------------
// Fake IDP: a real TCP + TLS 1.3 + channel binding + CSIL-RPC server
// ---------------------------------------------------------------------

type Dispatch = (service: string, op: string, payload: Uint8Array) => RpcResponse;

/** How the fake IDP answers `Handshake/bind`. Everything but `"good"` is a hostile server. */
type BindMode = "good" | "relayed-exporter" | "client-role" | "error-status";

interface FakeIdpOptions {
  /** The domain signing seed that signs the binding proof. Defaults to `DOMAIN_SIGNING_SEED`. */
  bindSeed?: Uint8Array;
  bindMode?: BindMode;
}

interface FakeIdp {
  addr: string;
  /** `service/op` of every request frame AFTER the bind frame, in order. */
  requests: string[];
  close: () => void;
}

function frame(resp: RpcResponse): Buffer {
  const encoded = resp.encode();
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(encoded.length, 0);
  return Buffer.concat([lenBuf, Buffer.from(encoded)]);
}

/**
 * Spawns a fake IDP on a fresh loopback port. The first frame of each
 * connection must be `Handshake/bind`; the server answers with a proof over
 * its own TLS exporter value (or a hostile variant, see `BindMode`). Later
 * frames go to `dispatch`.
 */
function spawnFakeIdp(dispatch: Dispatch, options: FakeIdpOptions = {}): Promise<FakeIdp> {
  const { keyPem, certPem } = throwawayTlsCertPem();
  const bindSeed = options.bindSeed ?? DOMAIN_SIGNING_SEED;
  const bindMode = options.bindMode ?? "good";
  const requests: string[] = [];
  const server = tls.createServer({ key: keyPem, cert: certPem, minVersion: "TLSv1.3" }, (socket) => {
    let buf = Buffer.alloc(0);
    let bound = false;
    socket.on("data", (chunk: Buffer) => {
      buf = Buffer.concat([buf, chunk]);
      while (buf.length >= 4 && buf.length >= 4 + buf.readUInt32BE(0)) {
        const len = buf.readUInt32BE(0);
        const body = buf.subarray(4, 4 + len);
        buf = buf.subarray(4 + len);

        let resp: RpcResponse;
        try {
          const req = RpcRequest.decode(new Uint8Array(body));
          if (!bound) {
            if (req.service !== "Handshake" || req.op !== "bind") {
              socket.destroy();
              return;
            }
            bound = true;
            resp = bindResponse(socket, bindSeed, bindMode);
          } else {
            requests.push(`${req.service}/${req.op}`);
            resp = dispatch(req.service, req.op, req.payload);
          }
        } catch (e) {
          resp = RpcResponse.transportError(Status.MalformedEnvelope, String(e));
        }
        socket.write(frame(resp));
      }
    });
    // A refused binding makes the client close the connection.
    socket.on("error", () => undefined);
  });

  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      const port = typeof address === "object" && address ? address.port : 0;
      resolve({ addr: `127.0.0.1:${port}`, requests, close: () => server.close() });
    });
  });
}

function bindResponse(socket: tls.TLSSocket, seed: Uint8Array, mode: BindMode): RpcResponse {
  if (mode === "error-status") {
    return RpcResponse.transportError(Status.Unavailable, "binding unavailable");
  }
  let exporter = bindingExporter(socket);
  if (mode === "relayed-exporter") {
    // A relay forwards a proof made for ANOTHER TLS session.
    exporter = new Uint8Array(exporter).map((b) => b ^ 0x5b);
  }
  const role = mode === "client-role" ? "client" : "server";
  const proof = makeChannelBindingProof(USER_DOMAIN, role, exporter, mlDsa65PublicKeyFromSeed(seed), seed);
  return RpcResponse.ok("ChannelBindResponse", generated.toChannelBindResponseCbor({ serverProof: proof }));
}

// ---------------------------------------------------------------------
// Scenario construction
// ---------------------------------------------------------------------

function fixedKeyMaterial(now: Date): LocalRpKeyMaterial {
  const signingPublicKey = mlDsa65PublicKeyFromSeed(LOCAL_RP_SIGNING_SEED);
  const encryptionPublicKey = xWingPublicKeyFromSeed(LOCAL_RP_ENCRYPTION_PRIVATE);

  const createdAt = new Date(now.getTime() - 24 * 60 * 60 * 1000);
  const expiresAt = new Date(now.getTime() + 3650 * 24 * 60 * 60 * 1000);
  const descriptor = buildLocalRpDescriptor(
    "Flow Test App",
    undefined,
    signingPublicKey,
    encryptionPublicKey,
    ["aes-256-gcm", "chacha20-poly1305"],
    createdAt,
    expiresAt,
  );
  const fp = descriptor.fingerprint;
  const signedDescriptor = signLocalRpDescriptor(descriptor, LOCAL_RP_SIGNING_SEED);

  return {
    signingPrivateKey: LOCAL_RP_SIGNING_SEED,
    signingPublicKey,
    encryptionPrivateKey: LOCAL_RP_ENCRYPTION_PRIVATE,
    encryptionPublicKey,
    descriptor: signedDescriptor,
    fingerprint: fp,
  };
}

function domainPublicKey(
  now: Date,
  seed: Uint8Array = DOMAIN_SIGNING_SEED,
  keyId: string = DOMAIN_KEY_ID,
): DomainPublicKey {
  const pk = mlDsa65PublicKeyFromSeed(seed);
  return {
    keyId,
    publicKey: pk,
    fingerprint: fingerprint(pk),
    algorithm: "ml_dsa_65",
    keyUsage: "sign",
    signedByKeyId: undefined,
    keySignature: undefined,
    createdAt: new Date(now.getTime() - 30 * 24 * 60 * 60 * 1000),
    expiresAt: new Date(now.getTime() + 365 * 24 * 60 * 60 * 1000),
    revokedAt: undefined,
  };
}

/** Every knob a failure-case test can turn, applied in this order: build the correct payload/domain key/claim/redemption response, then apply these mutators, then sign + seal + serve. */
interface Scenario {
  mutatePayload?: (p: LocalRpCallbackPayload) => void;
  mutateDomainKey?: (k: DomainPublicKey) => void;
  mutateClaim?: (c: Claim) => void;
  /** Mutates the (otherwise-honest) `LocalRp/redeem-claim-ticket` response before it's served — the hostile-IDP seam for FIX A's identity-binding checks. */
  mutateRedemption?: (r: LocalRpTicketRedemptionResponse) => void;
  dnsFingerprintOverride?: string;
  /** Overrides `beginLocalLogin`'s `requiredClaims`. Defaults to `DEFAULT_REQUIRED_CLAIMS` (`["handle"]`), matching the one claim this scenario signs. */
  requiredClaims?: readonly string[];
  /** Sibling domain signing keys served alongside the primary one (and DNS-pinned alongside it) — for revocation-quorum tests. */
  extraDomainKeys?: DomainPublicKey[];
  /**
   * What the fake IDP's `DomainKeys/get-revocations` responds with:
   * `"empty"` (default, successful empty list), `"error"` (RPC-level
   * error status — FIX B must fail closed, not swallow it), `"malformed"`
   * (an Ok status carrying undecodable bytes — simulates a dropped/garbled
   * response), or an explicit list of certificates to return.
   */
  revocations?: "empty" | "error" | "malformed" | RevocationCertificate[];
  /** How the fake IDP answers the channel binding. */
  idp?: FakeIdpOptions;
  /** Deliver the token the old way, in `?encrypted_token=` on a GET callback. */
  getCallback?: boolean;
  /** Receives the `service/op` list of requests the fake IDP saw after the bind frame. */
  onRequests?: (requests: readonly string[]) => void;
}

async function runScenario(scenario: Scenario): Promise<VerifiedLocalLogin> {
  const now = new Date();
  const keyMaterial = fixedKeyMaterial(now);

  const { pending } = await beginLocalLogin({
    keyMaterial,
    callbackUrl: CALLBACK_URL,
    userDomain: USER_DOMAIN,
    requiredClaims: scenario.requiredClaims,
    now,
    dns: OFFLINE_DNS,
  });

  const domainKey = domainPublicKey(now);
  scenario.mutateDomainKey?.(domainKey);
  const allDomainKeys = [domainKey, ...(scenario.extraDomainKeys ?? [])];

  const claimTicket = new Uint8Array(32).fill(7);
  const payload = buildLocalRpCallbackPayload(
    "user-1",
    USER_DOMAIN,
    claimTicket,
    keyMaterial.fingerprint,
    CALLBACK_URL,
    Buffer.from(pending.nonceHex, "hex"),
    Buffer.from(pending.stateHex, "hex"),
    now,
    new Date(now.getTime() + 5 * 60 * 1000),
  );
  scenario.mutatePayload?.(payload);

  const signedPayload = signLocalRpCallbackPayload(payload, DOMAIN_KEY_ID, DOMAIN_SIGNING_SEED);

  const encrypted = sealLocalRpCallback(
    signedPayload,
    "aes-256-gcm",
    keyMaterial.encryptionPublicKey,
    payload.audienceFingerprint,
    payload.nonce,
    payload.state,
    payload.issuedAt,
    payload.expiresAt,
  );
  const token = localRpEncryptedCallbackToUrlParam(encrypted);
  // The IDP posts the token in the form body to the callback URL exactly as
  // signed (D8). The old GET delivery appends `?encrypted_token=`.
  const arrivedUrl = scenario.getCallback ? `${CALLBACK_URL}?encrypted_token=${token}` : CALLBACK_URL;
  const encryptedToken = scenario.getCallback
    ? encryptedTokenFromCallback({ url: arrivedUrl })
    : encryptedTokenFromCallback({ body: new URLSearchParams({ encrypted_token: token }).toString() });

  const claimSigner: ClaimSigner = {
    domain: USER_DOMAIN,
    keyId: DOMAIN_KEY_ID,
    privateKeySeed: DOMAIN_SIGNING_SEED,
  };
  const claim = signClaim(
    {
      claimId: "claim-1",
      claimType: "handle",
      claimValue: new TextEncoder().encode("flowtestuser"),
      userId: "user-1",
      subjectDomain: USER_DOMAIN,
      attestedAt: wholeSeconds(now),
    },
    [claimSigner],
  );
  scenario.mutateClaim?.(claim);

  const ticketExpiresAt = new Date(now.getTime() + 60 * 60 * 1000);
  const redemptionResponse: LocalRpTicketRedemptionResponse = {
    userId: "user-1",
    userDomain: USER_DOMAIN,
    claims: [claim],
    ticketExpiresAt,
  };
  scenario.mutateRedemption?.(redemptionResponse);

  const dispatch: Dispatch = (service, op) => {
    if (service === "DomainKeys" && op === "get-domain-keys") {
      const resp = {
        domain: USER_DOMAIN,
        keys: allDomainKeys,
        recentRevocationsAvailable: undefined,
      };
      return RpcResponse.ok("GetDomainKeysResponse", generated.toGetDomainKeysResponseCbor(resp));
    }
    if (service === "DomainKeys" && op === "get-revocations") {
      if (scenario.revocations === "error") {
        return RpcResponse.transportError(Status.Unavailable, "revocations backend unavailable");
      }
      if (scenario.revocations === "malformed") {
        // Not valid CBOR for `GetRevocationsResponse` — simulates a
        // dropped/garbled response the client must fail closed on rather
        // than silently treat as "no revocations".
        return RpcResponse.ok("GetRevocationsResponse", new Uint8Array([0xff, 0x00, 0x01]));
      }
      const revocations = Array.isArray(scenario.revocations) ? scenario.revocations : [];
      return RpcResponse.ok(
        "GetRevocationsResponse",
        generated.toGetRevocationsResponseCbor({ revocations }),
      );
    }
    if (service === "LocalRp" && op === "redeem-claim-ticket") {
      return RpcResponse.ok(
        "LocalRpTicketRedemptionResponse",
        generated.toLocalRpTicketRedemptionResponseCbor(redemptionResponse),
      );
    }
    return RpcResponse.transportError(
      Status.UnknownServiceOrOp,
      `fake IDP has no handler for ${service}/${op}`,
    );
  };

  const { addr, close, requests } = await spawnFakeIdp(dispatch, scenario.idp);
  try {
    const realFingerprints = allDomainKeys.map((k) => fingerprint(k.publicKey));
    const pinnedFingerprints = scenario.dnsFingerprintOverride ? [scenario.dnsFingerprintOverride] : realFingerprints;
    const dns = new FakeDnsResolver(
      `v=lk1 ${pinnedFingerprints.map((f) => `fp=${f}`).join(" ")}`,
      `v=lk1 tcp=${addr}`,
    );
    const transport = new TestTransport();

    return await completeLocalLogin({
      keyMaterial,
      pending,
      encryptedToken,
      arrivedUrl,
      now,
      transport,
      dns,
    });
  } finally {
    scenario.onRequests?.(requests);
    close();
  }
}

// ---------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------

test("happy path returns verified login", async () => {
  const verified = await runScenario({});
  assert.equal(verified.userId, "user-1");
  assert.equal(verified.userDomain, USER_DOMAIN);
  assert.equal(verified.claims.length, 1);
  assert.equal(verified.claims[0]?.claimType, "handle");
  assert.equal(verified.localRpFingerprint.length, 64);
  assert.equal(verified.domainPublicKeys.length, 1);
});

test("wrong audience fingerprint is rejected", async () => {
  await assert.rejects(
    runScenario({ mutatePayload: (p) => (p.audienceFingerprint = "b".repeat(64)) }),
    LocalRpError,
  );
});

test("wrong issuer domain is rejected", async () => {
  await assert.rejects(
    runScenario({ mutatePayload: (p) => (p.userDomain = "attacker.test") }),
    LocalRpError,
  );
});

test("nonce mismatch is rejected", async () => {
  await assert.rejects(
    runScenario({ mutatePayload: (p) => (p.nonce = new Uint8Array(32).fill(0xee)) }),
    LocalRpError,
  );
});

test("expired callback payload is rejected", async () => {
  await assert.rejects(
    runScenario({
      mutatePayload: (p) => {
        const n = new Date();
        p.issuedAt = new Date(n.getTime() - 2 * 60 * 60 * 1000);
        p.expiresAt = new Date(n.getTime() - 60 * 60 * 1000);
      },
    }),
    LocalRpError,
  );
});

test("a binding key that is not in the DNS fp= set is refused before any request", async () => {
  let seen: readonly string[] = ["not called"];
  await assert.rejects(
    runScenario({ dnsFingerprintOverride: "c".repeat(64), onRequests: (r) => (seen = r) }),
    (e: unknown) => e instanceof ChannelBindingError && e.code === "key-not-pinned",
  );
  assert.deepEqual(seen, []);
});

test("channel binding: a proof by an unpinned key (an impostor server) sends no request", async () => {
  let seen: readonly string[] = ["not called"];
  await assert.rejects(
    runScenario({ idp: { bindSeed: new Uint8Array(32).fill(9) }, onRequests: (r) => (seen = r) }),
    (e: unknown) => e instanceof ChannelBindingError && e.code === "key-not-pinned",
  );
  assert.deepEqual(seen, []);
});

test("channel binding: a proof over another session's exporter (a relay) sends no request", async () => {
  let seen: readonly string[] = ["not called"];
  await assert.rejects(
    runScenario({ idp: { bindMode: "relayed-exporter" }, onRequests: (r) => (seen = r) }),
    (e: unknown) => e instanceof ChannelBindingError && e.code === "bad-signature",
  );
  assert.deepEqual(seen, []);
});

test("channel binding: a proof with the client role sends no request", async () => {
  let seen: readonly string[] = ["not called"];
  await assert.rejects(
    runScenario({ idp: { bindMode: "client-role" }, onRequests: (r) => (seen = r) }),
    (e: unknown) => e instanceof ChannelBindingError && e.code === "wrong-role",
  );
  assert.deepEqual(seen, []);
});

test("channel binding: an error status on bind sends no request", async () => {
  let seen: readonly string[] = ["not called"];
  await assert.rejects(
    runScenario({ idp: { bindMode: "error-status" }, onRequests: (r) => (seen = r) }),
    (e: unknown) => e instanceof RpcServerError && e.status === Status.Unavailable,
  );
  assert.deepEqual(seen, []);
});

test("channel binding: a good proof binds, then the requests go out on the bound connection", async () => {
  let seen: readonly string[] = [];
  await runScenario({ onRequests: (r) => (seen = r) });
  assert.deepEqual(seen, ["DomainKeys/get-domain-keys", "DomainKeys/get-revocations", "LocalRp/redeem-claim-ticket"]);
});

test("the older GET callback with ?encrypted_token= still verifies", async () => {
  const verified = await runScenario({ getCallback: true });
  assert.equal(verified.userId, "user-1");
});

test("a POST callback verified against a URL with an extra query is refused", async () => {
  // The callback URL must be the signed one exactly.
  await assert.rejects(
    runScenario({ mutatePayload: (p) => (p.callbackUrl = `${CALLBACK_URL}?x=1`) }),
    (e: unknown) => e instanceof LocalRpError && e.code === "callback-url-mismatch",
  );
});

test("revoked signing key is rejected", async () => {
  await assert.rejects(
    runScenario({ mutateDomainKey: (k) => (k.revokedAt = new Date()) }),
    LocalRpError,
  );
});

test("tampered claim signature is rejected", async () => {
  await assert.rejects(
    runScenario({
      mutateClaim: (c) => {
        const sig = c.signatures[0];
        if (sig && sig.signature.length > 0) {
          const tampered = Uint8Array.from(sig.signature);
          tampered[0] = (tampered[0] ?? 0) ^ 0xff;
          sig.signature = tampered;
        }
      },
    }),
    ClaimError,
  );
});

// ---------------------------------------------------------------------
// Security-review fixes: 5 hostile-IDP tests proving fatal, fail-closed
// rejection. The fake IDP in every one of these is otherwise honest (real
// domain signature, real TLS pin) — only the specific field under test is
// tampered, so a passing assertion here proves THAT check is what stopped
// the login, not some unrelated failure earlier in the chain.
// ---------------------------------------------------------------------

test("PendingLogin.requiredClaims round-trips through JSON", async () => {
  const keyMaterial = fixedKeyMaterial(new Date());
  const { pending } = await beginLocalLogin({
    keyMaterial,
    callbackUrl: CALLBACK_URL,
    userDomain: USER_DOMAIN,
    requiredClaims: ["handle", "email"],
    now: new Date(),
    dns: OFFLINE_DNS,
  });
  assert.deepEqual(pending.requiredClaims, ["handle", "email"]);
  const roundTripped = JSON.parse(JSON.stringify(pending));
  assert.deepEqual(roundTripped, pending);
});

test("[hostile IDP 1] ticket-redemption identity mismatch vs the signed callback payload is rejected", async () => {
  await assert.rejects(
    runScenario({ mutateRedemption: (r) => (r.userId = "attacker-user") }),
    (err: unknown) => err instanceof LocalRpError && err.code === "redemption-identity-mismatch",
  );
  await assert.rejects(
    runScenario({ mutateRedemption: (r) => (r.userDomain = "attacker.test") }),
    (err: unknown) => err instanceof LocalRpError && err.code === "redemption-identity-mismatch",
  );
});

test("[hostile IDP 2] claim user_id mismatch vs the verified callback subject is rejected", async () => {
  await assert.rejects(
    runScenario({ mutateClaim: (c) => (c.userId = "attacker-user") }),
    (err: unknown) => err instanceof LocalRpError && err.code === "claim-identity-mismatch",
  );
});

test("[hostile IDP 3] required claims not satisfied by the verified claim set is rejected", async () => {
  // Empty: the ticket redemption drops every claim, including the required one.
  await assert.rejects(
    runScenario({ mutateRedemption: (r) => (r.claims = []) }),
    (err: unknown) => err instanceof LocalRpError && err.code === "required-claim-missing",
  );
  // Insufficient: a required claim type this login demanded was never returned at all.
  await assert.rejects(
    runScenario({ requiredClaims: ["handle", "email"] }),
    (err: unknown) => err instanceof LocalRpError && err.code === "required-claim-missing",
  );
});

test("[hostile IDP 4] get-revocations failures fail closed and are never swallowed", async () => {
  // An RPC-level error status must propagate as a fatal failure, not be
  // treated as "no revocations known yet".
  await assert.rejects(runScenario({ revocations: "error" }), RpcServerError);
  // A response that can't even be decoded (dropped/garbled) must fail the
  // same way, never be treated as an empty/successful list.
  await assert.rejects(runScenario({ revocations: "malformed" }));
});

test("[hostile IDP 5] a quorum-verified revocation certificate for the callback's signing key is honored (fail closed)", async () => {
  const now = new Date();
  const siblingSeedA = new Uint8Array(32).fill(4);
  const siblingSeedB = new Uint8Array(32).fill(5);
  const siblingA = domainPublicKey(now, siblingSeedA, "test-domain-key-2");
  const siblingB = domainPublicKey(now, siblingSeedB, "test-domain-key-3");

  const targetFingerprint = fingerprint(mlDsa65PublicKeyFromSeed(DOMAIN_SIGNING_SEED));
  const revokedAt = wholeSeconds(now);
  const cert: RevocationCertificate = {
    targetKeyId: DOMAIN_KEY_ID,
    targetFingerprint,
    revokedAt,
    signatures: [
      { keyId: siblingA.keyId, seed: siblingSeedA },
      { keyId: siblingB.keyId, seed: siblingSeedB },
    ].map(({ keyId, seed }) => ({
      domain: USER_DOMAIN,
      signedByKeyId: keyId,
      signature: signMlDsa65(
        revocationPayload(DOMAIN_KEY_ID, targetFingerprint, revokedAt, USER_DOMAIN),
        seed,
      ),
    })),
  };

  // A quorum-verified (2 distinct sibling signers) revocation certificate
  // for the signing key the callback envelope was actually signed with
  // must be honored: that key drops out of the trusted set, so the
  // envelope signature can no longer be verified against it at all — the
  // login must fail closed, never silently proceed on a revoked key.
  await assert.rejects(
    runScenario({ extraDomainKeys: [siblingA, siblingB], revocations: [cert] }),
    LocalRpError,
  );
});

// ---------------------------------------------------------------------
// Act-as refresh (ActAs/refresh-grant) against the fake IDP
// ---------------------------------------------------------------------

async function withActAsIdp<T>(
  dispatch: Dispatch,
  run: (transport: Transport, dns: DnsResolver) => Promise<T>,
): Promise<T> {
  const { addr, close } = await spawnFakeIdp(dispatch);
  try {
    const fp = fingerprint(mlDsa65PublicKeyFromSeed(DOMAIN_SIGNING_SEED));
    const dns = new FakeDnsResolver(`v=lk1 fp=${fp}`, `v=lk1 tcp=${addr}`);
    return await run(new TestTransport(), dns);
  } finally {
    close();
  }
}

/** A grant as a home domain stores it. Only the identifying fields matter
 * to the grantee; the audience checks the signature. */
function servedActAsGrant(grantId: string, fingerprint: string, subjectDomain: string) {
  return {
    grant: generated.toActAsGrantCbor({
      grantId,
      userId: "user-1",
      subjectDomain,
      grantee: { localRpDescriptorFingerprint: fingerprint },
      audience: { subjectUserId: "audience-owner", subjectDomain: "audience.test", applicationId: "audience-app" },
      scopeSet: {
        scopeSet: new Uint8Array([0xa0]),
        signerInstanceId: "audience-inst",
        signatures: [{ signedByKeyId: "audience-key", signature: new Uint8Array(64) }],
      },
      approvedScope: ["read"],
      issuedAt: new Date("2026-10-06T12:00:00Z"),
      expiresAt: new Date("2026-10-06T13:00:00Z"),
      seriesIssuedAt: new Date("2026-10-06T12:00:00Z"),
      renewableUntil: new Date("2026-10-06T13:00:00Z"),
    }),
    signatures: [{ domain: subjectDomain, signedByKeyId: DOMAIN_KEY_ID, signature: new Uint8Array(64).fill(9) }],
  };
}

test("refreshActAsGrant calls ActAs/refresh-grant with a verifiable signed request", async () => {
  const now = new Date("2026-10-06T12:40:00Z");
  const keyMaterial = fixedKeyMaterial(now);
  const servedGrant = servedActAsGrant("grant-1", keyMaterial.fingerprint, USER_DOMAIN);
  const seen: Array<{ service: string; op: string; payload: Uint8Array }> = [];
  const result = await withActAsIdp(
    (service, op, payload) => {
      seen.push({ service, op, payload });
      if (service === "ActAs" && op === "refresh-grant") {
        return RpcResponse.ok(
          "RefreshActAsGrantResponse",
          generated.toRefreshActAsGrantResponseCbor({ grant: servedGrant, signed: true }),
        );
      }
      return RpcResponse.transportError(Status.UnknownServiceOrOp, `no handler for ${service}/${op}`);
    },
    (transport, dns) => refreshActAsGrant({ keyMaterial, userDomain: USER_DOMAIN, grantId: "grant-1", now, transport, dns }),
  );

  assert.equal(result.signed, true);
  assert.deepEqual(
    Buffer.from(generated.toSignedActAsGrantCbor(result.grant)),
    Buffer.from(generated.toSignedActAsGrantCbor(servedGrant)),
  );

  assert.equal(seen.length, 1);
  assert.equal(seen[0]!.service, "ActAs");
  assert.equal(seen[0]!.op, "refresh-grant");
  const signed = generated.fromRefreshActAsGrantRequestCbor(seen[0]!.payload).request;
  const request = generated.fromActAsRefreshRequestCbor(signed.request);
  assert.equal(request.grantId, "grant-1");
  assert.equal(request.grantee.localRpDescriptorFingerprint, keyMaterial.fingerprint);
  assert.equal(request.requestedAt.toISOString(), "2026-10-06T12:40:00.000Z");
  assert.equal(request.expiresAt.toISOString(), "2026-10-06T12:45:00.000Z");
  assert.match(request.nonce, /^[A-Za-z0-9_-]{43}$/);
  assert.equal(signed.proof.signature.signedByKeyId, keyMaterial.fingerprint);
  assert.equal(signed.proof.applicationInstanceId, undefined);
  assert.deepEqual(
    Buffer.from(generated.toSignedLocalRpDescriptorCbor(signed.proof.localRpDescriptor!)),
    Buffer.from(generated.toSignedLocalRpDescriptorCbor(keyMaterial.descriptor)),
  );
  assert.ok(
    verifyMlDsa65(
      envelopeSignatureInput(ACT_AS_REFRESH_REQUEST_TAG, signed.request),
      signed.proof.signature.signature,
      keyMaterial.signingPublicKey,
    ),
  );
});

test("refreshActAsGrant refuses a grant for another grant id, grantee, or domain", async () => {
  const now = new Date("2026-10-06T12:40:00Z");
  const keyMaterial = fixedKeyMaterial(now);
  for (const served of [
    servedActAsGrant("grant-2", keyMaterial.fingerprint, USER_DOMAIN),
    servedActAsGrant("grant-1", "another-local-rp", USER_DOMAIN),
    servedActAsGrant("grant-1", keyMaterial.fingerprint, "other.test"),
  ]) {
    await assert.rejects(
      withActAsIdp(
        () =>
          RpcResponse.ok(
            "RefreshActAsGrantResponse",
            generated.toRefreshActAsGrantResponseCbor({ grant: served, signed: false }),
          ),
        (transport, dns) => refreshActAsGrant({ keyMaterial, userDomain: USER_DOMAIN, grantId: "grant-1", now, transport, dns }),
      ),
      (e: unknown) => e instanceof LocalRpError && e.code === "grant-mismatch",
    );
  }
});

test("refreshActAsGrant surfaces a server error status", async () => {
  const now = new Date();
  const keyMaterial = fixedKeyMaterial(now);
  await assert.rejects(
    withActAsIdp(
      () => RpcResponse.transportError(Status.Unavailable, "grant store unavailable"),
      (transport, dns) => refreshActAsGrant({ keyMaterial, userDomain: USER_DOMAIN, grantId: "grant-1", now, transport, dns }),
    ),
    (e: unknown) => e instanceof RpcServerError && e.status === Status.Unavailable,
  );
});
