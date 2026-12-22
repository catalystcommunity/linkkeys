import assert from "node:assert/strict";
import net from "node:net";
import tls from "node:tls";
import test from "node:test";

import { RpAsyncClient } from "../generated/client.async.gen.ts";
import {
  fromGetRevocationsRequestCbor,
  toGetDomainKeysResponseCbor,
  toGetRevocationsResponseCbor,
  RpErrorRefusal,
  toRpErrorCbor,
  toRpSignResponseCbor,
} from "../generated/codec.gen.ts";
import * as generated from "../generated/codec.gen.ts";
import { BIND_OP, BIND_SERVICE, ChannelBindingError, makeChannelBindingProof } from "../src/channelBinding.ts";
import { fingerprint, mlDsa65PublicKeyFromSeed } from "../src/crypto.ts";
import type { DnsResolver } from "../src/dns.ts";
import { bindingExporter, fetchDomainKeys, PinnedRpcTransport, RpcServerError, RpcTimeoutError } from "../src/rpc.ts";
import type { Transport } from "../src/socket.ts";
import { RpcRequest, RpcResponse, Status } from "../src/vendor/csilgen-transport/index.ts";

// The fake server presents a throwaway Ed25519 certificate. The certificate
// carries no trust; the channel binding proof with DOMAIN_SEED does.
const DOMAIN_SEED = new Uint8Array(32).fill(3);
const DOMAIN_FINGERPRINT = fingerprint(mlDsa65PublicKeyFromSeed(DOMAIN_SEED));
const SERVER_DOMAIN = "app.example";
const TEST_KEY = `-----BEGIN PRIVATE KEY-----
MC4CAQAwBQYDK2VwBCIEIAMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMD
-----END PRIVATE KEY-----
`;
const TEST_CERTIFICATE = `-----BEGIN CERTIFICATE-----
MIIBQDCB86ADAgECAhR4P4dcbAWz87LMOoy7/4mcWm2bFDAFBgMrZXAwFjEUMBIG
A1UEAwwLYXBwLmV4YW1wbGUwHhcNMjYwODI4MDEwOTI0WhcNMzYwODI1MDEwOTI0
WjAWMRQwEgYDVQQDDAthcHAuZXhhbXBsZTAqMAUGAytlcAMhAO1JKMYo0cLG6ukD
OJBZlWEpWSc6XGP5NjbBRhSshzfRo1MwUTAdBgNVHQ4EFgQUPYU0PZXNNikwhy4Z
mywyTeQEtWowHwYDVR0jBBgwFoAUPYU0PZXNNikwhy4ZmywyTeQEtWowDwYDVR0T
AQH/BAUwAwEB/zAFBgMrZXADQQDPMrz1BqzyY6U+RakVGh6qloC1uAoQh6yP8Odv
JdNrMd9BGkEzoE0pLCX8a1rgsAupeiaQAsBvPpD3qdVz4fwO
-----END CERTIFICATE-----
`;

class LoopbackTransport implements Transport {
  constructor(private readonly port: number) {}
  dial(): Promise<net.Socket> {
    return new Promise((resolve, reject) => {
      const socket = net.createConnection({ host: "127.0.0.1", port: this.port });
      socket.once("connect", () => resolve(socket));
      socket.once("error", reject);
    });
  }
}

type SignReply = { variant: string; payload: Uint8Array };

const SIGNED_REPLY: SignReply = { variant: "RpSignResponse", payload: toRpSignResponseCbor({ signedRequest: "from-rp" }) };

/** How the fake server answers `Handshake/bind`. */
type BindMode = "good" | "relayed-exporter" | "client-role" | "error-status" | "impostor-key";

function bindResponse(socket: tls.TLSSocket, mode: BindMode): RpcResponse {
  if (mode === "error-status") return RpcResponse.transportError(Status.Unavailable, "binding unavailable");
  let exporter = bindingExporter(socket);
  // A relay forwards a proof made for ANOTHER TLS session.
  if (mode === "relayed-exporter") exporter = exporter.map((b) => b ^ 0x5b);
  const seed = mode === "impostor-key" ? new Uint8Array(32).fill(9) : DOMAIN_SEED;
  const role = mode === "client-role" ? "client" : "server";
  const proof = makeChannelBindingProof(SERVER_DOMAIN, role, exporter, mlDsa65PublicKeyFromSeed(seed), seed);
  return RpcResponse.ok("ChannelBindResponse", generated.toChannelBindResponseCbor({ serverProof: proof }));
}

function writeFrame(socket: tls.TLSSocket, response: RpcResponse): void {
  const bytes = response.encode();
  const frame = Buffer.alloc(4 + bytes.length);
  frame.writeUInt32BE(bytes.length, 0);
  frame.set(bytes, 4);
  socket.write(frame);
}

/**
 * A TLS 1.3 fake LinkKeys server. The first frame on each connection must
 * be `Handshake/bind`. Later frames go to `handle` and go into `requests`.
 */
async function bindingServer(
  handle: (request: RpcRequest) => RpcResponse,
  mode: BindMode = "good",
): Promise<{ port: number; close: () => Promise<void>; requests: RpcRequest[]}> {
  const requests: RpcRequest[] = [];
  const listener = tls.createServer({ key: TEST_KEY, cert: TEST_CERTIFICATE, minVersion: "TLSv1.3" }, (socket) => {
    let buffer = Buffer.alloc(0);
    let bound = false;
    socket.on("data", (chunk: Buffer) => {
      buffer = Buffer.concat([buffer, chunk]);
      while (buffer.length >= 4) {
        const length = buffer.readUInt32BE(0);
        if (buffer.length < length + 4) return;
        const request = RpcRequest.decode(buffer.subarray(4, length + 4));
        buffer = buffer.subarray(length + 4);
        if (!bound) {
          assert.equal(request.service, BIND_SERVICE);
          assert.equal(request.op, BIND_OP);
          assert.equal(request.auth, undefined, "no API key before the binding");
          assert.equal(generated.fromChannelBindRequestCbor(request.payload).clientProof, undefined);
          bound = true;
          writeFrame(socket, bindResponse(socket, mode));
          continue;
        }
        requests.push(request);
        writeFrame(socket, handle(request));
        socket.end();
      }
    });
    socket.on("error", () => undefined);
  });
  listener.on("tlsClientError", () => undefined);
  await new Promise<void>((resolve) => listener.listen(0, "127.0.0.1", resolve));
  const address = listener.address();
  assert.ok(address && typeof address === "object");
  return {
    port: address.port,
    close: () => new Promise<void>((resolve, reject) => listener.close((error) => error ? reject(error) : resolve())),
    requests,
  };
}

async function server(reply: SignReply = SIGNED_REPLY, mode: BindMode = "good") {
  const fake = await bindingServer((request) => {
    assert.equal(request.service, "Rp");
    assert.equal(request.op, "sign-request");
    return RpcResponse.ok(reply.variant, reply.payload);
  }, mode);
  return { ...fake, auth: () => fake.requests[0]?.auth };
}

function rpTransport(port: number, fingerprints: readonly string[] = [DOMAIN_FINGERPRINT]): PinnedRpcTransport {
  return new PinnedRpcTransport({
    tcpAddress: `ignored.example:${port}`,
    fingerprints,
    apiKey: "application-api-key",
    socketTransport: new LoopbackTransport(port),
  });
}

const signRequest = (transport: PinnedRpcTransport) =>
  new RpAsyncClient(transport).signRequest({ callbackUrl: "https://app.example/callback", nonce: "nonce" });

test("generated client binds the channel and puts the API key in RPC auth", async () => {
  const fake = await server();
  try {
    const response = await signRequest(rpTransport(fake.port));
    assert.equal(response.signedRequest, "from-rp");
    assert.equal(fake.auth(), "application-api-key");
    assert.equal(fake.requests.length, 1);
  } finally {
    await fake.close();
  }
});

test("the exporter has no context and matches on both sides", async () => {
  let serverExporter: Uint8Array | undefined;
  const listener = tls.createServer({ key: TEST_KEY, cert: TEST_CERTIFICATE }, (socket) => {
    serverExporter = bindingExporter(socket);
    socket.end();
  });
  await new Promise<void>((resolve) => listener.listen(0, "127.0.0.1", resolve));
  const address = listener.address();
  assert.ok(address && typeof address === "object");
  try {
    const socket = tls.connect({
      host: "127.0.0.1",
      port: address.port,
      rejectUnauthorized: false,
      minVersion: "TLSv1.3",
      ecdhCurve: "X25519MLKEM768:X25519",
    });
    await new Promise<void>((resolve, reject) => {
      socket.once("secureConnect", resolve);
      socket.once("error", reject);
    });
    const clientExporter = bindingExporter(socket);
    assert.equal((socket.getEphemeralKeyInfo() as { name?: string }).name, "X25519MLKEM768");
    await new Promise<void>((resolve) => socket.once("close", () => resolve()).resume());
    assert.equal(clientExporter.length, 32);
    assert.deepEqual(clientExporter, serverExporter);
  } finally {
    await new Promise<void>((resolve) => listener.close(() => resolve()));
  }
});

for (const [name, fingerprints, mode, check] of [
  ["a server key outside the configured set", ["00".repeat(32)], "good", (e: unknown) => e instanceof ChannelBindingError && e.code === "key-not-pinned"],
  ["an impostor key", [DOMAIN_FINGERPRINT], "impostor-key", (e: unknown) => e instanceof ChannelBindingError && e.code === "key-not-pinned"],
  ["a proof relayed from another TLS session", [DOMAIN_FINGERPRINT], "relayed-exporter", (e: unknown) => e instanceof ChannelBindingError && e.code === "bad-signature"],
  ["a proof with the client role", [DOMAIN_FINGERPRINT], "client-role", (e: unknown) => e instanceof ChannelBindingError && e.code === "wrong-role"],
  ["an error status for the bind", [DOMAIN_FINGERPRINT], "error-status", (e: unknown) => e instanceof RpcServerError],
] as const) {
  test(`transport refuses ${name} and sends no request`, async () => {
    const fake = await server(SIGNED_REPLY, mode);
    try {
      await assert.rejects(signRequest(rpTransport(fake.port, fingerprints)), check);
      assert.deepEqual(fake.requests, [], "no request after a failed binding");
    } finally {
      await fake.close();
    }
  });
}

test("transport refuses an empty fingerprint set before it dials", () => {
  let dialed = false;
  assert.throws(
    () => new PinnedRpcTransport({
      tcpAddress: "ignored.example:1",
      fingerprints: [],
      apiKey: "application-api-key",
      socketTransport: { dial: async () => { dialed = true; throw new Error("dialed"); } },
    }),
    /fingerprint set/,
  );
  assert.equal(dialed, false);
});

test("an RpError reply arm is a typed RpErrorRefusal", async () => {
  const fake = await server({
    variant: "RpError",
    payload: toRpErrorCbor({ code: "not_application_account", message: "not an application account" }),
  });
  try {
    await assert.rejects(
      signRequest(rpTransport(fake.port)),
      (error: unknown) => error instanceof RpErrorRefusal && error.value.code === "not_application_account",
    );
  } finally {
    await fake.close();
  }
});

test("an unknown reply arm is refused", async () => {
  const fake = await server({ variant: "Unexpected", payload: toRpSignResponseCbor({ signedRequest: "from-rp" }) });
  try {
    await assert.rejects(signRequest(rpTransport(fake.port)), /invalid RPC reply variant/);
  } finally {
    await fake.close();
  }
});

test("request timeout covers a stalled TLS handshake", async () => {
  const sockets = new Set<net.Socket>();
  const listener = net.createServer((socket) => {
    sockets.add(socket);
    socket.once("close", () => sockets.delete(socket));
  });
  await new Promise<void>((resolve) => listener.listen(0, "127.0.0.1", resolve));
  const address = listener.address();
  assert.ok(address && typeof address === "object");
  try {
    const transport = new PinnedRpcTransport({
      tcpAddress: `ignored.example:${address.port}`,
      fingerprints: [DOMAIN_FINGERPRINT],
      apiKey: "application-api-key",
      socketTransport: new LoopbackTransport(address.port),
      requestTimeoutMs: 50,
    });
    await assert.rejects(
      new RpAsyncClient(transport).signRequest({ callbackUrl: "https://app.example/callback", nonce: "nonce" }),
      (error: unknown) => error instanceof RpcTimeoutError,
    );
  } finally {
    for (const socket of sockets) socket.destroy();
    await new Promise<void>((resolve, reject) => listener.close((error) => error ? reject(error) : resolve()));
  }
});

async function stalledResponseServer(): Promise<{ port: number; close: () => Promise<void> }> {
  const sockets = new Set<tls.TLSSocket>();
  const listener = tls.createServer({ key: TEST_KEY, cert: TEST_CERTIFICATE }, (socket) => {
    sockets.add(socket);
    socket.once("close", () => sockets.delete(socket));
    socket.on("data", () => undefined);
  });
  listener.on("tlsClientError", () => undefined);
  await new Promise<void>((resolve) => listener.listen(0, "127.0.0.1", resolve));
  const address = listener.address();
  assert.ok(address && typeof address === "object");
  return {
    port: address.port,
    close: () => {
      for (const socket of sockets) socket.destroy();
      return new Promise<void>((resolve, reject) => listener.close((error) => error ? reject(error) : resolve()));
    },
  };
}

test("request timeout covers a stalled response", async () => {
  const fake = await stalledResponseServer();
  try {
    const transport = new PinnedRpcTransport({
      tcpAddress: `ignored.example:${fake.port}`,
      fingerprints: [DOMAIN_FINGERPRINT],
      apiKey: "application-api-key",
      socketTransport: new LoopbackTransport(fake.port),
      requestTimeoutMs: 50,
    });
    await assert.rejects(
      new RpAsyncClient(transport).signRequest({ callbackUrl: "https://app.example/callback", nonce: "nonce" }),
      (error: unknown) => error instanceof RpcTimeoutError,
    );
  } finally {
    await fake.close();
  }
});

test("an abort signal cancels a live RPC", async () => {
  const fake = await stalledResponseServer();
  try {
    const transport = new PinnedRpcTransport({
      tcpAddress: `ignored.example:${fake.port}`,
      fingerprints: [DOMAIN_FINGERPRINT],
      apiKey: "application-api-key",
      socketTransport: new LoopbackTransport(fake.port),
    });
    const controller = new AbortController();
    const reason = new Error("application request ended");
    const request = transport.callWithOptions(
      "Rp",
      "sign-request",
      new Uint8Array(),
      { signal: controller.signal },
    );
    setTimeout(() => controller.abort(reason), 25);
    await assert.rejects(request, (error: unknown) => error === reason);
  } finally {
    await fake.close();
  }
});

test("revocation lookup starts at the oldest presented key", async () => {
  const publicKey = mlDsa65PublicKeyFromSeed(DOMAIN_SEED);
  let requestedSince: Date | undefined;
  const fake = await bindingServer((request) => {
    if (request.op === "get-domain-keys") {
      return RpcResponse.ok("", toGetDomainKeysResponseCbor({
        domain: "old.example",
        keys: [{
          keyId: "old-key",
          publicKey,
          fingerprint: DOMAIN_FINGERPRINT,
          algorithm: "ml_dsa_65",
          keyUsage: "sign",
          createdAt: new Date("1999-03-04T05:06:07.000Z"),
          expiresAt: new Date("2099-01-01T00:00:00.000Z"),
        }],
      }));
    }
    assert.equal(request.op, "get-revocations");
    requestedSince = fromGetRevocationsRequestCbor(request.payload).since;
    return RpcResponse.ok("", toGetRevocationsResponseCbor({ revocations: [] }));
  });
  const dns: DnsResolver = {
    async txtLookup(name: string): Promise<string[]> {
      if (name === "_linkkeys.old.example") return [`v=lk1 fp=${DOMAIN_FINGERPRINT}`];
      return ["v=lk1 tcp=old.example:4987"];
    },
  };
  try {
    const keys = await fetchDomainKeys(new LoopbackTransport(fake.port), dns, "old.example");
    assert.equal(keys.length, 1);
    assert.deepEqual(requestedSince, new Date("1999-03-04T05:06:07.000Z"));
    assert.deepEqual(fake.requests.map((r) => `${r.service}/${r.op}`), ["DomainKeys/get-domain-keys", "DomainKeys/get-revocations"]);
  } finally {
    await fake.close();
  }
});
