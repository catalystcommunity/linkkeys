// CSIL-RPC over an injected socket transport, authenticated by the TCP
// channel binding. The application uses this transport for its configured RP
// server. Claim verification also uses it to fetch issuer keys and
// revocations.
//
// Frame format: 4-byte big-endian length prefix + one CSIL-RPC envelope
// (`csil-rpc-transport.md` §2.3). The envelope codec itself is the vendored
// `csilgen-transport` reference library (`src/vendor/csilgen-transport/`).
// This file supplies the TCP socket, TLS, the channel binding, and the
// application API-key field.
//
// ## Why `rejectUnauthorized: false` is safe here
//
// A LinkKeys server presents a throwaway self-signed TLS certificate. The
// certificate carries no trust, so there is no chain or pin to check.
// OpenSSL still verifies the handshake signature (CertificateVerify) with the
// certificate key, so the TLS session is a real, private channel. The trust
// comes from the channel binding (`src/channelBinding.ts`): the first frame
// is `Handshake/bind`, and the server must sign this session's TLS exporter
// value with a domain signing key whose fingerprint is in the configured (or
// DNS `fp=`) set. No other request, and no API key, goes out before that
// proof verifies. On any failure the connection closes and nothing else is
// sent.
//
// TLS 1.3 only. The client offers X25519MLKEM768 first, then X25519.

import net from "node:net";
import tls from "node:tls";
import { DnsLookupError, type DnsResolver } from "./dns.ts";
import { linkkeysApisDnsName, linkkeysDnsName, parseLinkkeysApisTxt, parseLinkkeysTxt } from "./dnsRecords.ts";
import { trustKeys } from "./dnsRecords.ts";
import { verifyRevocationCertificate } from "./revocation.ts";
import { BIND_OP, BIND_SERVICE, EXPORTER_LABEL, EXPORTER_LEN, verifyServerBinding } from "./channelBinding.ts";
import { NodeTransport, type Transport } from "./socket.ts";
import * as generated from "../generated/codec.gen.ts";
import type { DomainPublicKey } from "../generated/types.gen.ts";
import type { AsyncServiceTransport } from "../generated/client.async.gen.ts";
import { RpcRequest, RpcResponse, Status, statusName, statusIsOk } from "./vendor/csilgen-transport/index.ts";

/** Mirrors the server's own cap (`crates/linkkeys-rpc-client`) so a malicious/compromised peer cannot drive this client to an unbounded allocation via a forged length prefix. */
const MAX_FRAME_SIZE = 1024 * 1024;
const DEFAULT_REQUEST_TIMEOUT_MS = 15_000;

export class TlsError extends Error {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = "TlsError";
  }
}

export class ProtocolError extends Error {
  constructor(message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = "ProtocolError";
  }
}

export class RpcTimeoutError extends Error {
  constructor(timeoutMs: number) {
    super(`RPC timed out after ${timeoutMs} ms`);
    this.name = "RpcTimeoutError";
  }
}

export class RpcServerError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(`server RPC error (${statusName(status)}/${status}): ${message}`);
    this.name = "RpcServerError";
    this.status = status;
  }
}

export class NoTrustedDomainKeysError extends Error {
  constructor(domain: string) {
    super(`no trusted public keys could be established for domain: ${domain}`);
    this.name = "NoTrustedDomainKeysError";
  }
}

/** Discovered endpoint for a domain: its pinned trust-anchor fingerprints (`_linkkeys`) and its CSIL-RPC TCP address (`_linkkeys_apis` `tcp=`). */
export interface DomainEndpoint {
  fingerprints: string[];
  tcpAddr: string;
}

/**
 * Look up a domain's trust anchor + TCP endpoint over DNS TXT. Fails closed:
 * a missing/unparseable record, or a `_linkkeys` record with no `fp=`
 * entries, or a `_linkkeys_apis` record with no `tcp=` entry, is an error —
 * this SDK never proceeds without a fingerprint set to pin to.
 */
export async function discoverDomainEndpoint(
  dns: DnsResolver,
  domain: string,
): Promise<DomainEndpoint> {
  const anchorName = linkkeysDnsName(domain);
  const anchorTxts = await dns.txtLookup(anchorName);
  let fingerprints: string[] | undefined;
  for (const txt of anchorTxts) {
    try {
      const record = parseLinkkeysTxt(txt);
      if (record.fingerprints.length > 0) {
        fingerprints = record.fingerprints;
        break;
      }
    } catch {
      // Try the next TXT string; a domain may publish several.
    }
  }
  if (!fingerprints) {
    throw new DnsLookupError(`no usable ${anchorName} TXT record with fp= entries`);
  }

  const apisName = linkkeysApisDnsName(domain);
  const apisTxts = await dns.txtLookup(apisName);
  let tcpAddr: string | undefined;
  for (const txt of apisTxts) {
    try {
      const apis = parseLinkkeysApisTxt(txt);
      if (apis.tcp) {
        tcpAddr = apis.tcp;
        break;
      }
    } catch {
      // Try the next TXT string.
    }
  }
  if (!tcpAddr) {
    throw new DnsLookupError(`no usable ${apisName} TXT record with tcp= entry`);
  }

  return { fingerprints, tcpAddr };
}

function extractHostname(hostPort: string): string {
  const idx = hostPort.lastIndexOf(":");
  return idx < 0 ? hostPort : hostPort.slice(0, idx);
}

/**
 * True for an IPv4 dotted-quad or an IPv6 literal. Node's `tls.connect`
 * rejects `servername` set to an IP address literal (SNI, RFC 6066, is
 * hostname-only), so SNI is omitted when dialing a raw IP address. The
 * hostname is not a trust input: the channel binding is.
 */
function isIpAddressLiteral(host: string): boolean {
  return net.isIP(host) !== 0;
}

/** TLS 1.3 key exchange groups, in preference order. */
const TLS_GROUPS = "X25519MLKEM768:X25519";

/**
 * The TLS 1.3 exporter value of `socket`: label `EXPORTER-linkkeys-binding`,
 * NO context (RFC 8446 §7.5). Node passes no context to OpenSSL when the
 * argument is `undefined`. `@types/node` types the context as required, so
 * the call goes through a narrower signature.
 */
export function bindingExporter(socket: tls.TLSSocket): Uint8Array {
  const exportNoContext = socket.exportKeyingMaterial as unknown as (
    this: tls.TLSSocket,
    length: number,
    label: string,
  ) => Buffer;
  return new Uint8Array(exportNoContext.call(socket, EXPORTER_LEN, EXPORTER_LABEL));
}

/** Dial `endpoint.tcpAddr` via the injected `Transport` and do the TLS 1.3 handshake. */
async function dialTls(
  transport: Transport,
  endpoint: DomainEndpoint,
  signal?: AbortSignal,
): Promise<tls.TLSSocket> {
  const rawSocket: net.Socket = await transport.dial(endpoint.tcpAddr, { signal });
  const hostname = extractHostname(endpoint.tcpAddr);

  return new Promise<tls.TLSSocket>((resolve, reject) => {
    if (signal?.aborted) {
      rawSocket.destroy();
      reject(signal.reason);
      return;
    }
    const tlsSocket = tls.connect({
      socket: rawSocket,
      ...(isIpAddressLiteral(hostname) ? {} : { servername: hostname }),
      minVersion: "TLSv1.3",
      maxVersion: "TLSv1.3",
      ecdhCurve: TLS_GROUPS,
      // The certificate carries no trust; the channel binding does. See this
      // module's docs.
      rejectUnauthorized: false,
    });
    let settled = false;
    const cleanup = () => signal?.removeEventListener("abort", onAbort);
    const fail = (error: unknown) => {
      if (settled) return;
      settled = true;
      cleanup();
      tlsSocket.destroy();
      reject(error);
    };
    const onAbort = () => fail(signal?.reason);
    signal?.addEventListener("abort", onAbort, { once: true });
    tlsSocket.once("secureConnect", () => {
      if (settled) return;
      settled = true;
      cleanup();
      resolve(tlsSocket);
    });
    tlsSocket.once("error", (e) => {
      fail(new TlsError(`TLS handshake failed: ${e.message}`, { cause: e }));
    });
  });
}

/** A TLS connection whose server proved its domain. Requests go out only on a `BoundConnection`. */
interface BoundConnection {
  socket: tls.TLSSocket;
  reader: ChunkReader;
  serverDomain: string;
}

/**
 * TLS 1.3, then `Handshake/bind` as the first frame, then verify the server
 * proof against `endpoint.fingerprints`. On any failure the error
 * propagates and the caller destroys the socket through `onSocket`; no
 * request frame is ever sent on an unbound connection.
 */
async function openBound(
  transport: Transport,
  endpoint: DomainEndpoint,
  signal: AbortSignal | undefined,
  onSocket: (socket: tls.TLSSocket) => void,
): Promise<BoundConnection> {
  if (endpoint.fingerprints.length === 0) {
    throw new TlsError("no pinned fingerprints for the server");
  }
  const socket = await dialTls(transport, endpoint, signal);
  onSocket(socket);
  const exporter = bindingExporter(socket);
  const reader = new ChunkReader(socket);
  const bind = new RpcRequest(BIND_SERVICE, BIND_OP, generated.toChannelBindRequestCbor({}));
  await sendFrame(socket, bind.encode());
  const reply = RpcResponse.decode(await readFrame(reader));
  if (!statusIsOk(reply.status)) {
    throw new RpcServerError(reply.status, reply.error ?? "channel binding refused");
  }
  const response = generated.fromChannelBindResponseCbor(reply.payload);
  const serverDomain = verifyServerBinding(response, exporter, endpoint.fingerprints);
  return { socket, reader, serverDomain };
}

/**
 * Buffers inbound socket data and resolves `readExact` calls for byte-exact
 * frame reads.
 *
 * Node delivers `"data"` events for whatever the peer sends, regardless of
 * how much a caller actually asked for — unlike the Rust reference SDK's
 * blocking `read_exact`, which never pulls more than requested off the
 * socket, so an oversized peer stream simply sits unread in the OS receive
 * buffer. To give this async reader the same "never buffer past the guard"
 * property, `MAX_BUFFERED` caps how much unread data this reader will hold
 * before treating the connection as misbehaving and failing closed — a
 * peer cannot force unbounded user-space buffering just by streaming bytes
 * before ever completing a valid length-prefixed frame.
 */
class ChunkReader {
  private buf = Buffer.alloc(0);
  private readonly waiters: Array<{
    n: number;
    resolve: (b: Buffer) => void;
    reject: (e: unknown) => void;
  }> = [];
  private closedError: unknown = null;

  constructor(socket: tls.TLSSocket) {
    socket.on("data", (chunk: Buffer) => {
      if (this.closedError !== null) return;
      this.buf = Buffer.concat([this.buf, chunk]);
      if (this.buf.length > 4 + MAX_FRAME_SIZE) {
        this.finish(
          new ProtocolError(
            `peer sent more than ${4 + MAX_FRAME_SIZE} bytes without completing a valid frame`,
          ),
        );
        socket.destroy();
        return;
      }
      this.tryResolve();
    });
    const onClose = () =>
      this.finish(new ProtocolError("connection closed before a full frame arrived"));
    socket.on("end", onClose);
    socket.on("close", onClose);
    socket.on("error", (e) => this.finish(e));
  }

  private tryResolve(): void {
    while (this.waiters.length > 0) {
      const w = this.waiters[0]!;
      if (this.buf.length < w.n) break;
      this.waiters.shift();
      w.resolve(Buffer.from(this.buf.subarray(0, w.n)));
      this.buf = this.buf.subarray(w.n);
    }
  }

  private finish(err: unknown): void {
    if (this.closedError === null) this.closedError = err;
    while (this.waiters.length > 0) {
      this.waiters.shift()!.reject(err);
    }
  }

  readExact(n: number): Promise<Buffer> {
    if (this.buf.length >= n) {
      const bytes = Buffer.from(this.buf.subarray(0, n));
      this.buf = this.buf.subarray(n);
      return Promise.resolve(bytes);
    }
    if (this.closedError !== null) {
      return Promise.reject(this.closedError);
    }
    return new Promise((resolve, reject) => {
      this.waiters.push({ n, resolve, reject });
    });
  }
}

function writeAsync(socket: tls.TLSSocket, data: Uint8Array): Promise<void> {
  return new Promise((resolve, reject) => {
    socket.write(data, (err) => (err ? reject(err) : resolve()));
  });
}

async function sendFrame(socket: tls.TLSSocket, data: Uint8Array): Promise<void> {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length, 0);
  await writeAsync(socket, len);
  await writeAsync(socket, data);
}

async function readFrame(reader: ChunkReader): Promise<Uint8Array> {
  const lenBuf = await reader.readExact(4);
  const len = lenBuf.readUInt32BE(0);
  if (len > MAX_FRAME_SIZE) {
    throw new ProtocolError(`peer frame too large (${len} bytes, max ${MAX_FRAME_SIZE})`);
  }
  const body = await reader.readExact(len);
  return new Uint8Array(body);
}

/** Send one CSIL-RPC request over a fresh bound connection and return the decoded success payload. A non-Ok status becomes `RpcServerError`. */
export async function call(
  transport: Transport,
  endpoint: DomainEndpoint,
  service: string,
  op: string,
  payload: Uint8Array,
  auth?: string,
  options: RpcCallOptions = {},
): Promise<Uint8Array> {
  const reply = await callReply(transport, endpoint, service, op, payload, auth, options);
  // A typed reply names its arm in `variant`. A declared error arm (for
  // example `RpError` on `Rp/sign-request`) throws its typed refusal
  // (`RpErrorRefusal`); an unknown arm throws. Other operations return the
  // payload unchanged.
  return generated.resolveRpcReply(service, op, reply.variant, reply.payload);
}

/** A status-0 CSIL-RPC reply: the arm name (absent for a single-arm operation) and its payload. */
export interface RpcReply {
  readonly variant?: string | null;
  readonly payload: Uint8Array;
}

/**
 * Like {@link call}, but returns the reply `variant` with the payload and does
 * not decode the arm. A non-zero transport status still throws
 * {@link RpcServerError}. The generated clients use this through
 * `callReply` to decode operations with declared error arms.
 */
export async function callReply(
  transport: Transport,
  endpoint: DomainEndpoint,
  service: string,
  op: string,
  payload: Uint8Array,
  auth?: string,
  options: RpcCallOptions = {},
): Promise<RpcReply> {
  const timeoutMs = options.timeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;
  if (!Number.isFinite(timeoutMs) || timeoutMs <= 0) {
    throw new TypeError("RPC timeoutMs must be a positive finite number");
  }
  const deadline = new AbortController();
  const onAbort = () => deadline.abort(options.signal?.reason);
  if (options.signal?.aborted) onAbort();
  else options.signal?.addEventListener("abort", onAbort, { once: true });
  const timer = setTimeout(() => deadline.abort(new RpcTimeoutError(timeoutMs)), timeoutMs);

  let socket: tls.TLSSocket | undefined;
  const onCallAbort = () => socket?.destroy(deadline.signal.reason);
  deadline.signal.addEventListener("abort", onCallAbort, { once: true });
  try {
    const bound = await openBound(transport, endpoint, deadline.signal, (s) => (socket = s));
    // The API key goes out only after the server proved its domain.
    const request = new RpcRequest(service, op, payload);
    if (auth !== undefined) request.withAuth(auth);
    await sendFrame(bound.socket, request.encode());

    const respBytes = await readFrame(bound.reader);
    const resp = RpcResponse.decode(respBytes);

    if (!statusIsOk(resp.status)) {
      throw new RpcServerError(resp.status, resp.error ?? "unknown error");
    }
    return { variant: resp.variant, payload: resp.payload };
  } catch (error) {
    if (deadline.signal.aborted) throw deadline.signal.reason;
    throw error;
  } finally {
    deadline.signal.removeEventListener("abort", onCallAbort);
    clearTimeout(timer);
    options.signal?.removeEventListener("abort", onAbort);
    socket?.destroy();
  }
}

export interface RpcCallOptions {
  signal?: AbortSignal;
  timeoutMs?: number;
}

export interface PinnedRpcTransportOptions {
  tcpAddress: string;
  /**
   * SHA-256 hex fingerprints of the RP domain's signing keys (its DNS `fp=`
   * set). The RP server must prove one of these keys in the channel binding.
   */
  fingerprints: readonly string[];
  apiKey: string;
  socketTransport?: Transport;
  /** Maximum time for one complete RPC, including connect, TLS, write, and read. */
  requestTimeoutMs?: number;
}

/** A generated-client transport for one configured LinkKeys RP server, bound to its configured fingerprints. */
export class PinnedRpcTransport implements AsyncServiceTransport {
  private readonly endpoint: DomainEndpoint;
  private readonly apiKey: string;
  private readonly socketTransport: Transport;
  private readonly requestTimeoutMs: number;

  constructor(options: PinnedRpcTransportOptions) {
    if (options.apiKey.length === 0) {
      throw new ProtocolError("the RP API key must not be empty");
    }
    if (options.fingerprints.length === 0 || options.fingerprints.some((fp) => !/^[0-9a-fA-F]{64}$/.test(fp))) {
      throw new ProtocolError("the RP fingerprint set must contain only SHA-256 hex fingerprints");
    }
    this.endpoint = {
      tcpAddr: options.tcpAddress,
      fingerprints: [...options.fingerprints],
    };
    this.apiKey = options.apiKey;
    this.socketTransport = options.socketTransport ?? new NodeTransport();
    this.requestTimeoutMs = options.requestTimeoutMs ?? DEFAULT_REQUEST_TIMEOUT_MS;
  }

  call(service: string, op: string, req: Uint8Array): Promise<Uint8Array> {
    return this.callWithOptions(service, op, req);
  }

  callReply(service: string, op: string, req: Uint8Array): Promise<RpcReply> {
    return this.callReplyWithOptions(service, op, req);
  }

  callReplyWithOptions(
    service: string,
    op: string,
    req: Uint8Array,
    options: RpcCallOptions = {},
  ): Promise<RpcReply> {
    return callReply(this.socketTransport, this.endpoint, service, op, req, this.apiKey, {
      timeoutMs: options.timeoutMs ?? this.requestTimeoutMs,
      signal: options.signal,
    });
  }

  callWithOptions(
    service: string,
    op: string,
    req: Uint8Array,
    options: RpcCallOptions = {},
  ): Promise<Uint8Array> {
    return call(this.socketTransport, this.endpoint, service, op, req, this.apiKey, {
      timeoutMs: options.timeoutMs ?? this.requestTimeoutMs,
      signal: options.signal,
    });
  }
}

/**
 * Fetch `domain`'s currently-trusted public keys:
 * `DomainKeys/get-domain-keys` over TCP CSIL-RPC, bound to the domain's DNS
 * `fp=` set, with signing keys pinned directly and encryption keys trusted
 * only via a pinned signing key's vouch (`trustKeys`). ALWAYS also fetches
 * `DomainKeys/get-revocations` — regardless of the (unauthenticated,
 * server-asserted) `recentRevocationsAvailable` hint, which a
 * compromised/malicious IDP could simply omit to suppress delivery of a
 * revocation this client needs to see — and marks any key that a
 * quorum-verified sibling revocation certificate targets. The verifier can
 * then compare a stored claim's signed attestation time with that instant. A
 * `get-revocations` fetch/decode failure is FATAL (fail closed): this SDK
 * must never proceed on a domain's keys without having successfully asked
 * whether any of them were revoked. An empty revocations list is a normal,
 * successful outcome. An empty trusted-keys result (before or after
 * revocation application) is `NoTrustedDomainKeysError` — also fail closed.
 */
export async function fetchDomainKeys(
  transport: Transport,
  dns: DnsResolver,
  domain: string,
  options: RpcCallOptions = {},
): Promise<DomainPublicKey[]> {
  const endpoint = await discoverDomainEndpoint(dns, domain);

  const payload = generated.toEmptyRequestCbor({});
  const respBytes = await call(transport, endpoint, "DomainKeys", "get-domain-keys", payload, undefined, options);
  const resp = generated.fromGetDomainKeysResponseCbor(respBytes);

  let trusted = trustKeys(resp.keys, endpoint.fingerprints);
  if (trusted.length === 0) {
    throw new NoTrustedDomainKeysError(domain);
  }

  // A relevant revocation cannot predate the key that it revokes. Ask for
  // all revocations since the oldest presented key was created. If a peer
  // supplies an invalid key time, use the Unix epoch and fail toward more
  // revocation data, not less.
  const createdTimes = trusted.map((key) => key.createdAt.getTime());
  const oldestCreatedAt = createdTimes.every(Number.isFinite)
    ? Math.min(...createdTimes)
    : 0;
  const since = new Date(oldestCreatedAt);
  const reqPayload = generated.toGetRevocationsRequestCbor({ since });
  // No try/catch: any failure here (RPC error status, transport/decode
  // failure) propagates as a fatal error out of this function. Revocation
  // delivery is load-bearing for key trust, not best-effort.
  const revRespBytes = await call(
    transport,
    endpoint,
    "DomainKeys",
    "get-revocations",
    reqPayload,
    undefined,
    options,
  );
  const revResp = generated.fromGetRevocationsResponseCbor(revRespBytes);
  for (const cert of revResp.revocations) {
    if (verifyRevocationCertificate(cert, trusted, domain)) {
      trusted = trusted.map((key) => key.keyId === cert.targetKeyId
        ? { ...key, revokedAt: cert.revokedAt }
        : key);
    }
  }

  if (trusted.length === 0) {
    throw new NoTrustedDomainKeysError(domain);
  }
  return trusted;
}

export { Status };
