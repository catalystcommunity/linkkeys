// Consumer of `sdks/local-rp/conformance/channel_binding.json`: the TCP
// channel binding is the same for every LinkKeys client, so this SDK replays
// the same vectors as the local-RP SDK.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import test from "node:test";

import * as generated from "../generated/codec.gen.ts";
import * as channelBinding from "../src/channelBinding.ts";
import * as crypto from "../src/crypto.ts";

// eslint-disable-next-line @typescript-eslint/no-explicit-any
function load(name: string): any {
  return JSON.parse(readFileSync(resolve(process.cwd(), "../../local-rp/conformance", name), "utf8"));
}

function hex(value: string): Uint8Array {
  return new Uint8Array(Buffer.from(value, "hex"));
}

test("channel_binding: constants, payload bytes, and the server proof", () => {
  const d = load("channel_binding.json");
  assert.equal(d.tag, channelBinding.CHANNEL_BINDING_TAG);
  assert.equal(Buffer.from(d.exporter_label).toString("utf8"), channelBinding.EXPORTER_LABEL);
  assert.equal(d.exporter_len, channelBinding.EXPORTER_LEN);
  assert.equal(d.exporter_context, null);
  assert.deepEqual(d.roles, { server: 1, client: 2 });

  // An anonymous client sends an empty ChannelBindRequest.
  assert.deepEqual(Buffer.from(generated.toChannelBindRequestCbor({})), Buffer.from(hex(d.bind_request_cbor_hex)));

  const exporter = hex(d.exporter_hex);
  assert.deepEqual(
    Buffer.from(channelBinding.bindingPayload(d.domain, "server", exporter)),
    Buffer.from(hex(d.server_payload_hex)),
  );
  assert.deepEqual(
    Buffer.from(channelBinding.bindingPayload(d.domain, "client", exporter)),
    Buffer.from(hex(d.client_payload_hex)),
  );

  const response = generated.fromChannelBindResponseCbor(hex(d.bind_response_cbor_hex));
  assert.deepEqual(Buffer.from(generated.toChannelBindResponseCbor(response)), Buffer.from(hex(d.bind_response_cbor_hex)));
  assert.equal(response.serverProof.role, "server");
  assert.equal(response.serverProof.domain, d.domain);
  assert.equal(response.serverProof.algorithm, "ml_dsa_65");
  assert.deepEqual(Buffer.from(response.serverProof.publicKey), Buffer.from(hex(d.server_public_key_hex)));
  assert.deepEqual(Buffer.from(response.serverProof.signature), Buffer.from(hex(d.server_signature_hex)));
  assert.equal(crypto.fingerprint(response.serverProof.publicKey), d.server_fingerprint);
  assert.equal(response.clientDomain, undefined);

  assert.equal(channelBinding.verifyServerBinding(response, exporter, [d.server_fingerprint]), d.domain);
  assert.equal(channelBinding.verifyServerBinding(response, exporter, [d.server_fingerprint.toUpperCase()]), d.domain);
});

test("channel_binding: negative cases are refused", () => {
  const d = load("channel_binding.json");
  const exporter = hex(d.exporter_hex);
  const response = generated.fromChannelBindResponseCbor(hex(d.bind_response_cbor_hex));
  const refused = (code: channelBinding.ChannelBindingErrorCode) => (e: unknown) =>
    e instanceof channelBinding.ChannelBindingError && e.code === code;

  // A relayed session: the proof signs another exporter value.
  assert.throws(
    () => channelBinding.verifyServerBinding(response, hex(d.negative.other_exporter_hex), [d.server_fingerprint]),
    refused("bad-signature"),
  );
  // The signature does not verify over the client payload.
  assert.equal(
    crypto.verifyMlDsa65(hex(d.client_payload_hex), response.serverProof.signature, response.serverProof.publicKey),
    false,
  );
  // A proof that claims the client role.
  assert.throws(
    () =>
      channelBinding.verifyServerBinding(
        { ...response, serverProof: { ...response.serverProof, role: "client" } },
        exporter,
        [d.server_fingerprint],
      ),
    refused("wrong-role"),
  );
  // The key is not in the DNS fp= set.
  assert.throws(
    () => channelBinding.verifyServerBinding(response, exporter, ["00".repeat(32)]),
    refused("key-not-pinned"),
  );
  // A KEM algorithm cannot sign.
  assert.throws(
    () =>
      channelBinding.verifyServerBinding(
        { ...response, serverProof: { ...response.serverProof, algorithm: "x_wing" } },
        exporter,
        [d.server_fingerprint],
      ),
    refused("unsupported-algorithm"),
  );
  // An anonymous client must not get a confirmed client domain.
  assert.throws(
    () => channelBinding.verifyServerBinding({ ...response, clientDomain: "other.example" }, exporter, [d.server_fingerprint]),
    refused("unexpected-client-domain"),
  );
});
