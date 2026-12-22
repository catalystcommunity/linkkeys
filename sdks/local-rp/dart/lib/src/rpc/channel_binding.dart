// TCP channel binding (spec `trust-and-anchors.md` §5;
// `crates/liblinkkeys/src/channel_binding.rs`,
// `crates/linkkeys-rpc-client/src/binding.rs`).
//
// The TCP TLS certificate is a throwaway: it carries no trust, and no party
// pins it. After the handshake the server proves its domain: it signs the
// TLS 1.3 exporter value of this session with one of the domain's
// DNS-pinned signing keys. A man in the middle has two sessions with two
// different exporter values, so it cannot relay a proof.
//
// The client (this SDK) speaks for no domain. Its first frame is
// `Handshake/bind` with an empty `ChannelBindRequest`. It verifies the
// server proof before it sends any other request; on any failure it closes
// the connection and sends nothing.
library;

import 'dart:typed_data';

import '../crypto/crypto.dart';
import '../errors.dart';
import '../wire/cbor.dart';
import '../wire/types.dart';

/// Domain-separation tag of a channel binding signature.
const String channelBindingTag = 'linkkeys-tls-binding-v1alpha';

/// TLS exporter label (RFC 8446 §7.5). There is no context.
const String exporterLabel = 'EXPORTER-linkkeys-binding';

/// Bytes of exporter output that a proof covers.
const int exporterLen = 32;

/// Service and operation of the bind frame.
const String bindService = 'Handshake';
const String bindOp = 'bind';

/// The bytes a binding signature covers: deterministic CBOR
/// `[tag, domain, role number, bstr(exporter)]`.
Uint8List bindingPayload(
  String domain,
  ChannelBindingRole role,
  List<int> exporter,
) {
  if (exporter.length != exporterLen) {
    throw ArgumentError('exporter must be $exporterLen bytes');
  }
  return Cbor.encode(
    Cbor.tuple([
      Cbor.vtext(channelBindingTag),
      Cbor.vtext(domain),
      Cbor.vint(role.number),
      Cbor.vbytes(exporter),
    ]),
  );
}

SdkException _refused(String why) =>
    SdkException(SdkExceptionKind.channelBinding, 'server proof refused: $why');

/// Verify [proof] for [expectedRole] over this session's [exporter].
/// [pinnedFingerprints] is the DNS `fp=` set of the domain the caller
/// wants to reach. The fingerprint is RECOMPUTED from `proof.publicKey`.
/// Returns the proved domain. Throws [SdkException] with kind
/// [SdkExceptionKind.channelBinding] on any failure.
Future<String> verifyChannelBindingProof(
  ChannelBindingProof proof,
  ChannelBindingRole expectedRole,
  List<int> exporter,
  List<String> pinnedFingerprints, {
  String? expectedDomain,
}) async {
  if (proof.role != expectedRole) throw _refused('wrong role');
  if (expectedDomain != null &&
      proof.domain.toLowerCase() != expectedDomain.toLowerCase()) {
    throw _refused('wrong domain');
  }
  final fp = await Crypto.fingerprint(proof.publicKey);
  if (!pinnedFingerprints.any((p) => p.toLowerCase() == fp)) {
    throw _refused('key is not in the DNS fp= set');
  }
  final bool ok;
  try {
    ok = await Crypto.verifyWithAlgorithm(
      proof.algorithm,
      bindingPayload(proof.domain, proof.role, exporter),
      proof.signature,
      proof.publicKey,
    );
  } on UnsupportedAlgorithmException catch (e) {
    throw _refused('algorithm ${e.algorithm}');
  }
  if (!ok) throw _refused('signature does not verify');
  return proof.domain;
}
