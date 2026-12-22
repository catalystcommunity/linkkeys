// CSIL-RPC over the injected [Transport]: TLS 1.3, then a channel binding
// to a domain's DNS `fp=` records (`channel_binding.dart`) -- this SDK's only
// network surface, per the design doc's "Required Network Access": domain
// public keys, revocations, and claim-ticket redemption.
library;

import 'dart:typed_data';

import '../dns/dns.dart' as dnsproto;
import '../dns/dns_resolver.dart';
import '../errors.dart';
import '../revocation.dart' as revocation;
import '../rfc3339.dart';
import '../wire/codec.dart';
import '../wire/types.dart';
import 'rpc_envelope.dart';
import 'stream_framing.dart';
import '../ossl/native.dart' show OpenSslUnavailable;
import '../ossl/ossl_tls.dart';
import 'channel_binding.dart' as binding;
import 'transport.dart';

/// A discovered endpoint for a domain: its pinned trust-anchor fingerprints
/// and its CSIL-RPC TCP address.
class DomainEndpoint {
  final List<String> fingerprints;
  final String tcpAddr;
  const DomainEndpoint(this.fingerprints, this.tcpAddr);
}

/// Look up a domain's trust anchor + TCP endpoint over DNS TXT. Fails
/// closed: a missing/unparseable record, or a `_linkkeys` record with no
/// `fp=` entries, or a `_linkkeys_apis` record with no `tcp=` entry, is an
/// error.
Future<DomainEndpoint> discoverDomainEndpoint(
  DnsResolver dns,
  String domain,
) async {
  final anchorName = dnsproto.linkkeysDnsName(domain);
  final anchorTxts = await dns.txtLookup(anchorName);
  List<String>? fingerprints;
  for (final txt in anchorTxts) {
    try {
      final rec = dnsproto.parseLinkKeysTxt(txt);
      if (rec.fingerprints.isNotEmpty) {
        fingerprints = rec.fingerprints;
        break;
      }
    } on DnsParseError {
      // try the next TXT record
    }
  }
  if (fingerprints == null) {
    throw SdkException(
      SdkExceptionKind.dns,
      'no usable $anchorName TXT record with fp= entries',
    );
  }

  final apisName = dnsproto.linkkeysApisDnsName(domain);
  final apisTxts = await dns.txtLookup(apisName);
  String? tcpAddr;
  for (final txt in apisTxts) {
    try {
      final apis = dnsproto.parseLinkKeysApisTxt(txt);
      if (apis.tcp != null) {
        tcpAddr = apis.tcp;
        break;
      }
    } on DnsParseError {
      // try the next TXT record
    }
  }
  if (tcpAddr == null) {
    throw SdkException(
      SdkExceptionKind.dns,
      'no usable $apisName TXT record with tcp= entry',
    );
  }

  return DomainEndpoint(fingerprints, tcpAddr);
}

String _extractHostname(String hostPort) {
  if (hostPort.startsWith('[')) {
    final end = hostPort.indexOf(']');
    if (end != -1) return hostPort.substring(1, end);
  }
  final idx = hostPort.lastIndexOf(':');
  return idx == -1 ? hostPort : hostPort.substring(0, idx);
}

/// The reply to [BoundConnection.send]: the response envelope fields.
class RpcReply {
  /// The transport status. `0` is success.
  final int status;

  /// The name of the reply type, for an operation with more than one reply
  /// arm (for example `RpSignResponse` or `RpError`).
  final String? variant;

  /// The error text of a non-zero [status].
  final String? error;

  /// The CBOR payload.
  final Uint8List payload;

  const RpcReply(this.status, this.variant, this.error, this.payload);
}

/// One TLS connection to a domain whose server proved its domain over the
/// channel binding. Requests go out only on a [BoundConnection].
class BoundConnection {
  final OsslTlsConnection _tls;
  final FrameReader _reader;

  /// The domain that the server proved.
  final String serverDomain;

  BoundConnection._(this._tls, this._reader, this.serverDomain);

  /// The TLS key exchange group of the session (e.g. `X25519MLKEM768`).
  String? get negotiatedGroup => _tls.negotiatedGroup;

  /// Dial [endpoint], do the TLS 1.3 handshake, and bind the session: the
  /// first frame is `Handshake/bind`, and the server proof must verify
  /// against [DomainEndpoint.fingerprints] over this session's exporter.
  /// On any failure the connection is closed and no request is sent.
  static Future<BoundConnection> open(
    Transport transport,
    DomainEndpoint endpoint,
  ) async {
    if (endpoint.fingerprints.isEmpty) {
      throw SdkException(
        SdkExceptionKind.channelBinding,
        'no pinned fingerprints for the server',
      );
    }
    final raw = await transport.dial(endpoint.tcpAddr);
    final OsslTlsConnection tls;
    try {
      tls = await OsslTlsConnection.connect(
        raw,
        serverName: _extractHostname(endpoint.tcpAddr),
      );
    } on TlsFailure catch (e) {
      throw SdkException(SdkExceptionKind.tls, e.message, cause: e);
    } on OpenSslUnavailable catch (e) {
      raw.destroy();
      throw SdkException(SdkExceptionKind.tls, e.message, cause: e);
    }
    try {
      final exporter = tls.exportKeyingMaterial(
        binding.exporterLabel,
        binding.exporterLen,
      );
      final reader = FrameReader(tls.stream);
      final reply = await _exchange(
        tls,
        reader,
        RpcRequest(
          service: binding.bindService,
          op: binding.bindOp,
          payload: Codec.encodeChannelBindRequest(const ChannelBindRequest()),
        ),
      );
      final ChannelBindResponse response;
      try {
        response = Codec.decodeChannelBindResponse(reply);
      } catch (e) {
        throw SdkException(
          SdkExceptionKind.protocol,
          'decode bind response: $e',
          cause: e,
        );
      }
      final domain = await binding.verifyChannelBindingProof(
        response.serverProof,
        ChannelBindingRole.server,
        exporter,
        endpoint.fingerprints,
      );
      if (response.clientDomain != null) {
        throw SdkException(
          SdkExceptionKind.channelBinding,
          'the server confirmed a client domain that this client did not prove',
        );
      }
      return BoundConnection._(tls, reader, domain);
    } catch (e) {
      await tls.close();
      if (e is SdkException) rethrow;
      if (e is TlsFailure) {
        throw SdkException(SdkExceptionKind.tls, e.message, cause: e);
      }
      throw SdkException(SdkExceptionKind.transport, '$e', cause: e);
    }
  }

  /// Send one request and return its success payload. A non-zero status is
  /// an [SdkException] of kind [SdkExceptionKind.server].
  Future<Uint8List> call(String service, String op, Uint8List payload) async {
    try {
      return await _exchange(
        _tls,
        _reader,
        RpcRequest(service: service, op: op, payload: payload),
      );
    } on TlsFailure catch (e) {
      throw SdkException(SdkExceptionKind.tls, e.message, cause: e);
    }
  }

  /// Send one request and return the full reply, also for a non-zero
  /// status. [auth] goes in the envelope `auth` field (for example a raw
  /// API key for the `Rp` service of the app's own RP server). Use this for
  /// an operation with more than one reply arm: examine [RpcReply.variant].
  Future<RpcReply> send(
    String service,
    String op,
    Uint8List payload, {
    String? auth,
  }) async {
    try {
      await _tls.write(
        encodeFrame(
          RpcRequest(
            service: service,
            op: op,
            payload: payload,
            auth: auth,
          ).encode(),
        ),
      );
      final r = RpcResponse.decode(await _reader.readFrame());
      return RpcReply(r.status, r.variant, r.error, r.payload);
    } on TlsFailure catch (e) {
      throw SdkException(SdkExceptionKind.tls, e.message, cause: e);
    }
  }

  Future<void> close() => _tls.close();
}

Future<Uint8List> _exchange(
  OsslTlsConnection tls,
  FrameReader reader,
  RpcRequest request,
) async {
  await tls.write(encodeFrame(request.encode()));
  final resp = RpcResponse.decode(await reader.readFrame());
  if (!resp.isOk) {
    throw SdkException.server(resp.status, resp.error ?? 'unknown error');
  }
  return resp.payload;
}

/// Send one CSIL-RPC request over a fresh, channel-bound TLS connection to
/// [endpoint] and return the decoded success payload.
Future<Uint8List> call(
  Transport transport,
  DomainEndpoint endpoint,
  String service,
  String op,
  Uint8List payload,
) async {
  final conn = await BoundConnection.open(transport, endpoint);
  try {
    return await conn.call(service, op, payload);
  } on SdkException {
    rethrow;
  } on TlsFailure catch (e) {
    throw SdkException(SdkExceptionKind.tls, e.message, cause: e);
  } catch (e) {
    throw SdkException(SdkExceptionKind.transport, '$e', cause: e);
  } finally {
    await conn.close();
  }
}

/// Fetch [domain]'s currently-trusted public keys:
/// `DomainKeys/get-domain-keys` over TCP CSIL-RPC, pinned to the domain's
/// DNS `fp=` set, with signing keys pinned directly and encryption keys
/// trusted only via a pinned signing key's vouch. Always also fetches
/// `DomainKeys/get-revocations` for the same domain -- regardless of what
/// the `get-domain-keys` response's `recentRevocationsAvailable` flag says
/// -- and drops any key a quorum-verified sibling revocation certificate
/// targets. `recentRevocationsAvailable` is an optional performance hint a
/// well-behaved IDP may use to signal "you don't even need to ask"; a
/// compromised/malicious or merely buggy IDP could otherwise use its
/// absence to suppress this SDK from ever learning about a revocation,
/// which is exactly the scenario revocation exists to guard against -- so
/// this SDK never uses it to skip the check. A `get-revocations` RPC error
/// (connection failure or response decode failure) is FATAL: this SDK must
/// fail closed rather than silently proceed with a possibly-stale key set
/// an attacker could have engineered by making the endpoint fail. An empty
/// revocation list is normal success (nothing to apply). An empty trusted
/// result (before or after applying revocations) is a fail-closed
/// [SdkException].
Future<List<DomainPublicKey>> fetchDomainKeys(
  Transport transport,
  DnsResolver dns,
  String domain,
) async {
  final endpoint = await discoverDomainEndpoint(dns, domain);

  final payload = Codec.encodeEmptyRequest(const EmptyRequest());
  // Keys and revocations go over ONE bound connection.
  final conn = await BoundConnection.open(transport, endpoint);
  final Uint8List respBytes;
  final Uint8List revRespBytes;
  try {
    respBytes = await conn.call('DomainKeys', 'get-domain-keys', payload);
    final since = Rfc3339.wholeSeconds(
      DateTime.now().toUtc().subtract(const Duration(days: 30)),
    );
    revRespBytes = await conn.call(
      'DomainKeys',
      'get-revocations',
      Codec.encodeGetRevocationsRequest(GetRevocationsRequest(since: since)),
    );
  } finally {
    await conn.close();
  }
  final resp = Codec.decodeGetDomainKeysResponse(respBytes);

  var trusted = await dnsproto.trustKeys(resp.keys, endpoint.fingerprints);
  if (trusted.isEmpty) {
    throw SdkException(SdkExceptionKind.noTrustedDomainKeys, domain);
  }

  // Always fetch revocations -- never gated on `recentRevocationsAvailable`
  // (see this function's doc comment). A failure here propagates, i.e. is
  // FATAL: it must never be swallowed to "just proceed unfiltered".
  final revResp = Codec.decodeGetRevocationsResponse(revRespBytes);
  for (final cert in revResp.revocations) {
    try {
      await revocation.verifyRevocationCertificate(cert, trusted, domain);
      trusted = trusted.where((k) => k.keyId != cert.targetKeyId).toList();
    } catch (_) {
      // certificate didn't meet quorum; key stays trusted
    }
  }

  if (trusted.isEmpty) {
    throw SdkException(SdkExceptionKind.noTrustedDomainKeys, domain);
  }
  return trusted;
}

/// Redeem a claim ticket with [domain]'s IDP:
/// `LocalRp/redeem-claim-ticket` over TCP CSIL-RPC, pinned via the domain's
/// DNS `fp=` set. Unauthenticated at the transport layer (no client cert)
/// -- the redemption request itself is signed with the local RP's signing
/// key, which is the possession proof the server checks.
Future<LocalRpTicketRedemptionResponse> redeemClaimTicket(
  Transport transport,
  DnsResolver dns,
  String domain,
  SignedLocalRpTicketRedemptionRequest signedRequest,
) async {
  final endpoint = await discoverDomainEndpoint(dns, domain);
  final payload = Codec.encodeSignedLocalRpTicketRedemptionRequest(
    signedRequest,
  );
  final respBytes = await call(
    transport,
    endpoint,
    'LocalRp',
    'redeem-claim-ticket',
    payload,
  );
  return Codec.decodeLocalRpTicketRedemptionResponse(respBytes);
}
