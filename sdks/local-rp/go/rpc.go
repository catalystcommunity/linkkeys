package localrp

import (
	"context"
	"crypto/tls"
	"fmt"
	"strings"
	"time"

	rpctransport "github.com/catalystcommunity/csilgen/transports/go"
	api "github.com/catalystcommunity/linkkeys/sdks/local-rp/go/generated"
)

// CSIL-RPC over the injected Transport, bound to a domain's DNS `fp=`
// records — this SDK's only network surface, per the design doc's "Required
// Network Access": domain public keys, revocations, and claim-ticket
// redemption, all TCP CSIL-RPC calls on which the server proves its domain
// the same way it does on the S2S path (channel binding over the TLS 1.3
// exporter, docs/post-quantum-migration.md §2.1).
//
// This deliberately does NOT use the csilgen-generated `go-client` typed
// client for this CSIL file: when written, that generator emitted
// Transport.Call invocations with a lowercased/re-cased name pair rather
// than the verbatim CSIL names the linkkeys TCP dispatch matches on
// ("DomainKeys"/"get-domain-keys" — see crates/linkkeys/src/tcp/mod.rs).
// That csilgen defect has since been fixed upstream; adopting go-client is
// now possible but optional. This package builds the CSIL-RPC request
// directly against
// github.com/catalystcommunity/csilgen/transports/go's RpcRequest/
// RpcResponse/StreamCarrier (the same pattern the Rust reference SDK uses in
// sdks/local-rp/rust/src/rpc.rs, which reimplements the frame send/receive
// directly rather than going through a generated/shared client for a
// different reason — permissive address policy — but ends up in the same
// place: hand-written request construction with literal, correct
// service/op strings, using only the generated types + codec).

// maxFrameSize mirrors the Rust SDK's own cap (rpc.rs's MAX_FRAME_SIZE), so
// a malicious/compromised peer cannot drive this client to an unbounded
// allocation via a forged length prefix.
const maxFrameSize = 1024 * 1024

// DomainEndpoint is a discovered endpoint for a domain: its pinned
// trust-anchor fingerprints (`_linkkeys`) and its CSIL-RPC TCP address
// (`_linkkeys_apis` `tcp=`).
type DomainEndpoint struct {
	Fingerprints []string
	TCPAddr      string
}

// DiscoverDomainEndpoint looks up a domain's trust anchor + TCP endpoint
// over DNS TXT. Fails closed: a missing/unparseable record, or a
// `_linkkeys` record with no fp= entries, or a `_linkkeys_apis` record with
// no tcp= entry, is an error — this SDK never proceeds without a
// fingerprint set to pin to.
func DiscoverDomainEndpoint(dns DnsResolver, domain string) (*DomainEndpoint, error) {
	anchorName := LinkKeysDNSName(domain)
	anchorTxts, err := dns.TxtLookup(anchorName)
	if err != nil {
		return nil, err
	}
	var fingerprints []string
	for _, txt := range anchorTxts {
		if rec, err := ParseLinkKeysTXT(txt); err == nil && len(rec.Fingerprints) > 0 {
			fingerprints = rec.Fingerprints
			break
		}
	}
	if len(fingerprints) == 0 {
		return nil, &DNSError{Detail: fmt.Sprintf("no usable %s TXT record with fp= entries", anchorName)}
	}

	apisName := LinkKeysApisDNSName(domain)
	apisTxts, err := dns.TxtLookup(apisName)
	if err != nil {
		return nil, err
	}
	var tcpAddr string
	for _, txt := range apisTxts {
		if apis, err := ParseLinkKeysApisTXT(txt); err == nil && apis.TCP != nil {
			tcpAddr = *apis.TCP
			break
		}
	}
	if tcpAddr == "" {
		return nil, &DNSError{Detail: fmt.Sprintf("no usable %s TXT record with tcp= entry", apisName)}
	}

	return &DomainEndpoint{Fingerprints: fingerprints, TCPAddr: tcpAddr}, nil
}

// extractHostname recovers the bare hostname from a `host:port` (or
// `[ipv6]:port`) string, for use as the TLS ServerName.
func extractHostname(hostPort string) string {
	if strings.HasPrefix(hostPort, "[") {
		if end := strings.Index(hostPort, "]"); end != -1 {
			return hostPort[1:end]
		}
	}
	if idx := strings.LastIndex(hostPort, ":"); idx != -1 {
		return hostPort[:idx]
	}
	return hostPort
}

// Channel binding (docs/post-quantum-migration.md §2.1; the Rust client is
// crates/linkkeys-rpc-client/src/binding.rs, the proof format is
// crates/liblinkkeys/src/channel_binding.rs).
const (
	// ChannelBindingTag is the domain-separation tag of a binding signature.
	ChannelBindingTag = "linkkeys-tls-binding-v1alpha"
	// ExporterLabel is the TLS 1.3 exporter label (RFC 8446 §7.5). The
	// exporter has no context.
	ExporterLabel = "EXPORTER-linkkeys-binding"
	// ExporterLen is the number of exporter bytes a proof covers.
	ExporterLen = 32

	bindService = "Handshake"
	bindOp      = "bind"
)

// BindingPayload is the canonical bytes a channel-binding signature covers:
// the deterministic CBOR array `[tag, domain, role number, bstr(exporter)]`.
func BindingPayload(domain string, role api.ChannelBindingRole, exporter []byte) []byte {
	return cborTuple(cborText(ChannelBindingTag), cborText(domain), cborInt(role.ToNumber()), cborBytesVal(exporter))
}

// MakeChannelBindingProof makes the proof of domain for role over exporter
// with the ML-DSA-65 signing key of seed. This is the server side of the
// binding, exposed as a pure protocol helper (mirroring
// liblinkkeys::channel_binding::make_proof); the SDK itself never calls it in
// production — only test fixtures (fake IDPs) do.
func MakeChannelBindingProof(domain string, role api.ChannelBindingRole, exporter []byte, seed [32]byte) (api.ChannelBindingProof, error) {
	sig, err := signMLDSA65(seed, BindingPayload(domain, role, exporter))
	if err != nil {
		return api.ChannelBindingProof{}, err
	}
	return api.ChannelBindingProof{
		Domain:    domain,
		Role:      role,
		Algorithm: api.KeyAlgorithmMlDsa65,
		PublicKey: mldsa65PublicKey(seed),
		Signature: sig,
	}, nil
}

// VerifyChannelBindingProof verifies a proof for expectedRole over this
// session's exporter: the role, the key's fingerprint (recomputed from the
// public key) in pinnedFingerprints, a signing algorithm, and the signature
// over BindingPayload. Returns the domain the proof names.
func VerifyChannelBindingProof(proof api.ChannelBindingProof, expectedRole api.ChannelBindingRole, exporter []byte, pinnedFingerprints []string) (string, error) {
	if proof.Role != expectedRole {
		return "", &TLSError{Detail: "channel binding proof has the wrong role"}
	}
	fp := Fingerprint(proof.PublicKey)
	pinned := false
	for _, want := range pinnedFingerprints {
		if strings.EqualFold(want, fp) {
			pinned = true
			break
		}
	}
	if !pinned {
		return "", &TLSError{Detail: "channel binding key is not in the domain's DNS fp= set"}
	}
	if err := resolveAndVerify(proof.Algorithm, BindingPayload(proof.Domain, proof.Role, exporter), proof.Signature, proof.PublicKey); err != nil {
		return "", &TLSError{Detail: "channel binding proof refused: " + err.Error()}
	}
	return proof.Domain, nil
}

// tlsClientConfig is the TLS configuration of a TCP CSIL-RPC connection:
// TLS 1.3 only, X25519MLKEM768 first. The certificate is a throwaway
// self-signed certificate, so no certificate check is done here
// (InsecureSkipVerify). The TLS stack still verifies the handshake signature
// (CertificateVerify) with the certificate key. Trust comes from the
// channel binding that follows the handshake.
func tlsClientConfig(hostname string) *tls.Config {
	return &tls.Config{
		ServerName:         hostname,
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
		InsecureSkipVerify: true, // the channel binding replaces certificate checks
	}
}

// BoundConn is a TLS connection whose server proved its domain over the
// channel binding. Requests go out only on a BoundConn.
type BoundConn struct {
	conn    *tls.Conn
	carrier *rpctransport.StreamCarrier
}

// Carrier is the CSIL-RPC frame carrier of the bound connection. Send
// requests on it (for example with an API key in the envelope `auth`
// field); each request gets one reply frame.
func (b *BoundConn) Carrier() *rpctransport.StreamCarrier { return b.carrier }

// Close closes the connection.
func (b *BoundConn) Close() error { return b.conn.Close() }

// DialBound opens a TLS 1.3 connection to endpoint with the injected
// Transport, then binds it: it sends `Handshake/bind` with no client proof
// and verifies the server proof against endpoint.Fingerprints. On any
// failure it closes the connection, sends no request, and returns an error
// (a *TLSError for a bad handshake or proof). The SDK's own calls use it;
// other glue (for example a regular-RP app that calls its own RP server) can
// use it too.
func DialBound(tr Transport, endpoint *DomainEndpoint) (*BoundConn, error) {
	if len(endpoint.Fingerprints) == 0 {
		return nil, &TLSError{Detail: "no pinned fingerprints for the server"}
	}
	raw, err := tr.Dial(endpoint.TCPAddr)
	if err != nil {
		return nil, &TransportError{Detail: err.Error()}
	}
	conn := tls.Client(raw, tlsClientConfig(extractHostname(endpoint.TCPAddr)))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, &TLSError{Detail: err.Error()}
	}
	bound, err := bind(conn, endpoint.Fingerprints)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return bound, nil
}

func bind(conn *tls.Conn, fingerprints []string) (*BoundConn, error) {
	state := conn.ConnectionState()
	// No context: RFC 8446 §7.5 treats no context and an empty context the
	// same in TLS 1.3, and Go passes nil as "no context".
	exporter, err := state.ExportKeyingMaterial(ExporterLabel, nil, ExporterLen)
	if err != nil {
		return nil, &TLSError{Detail: "TLS exporter: " + err.Error()}
	}

	carrier, err := rpctransport.NewStreamCarrierWithMaxFrame(conn, maxFrameSize)
	if err != nil {
		return nil, &ProtocolError{Detail: fmt.Sprintf("max frame: %v", err)}
	}
	payload, err := api.EncodeChannelBindRequest(api.ChannelBindRequest{ClientProof: nil})
	if err != nil {
		return nil, encodeFailed("ChannelBindRequest", err)
	}
	reply, err := exchange(carrier, bindService, bindOp, payload)
	if err != nil {
		return nil, err
	}
	response, err := api.DecodeChannelBindResponse(reply)
	if err != nil {
		return nil, &ProtocolError{Detail: "decode bind response: " + err.Error()}
	}
	if _, err := VerifyChannelBindingProof(response.ServerProof, api.ChannelBindingRoleServer, exporter, fingerprints); err != nil {
		return nil, err
	}
	if response.ClientDomain != nil {
		return nil, &TLSError{Detail: fmt.Sprintf("the server confirmed client domain %s that this client did not prove", *response.ClientDomain)}
	}
	return &BoundConn{conn: conn, carrier: carrier}, nil
}

// exchange sends one request frame and reads one reply. A non-Ok status
// becomes *ServerError.
func exchange(carrier *rpctransport.StreamCarrier, service, op string, payload []byte) ([]byte, error) {
	req := rpctransport.NewRpcRequest(service, op, payload)
	encoded, err := req.Encode()
	if err != nil {
		return nil, &ProtocolError{Detail: fmt.Sprintf("encode request: %v", err)}
	}
	if err := carrier.SendFrame(encoded); err != nil {
		return nil, &TransportError{Detail: err.Error()}
	}

	respBytes, err := carrier.RecvFrame()
	if err != nil {
		return nil, &TransportError{Detail: err.Error()}
	}
	if respBytes == nil {
		return nil, &TransportError{Detail: "connection closed before response"}
	}

	resp, err := rpctransport.DecodeRpcResponse(respBytes)
	if err != nil {
		return nil, &ProtocolError{Detail: fmt.Sprintf("decode response: %v", err)}
	}

	if !resp.Status.IsOk() {
		msg := ""
		if resp.Error != nil {
			msg = *resp.Error
		}
		return nil, &ServerError{Status: resp.Status.Code(), Message: msg}
	}
	return resp.Payload, nil
}

// call sends one CSIL-RPC request over a fresh, channel-bound TLS connection
// to endpoint and returns the decoded success payload. The server must first
// prove its domain with a key in endpoint.Fingerprints; no request is sent
// otherwise. A non-Ok status becomes *ServerError.
func call(tr Transport, endpoint *DomainEndpoint, service, op string, payload []byte) ([]byte, error) {
	bound, err := DialBound(tr, endpoint)
	if err != nil {
		return nil, err
	}
	defer bound.conn.Close()
	return exchange(bound.carrier, service, op, payload)
}

// FetchDomainKeys fetches domain's currently-trusted public keys:
// `DomainKeys/get-domain-keys` over TCP CSIL-RPC, pinned to the domain's DNS
// `fp=` set, with signing keys pinned directly and encryption keys trusted
// only via a pinned signing key's vouch (TrustKeys). ALWAYS also fetches
// `DomainKeys/get-revocations` — regardless of the response's
// recent_revocations_available flag, which is merely a server-side
// optimization hint, never a trust decision this client may rely on (a
// compromised/malicious IDP could otherwise simply omit or clear that flag
// to suppress delivery of a revocation targeting one of its own keys) — and
// drops any key a quorum-verified sibling revocation certificate targets. A
// get-revocations fetch or decode failure is FATAL (fails the whole call,
// fail closed): revocation delivery is exactly the mechanism that lets a
// verifier learn a key it would otherwise trust has been compromised, so
// silently proceeding without it on error would defeat revocation
// entirely — an empty *list* is a legitimate, successful "nothing revoked"
// answer, but a failure to even ask is not. An empty final trusted result is
// *NoTrustedDomainKeysError — fail closed, matching the server's own
// posture.
func FetchDomainKeys(tr Transport, dns DnsResolver, domain string) ([]api.DomainPublicKey, error) {
	endpoint, err := DiscoverDomainEndpoint(dns, domain)
	if err != nil {
		return nil, err
	}

	payload, err := api.EncodeEmptyRequest(api.EmptyRequest{})
	if err != nil {
		return nil, encodeFailed("EmptyRequest", err)
	}
	respBytes, err := call(tr, endpoint, "DomainKeys", "get-domain-keys", payload)
	if err != nil {
		return nil, err
	}
	resp, err := api.DecodeGetDomainKeysResponse(respBytes)
	if err != nil {
		return nil, &DecodeError{Detail: "get-domain-keys response: " + err.Error()}
	}

	trusted := TrustKeys(resp.Keys, endpoint.Fingerprints)
	if len(trusted) == 0 {
		return nil, &NoTrustedDomainKeysError{Domain: domain}
	}

	since := time.Now().Add(-30 * 24 * time.Hour).UTC()
	revReqPayload, err := api.EncodeGetRevocationsRequest(api.GetRevocationsRequest{Since: &since})
	if err != nil {
		return nil, encodeFailed("GetRevocationsRequest", err)
	}
	revRespBytes, err := call(tr, endpoint, "DomainKeys", "get-revocations", revReqPayload)
	if err != nil {
		return nil, err
	}
	revResp, err := api.DecodeGetRevocationsResponse(revRespBytes)
	if err != nil {
		return nil, &DecodeError{Detail: "get-revocations response: " + err.Error()}
	}
	for _, cert := range revResp.Revocations {
		if VerifyRevocationCertificate(cert, trusted, domain) == nil {
			trusted = removeKeyByID(trusted, cert.TargetKeyId)
		}
	}

	if len(trusted) == 0 {
		return nil, &NoTrustedDomainKeysError{Domain: domain}
	}
	return trusted, nil
}

func removeKeyByID(keys []api.DomainPublicKey, keyID string) []api.DomainPublicKey {
	out := make([]api.DomainPublicKey, 0, len(keys))
	for _, k := range keys {
		if k.KeyId != keyID {
			out = append(out, k)
		}
	}
	return out
}

// RedeemClaimTicket redeems a claim ticket with domain's IDP:
// `LocalRp/redeem-claim-ticket` over TCP CSIL-RPC, pinned via the domain's
// DNS `fp=` set. Unauthenticated at the transport layer (no client cert) —
// the redemption request itself is signed with the local RP's signing key,
// which is the possession proof the server checks.
func RedeemClaimTicket(tr Transport, dns DnsResolver, domain string, signedRequest api.SignedLocalRpTicketRedemptionRequest) (*api.LocalRpTicketRedemptionResponse, error) {
	endpoint, err := DiscoverDomainEndpoint(dns, domain)
	if err != nil {
		return nil, err
	}
	payload, err := api.EncodeSignedLocalRpTicketRedemptionRequest(signedRequest)
	if err != nil {
		return nil, encodeFailed("SignedLocalRpTicketRedemptionRequest", err)
	}
	respBytes, err := call(tr, endpoint, "LocalRp", "redeem-claim-ticket", payload)
	if err != nil {
		return nil, err
	}
	resp, err := api.DecodeLocalRpTicketRedemptionResponse(respBytes)
	if err != nil {
		return nil, &DecodeError{Detail: "redeem-claim-ticket response: " + err.Error()}
	}
	return &resp, nil
}
