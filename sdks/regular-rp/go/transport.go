package regularrp

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"time"

	rpctransport "github.com/catalystcommunity/csilgen/transports/go"
	api "github.com/catalystcommunity/linkkeys/sdks/regular-rp/go/generated"
)

// CSIL-RPC over TCP to one configured LinkKeys server, with the server
// authenticated by the TCP channel binding (channelbinding.go) and the
// application API key carried in the RPC envelope's `auth` field — this
// package's only network surface. Mirrors
// crates/linkkeys-rpc-client/src/binding.rs, adapted to satisfy the
// go-client-generated `api.Transport` interface (`Call` and `CallReply`) so
// this package can use api.NewRpClient(transport) directly rather than
// hand-rolling per-op request construction.
//
// Each call opens a new connection:
//
//  1. TCP connect, then a TLS 1.3 handshake. X25519MLKEM768 is offered
//     first, then X25519. The server certificate is a throwaway: this
//     transport accepts any certificate, but crypto/tls still verifies the
//     handshake signature with the certificate key.
//  2. Export 32 bytes of keying material (label
//     ChannelBindingExporterLabel, no context).
//  3. Send Handshake/bind with ChannelBindRequest{client_proof: null} as the
//     first frame, and verify the server proof (VerifyBindingProof) against
//     the configured fingerprint set. A failure closes the connection before
//     any request is sent.
//  4. Send the request on the same stream and read one reply.
//
// This transport talks to ONE pre-configured server: usually the
// application's own RP, per docs/application-keys.md's Operations table
// ("Rp/resolve-application-keys ... The API key of the application"). There
// is no DNS discovery step — the application already knows how to reach its
// own RP and which fingerprints its domain publishes.
// maxFrameSize mirrors the Rust and TypeScript SDKs' own cap, so a
// malicious/compromised peer cannot drive this client to an unbounded
// allocation via a forged length prefix.
const maxFrameSize = 1024 * 1024

const defaultRequestTimeout = 15 * time.Second

// PinnedRpcTransportOptions configures a PinnedRpcTransport for one
// configured server.
type PinnedRpcTransportOptions struct {
	// TCPAddress is the server's CSIL-RPC TCP endpoint ("host:port").
	TCPAddress string
	// Fingerprints is the pinned set of acceptable SHA-256 hex
	// fingerprints of the server domain's signing keys: the `fp=` set of
	// the domain's DNS record. The server must prove one of these keys in
	// the channel binding. The TLS certificate is not pinned.
	Fingerprints []string
	// Domain, when not empty, is the domain the server must name in its
	// binding proof.
	Domain string
	// APIKey is the application's RP API key, carried in the RPC
	// envelope's `auth` field. Leave it empty only for operations that
	// take no API key (for example ApplicationKeys on the home domain,
	// where the signed request is the authentication).
	APIKey string
	// RequestTimeout bounds one complete RPC: TCP connect, TLS
	// negotiation, channel binding, request write, and response read.
	// Defaults to 15s.
	RequestTimeout time.Duration
	// Dial overrides how the raw TCP connection is opened (tests inject
	// a loopback dialer here). Defaults to (&net.Dialer{}).DialContext.
	Dial func(ctx context.Context, network, addr string) (net.Conn, error)
}

// PinnedRpcTransport is a generated-client api.Transport for one configured
// LinkKeys RP server.
type PinnedRpcTransport struct {
	opts PinnedRpcTransportOptions
}

// NewPinnedRpcTransport validates opts and builds a PinnedRpcTransport.
func NewPinnedRpcTransport(opts PinnedRpcTransportOptions) (*PinnedRpcTransport, error) {
	if opts.TCPAddress == "" {
		return nil, &ProtocolError{Detail: "the RP TCP address must not be empty"}
	}
	if len(opts.Fingerprints) == 0 {
		return nil, &ProtocolError{Detail: "the server fingerprint set must not be empty"}
	}
	if opts.RequestTimeout <= 0 {
		opts.RequestTimeout = defaultRequestTimeout
	}
	if opts.Dial == nil {
		var d net.Dialer
		opts.Dial = d.DialContext
	}
	return &PinnedRpcTransport{opts: opts}, nil
}

var _ api.Transport = (*PinnedRpcTransport)(nil)

// Call implements api.Transport: one CSIL-RPC request over a fresh
// channel-bound connection. A non-Ok status becomes *ServerError.
func (t *PinnedRpcTransport) Call(ctx context.Context, service, op string, payload []byte) ([]byte, error) {
	resp, err := t.roundTrip(ctx, service, op, payload)
	if err != nil {
		return nil, err
	}
	return resp.Payload, nil
}

// CallReply implements api.Transport for operations that declare several
// reply arms (for example the Rp operations with `/ RpError`). It returns
// the reply variant (nil when the response has none) and the payload. The
// generated client selects the arm: it decodes a declared error arm such as
// RpError into *api.RPCApplicationError[api.RpError], and it rejects an
// unknown variant. A non-Ok status becomes *ServerError, as for Call.
func (t *PinnedRpcTransport) CallReply(ctx context.Context, service, op string, payload []byte) (api.WireReply, error) {
	resp, err := t.roundTrip(ctx, service, op, payload)
	if err != nil {
		return api.WireReply{}, err
	}
	return api.WireReply{Variant: resp.Variant, Payload: resp.Payload}, nil
}

// roundTrip sends one request over a fresh channel-bound connection and
// reads one Ok response.
func (t *PinnedRpcTransport) roundTrip(ctx context.Context, service, op string, payload []byte) (*rpctransport.RpcResponse, error) {
	ctx, cancel := context.WithTimeout(ctx, t.opts.RequestTimeout)
	defer cancel()

	conn, err := t.dialTLS(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}

	carrier, err := rpctransport.NewStreamCarrierWithMaxFrame(conn, maxFrameSize)
	if err != nil {
		return nil, &ProtocolError{Detail: fmt.Sprintf("max frame: %v", err)}
	}

	if err := t.bind(conn, carrier); err != nil {
		return nil, err
	}

	req := rpctransport.NewRpcRequest(service, op, payload)
	if t.opts.APIKey != "" {
		req = req.WithAuth(t.opts.APIKey)
	}
	return exchange(carrier, req)
}

// bind runs the channel binding on a new TLS connection: it reads the
// exporter, sends Handshake/bind as the first frame, and verifies the server
// proof. Nothing else goes out on a connection whose bind fails.
func (t *PinnedRpcTransport) bind(conn *tls.Conn, carrier *rpctransport.StreamCarrier) error {
	state := conn.ConnectionState()
	if state.Version != tls.VersionTLS13 {
		return &TLSError{Detail: "the server did not negotiate TLS 1.3"}
	}
	// No context: RFC 8446 §7.5 treats no context and an empty context the
	// same, and every LinkKeys implementation passes none.
	exporter, err := state.ExportKeyingMaterial(ChannelBindingExporterLabel, nil, ChannelBindingExporterLen)
	if err != nil {
		return &TLSError{Detail: "TLS exporter: " + err.Error()}
	}
	request, err := api.EncodeChannelBindRequest(api.ChannelBindRequest{})
	if err != nil {
		return &ProtocolError{Detail: fmt.Sprintf("encode bind request: %v", err)}
	}
	resp, err := exchange(carrier, rpctransport.NewRpcRequest(channelBindService, channelBindOp, request))
	if err != nil {
		return err
	}
	bound, err := api.DecodeChannelBindResponse(resp.Payload)
	if err != nil {
		return &ProtocolError{Detail: fmt.Sprintf("decode bind response: %v", err)}
	}
	if _, err := VerifyBindingProof(bound.ServerProof, api.ChannelBindingRoleServer, t.opts.Domain, exporter, t.opts.Fingerprints); err != nil {
		return err
	}
	// This client proves no domain, so the server must confirm none.
	if bound.ClientDomain != nil {
		return &ChannelBindingError{Detail: "the server confirmed a client domain that this client did not prove"}
	}
	return nil
}

// exchange sends one request frame and reads one Ok response.
func exchange(carrier *rpctransport.StreamCarrier, req rpctransport.RpcRequest) (*rpctransport.RpcResponse, error) {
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
	return &resp, nil
}

// dialTLS opens the TCP connection and runs the TLS 1.3 handshake.
func (t *PinnedRpcTransport) dialTLS(ctx context.Context) (*tls.Conn, error) {
	raw, err := t.opts.Dial(ctx, "tcp", t.opts.TCPAddress)
	if err != nil {
		return nil, &TransportError{Detail: err.Error()}
	}
	cfg := &tls.Config{
		ServerName: extractHostname(t.opts.TCPAddress),
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
		// Hybrid post-quantum key exchange first, classical X25519 as the
		// fallback.
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
		// The certificate is a throwaway self-signed certificate. The
		// channel binding (bind) authenticates the server instead.
		// crypto/tls still checks the CertificateVerify signature with
		// the certificate key, so the handshake itself stays verified.
		InsecureSkipVerify: true,
	}
	conn := tls.Client(raw, cfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, &TLSError{Detail: err.Error()}
	}
	return conn, nil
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
