package regularrp

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	rpctransport "github.com/catalystcommunity/csilgen/transports/go"
	api "github.com/catalystcommunity/linkkeys/sdks/regular-rp/go/generated"
)

const (
	testAPIKey    = "test-api-key"
	testRpDomain  = "rp.example"
	testRpKeySeed = 0x42
)

// bindMode says how the fake RP answers the bind frame.
type bindMode int

const (
	bindGood          bindMode = iota
	bindWrongExporter          // the proof covers another session's exporter: a relay
	bindWrongRole              // the proof has the client role
	bindClientDomain           // the server confirms a client domain that the client did not prove
	bindErrorStatus            // the server sends a transport error instead of a proof
)

// fakeRpReply is what the fake RP server sends back, plus what it saw.
type fakeRpReply struct {
	resp rpctransport.RpcResponse
	mode bindMode
	// auth receives the API key of the request that follows the bind.
	auth chan *string
	// requests receives the service/op of each frame after the bind.
	requests chan string
}

func newFakeRpReply(resp rpctransport.RpcResponse, mode bindMode) fakeRpReply {
	return fakeRpReply{resp: resp, mode: mode, auth: make(chan *string, 1), requests: make(chan string, 4)}
}

// throwawayCert is a self-signed certificate, like the one a LinkKeys TCP
// endpoint uses. Nothing pins it.
func throwawayCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "throwaway"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("certificate: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// spawnFakeRp starts a CSIL-RPC server on loopback that answers the bind
// frame as reply.mode says, then one request with reply.resp. It returns
// the address and the fingerprint of its ML-DSA-65 domain key. The handler
// never calls t.Fatal off the test goroutine.
func spawnFakeRp(t *testing.T, reply fakeRpReply) (string, string) {
	t.Helper()
	pub, priv := seededMlDsaKey(testRpKeySeed)
	cfg := &tls.Config{Certificates: []tls.Certificate{throwawayCert(t)}, MinVersion: tls.VersionTLS13}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		tlsConn := tls.Server(conn, cfg)
		defer tlsConn.Close()
		if err := tlsConn.Handshake(); err != nil {
			return
		}
		carrier, err := rpctransport.NewStreamCarrierWithMaxFrame(tlsConn, maxFrameSize)
		if err != nil {
			return
		}
		frame, err := carrier.RecvFrame()
		if err != nil || frame == nil {
			return
		}
		bindReq, err := rpctransport.DecodeRpcRequest(frame)
		if err != nil || bindReq.Service != "Handshake" || bindReq.Op != "bind" {
			return
		}
		if _, err := api.DecodeChannelBindRequest(bindReq.Payload); err != nil {
			return
		}
		state := tlsConn.ConnectionState()
		exporter, err := state.ExportKeyingMaterial(ChannelBindingExporterLabel, nil, ChannelBindingExporterLen)
		if err != nil {
			return
		}
		role := api.ChannelBindingRoleServer
		signedExporter := exporter
		var clientDomain *string
		switch reply.mode {
		case bindWrongExporter:
			signedExporter = bytes.Repeat([]byte{0x5b}, ChannelBindingExporterLen)
		case bindWrongRole:
			role = api.ChannelBindingRoleClient
		case bindClientDomain:
			d := "someone.example"
			clientDomain = &d
		}
		var bindResp rpctransport.RpcResponse
		if reply.mode == bindErrorStatus {
			bindResp = rpctransport.NewRpcResponseTransportError(rpctransport.StatusInternal, "no proof")
		} else {
			proof := api.ChannelBindingProof{
				Domain:    testRpDomain,
				Role:      role,
				Algorithm: AlgorithmMlDsa65,
				PublicKey: pub,
				Signature: testSign(priv, BindingPayload(testRpDomain, role, signedExporter)),
			}
			payload, err := api.EncodeChannelBindResponse(api.ChannelBindResponse{ServerProof: proof, ClientDomain: clientDomain})
			if err != nil {
				return
			}
			bindResp = rpctransport.NewRpcResponseOk("ChannelBindResponse", payload)
		}
		encoded, err := bindResp.Encode()
		if err != nil || carrier.SendFrame(encoded) != nil {
			return
		}

		frame, err = carrier.RecvFrame()
		if err != nil || frame == nil {
			return
		}
		req, err := rpctransport.DecodeRpcRequest(frame)
		if err != nil {
			return
		}
		reply.requests <- req.Service + "/" + req.Op
		reply.auth <- req.Auth
		encoded, err = reply.resp.Encode()
		if err != nil {
			return
		}
		_ = carrier.SendFrame(encoded)
	}()
	return ln.Addr().String(), Fingerprint(pub)
}

// verifyThroughGeneratedClient sends one Rp/verify-assertion call through
// PinnedRpcTransport and the generated client, answered with resp.
func verifyThroughGeneratedClient(t *testing.T, resp rpctransport.RpcResponse) (api.RpVerifyResponse, error) {
	t.Helper()
	reply := newFakeRpReply(resp, bindGood)
	addr, pin := spawnFakeRp(t, reply)
	transport, err := NewPinnedRpcTransport(PinnedRpcTransportOptions{
		TCPAddress:     addr,
		Fingerprints:   []string{pin},
		Domain:         testRpDomain,
		APIKey:         testAPIKey,
		RequestTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("transport: %v", err)
	}
	out, callErr := api.NewRpClient(transport).VerifyAssertion(context.Background(), api.RpVerifyRequest{
		SignedAssertion: "assertion",
		ExpectedDomain:  "home.example",
	})
	select {
	case auth := <-reply.auth:
		if auth == nil || *auth != testAPIKey {
			t.Errorf("request envelope did not carry the API key")
		}
	case <-time.After(2 * time.Second):
		t.Errorf("fake RP received no request")
	}
	return out, callErr
}

// bindAndCall runs one call against a fake RP whose bind answer is mode,
// with the given fingerprint set (nil: the fake RP's own key). It returns
// whether the fake RP got a request after the bind, and the call error.
func bindAndCall(t *testing.T, mode bindMode, fingerprints []string, domain string) (bool, error) {
	t.Helper()
	payload := must[[]byte](t)(api.EncodeRpVerifyResponse(api.RpVerifyResponse{Verified: true}))
	reply := newFakeRpReply(rpctransport.NewRpcResponseOk("RpVerifyResponse", payload), mode)
	addr, pin := spawnFakeRp(t, reply)
	if fingerprints == nil {
		fingerprints = []string{pin}
	}
	transport, err := NewPinnedRpcTransport(PinnedRpcTransportOptions{
		TCPAddress:     addr,
		Fingerprints:   fingerprints,
		Domain:         domain,
		APIKey:         testAPIKey,
		RequestTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("transport: %v", err)
	}
	_, callErr := api.NewRpClient(transport).VerifyAssertion(context.Background(), api.RpVerifyRequest{SignedAssertion: "a", ExpectedDomain: "home.example"})
	// The client closed the connection, so the server goroutine has
	// finished reading by now, or it never gets a frame.
	select {
	case <-reply.requests:
		return true, callErr
	case <-time.After(200 * time.Millisecond):
		return false, callErr
	}
}

func TestChannelBindingGoodProof(t *testing.T) {
	sent, err := bindAndCall(t, bindGood, nil, testRpDomain)
	if err != nil {
		t.Fatalf("a good proof was refused: %v", err)
	}
	if !sent {
		t.Fatal("no request after a good bind")
	}
	// The fingerprint set is compared without case.
	pub, _ := seededMlDsaKey(testRpKeySeed)
	sent, err = bindAndCall(t, bindGood, []string{strings.ToUpper(Fingerprint(pub))}, "")
	if err != nil || !sent {
		t.Fatalf("an upper-case fingerprint: %v, sent=%v", err, sent)
	}
}

// Each refused bind closes the connection before any request goes out.
func TestChannelBindingRefusalsSendNoRequest(t *testing.T) {
	other, _ := seededMlDsaKey(0x43)
	cases := map[string]struct {
		mode         bindMode
		fingerprints []string
		domain       string
	}{
		"relayed proof (wrong exporter)": {mode: bindWrongExporter},
		"wrong role":                     {mode: bindWrongRole},
		"fingerprint not in DNS set":     {mode: bindGood, fingerprints: []string{Fingerprint(other)}},
		"wrong domain":                   {mode: bindGood, domain: "other.example"},
		"unexpected client domain":       {mode: bindClientDomain},
		"bind error status":              {mode: bindErrorStatus},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			sent, err := bindAndCall(t, c.mode, c.fingerprints, c.domain)
			if err == nil {
				t.Fatal("the bind was accepted")
			}
			if sent {
				t.Fatal("a request was sent after a refused bind")
			}
			var bindErr *ChannelBindingError
			var serverErr *ServerError
			if !errors.As(err, &bindErr) && !errors.As(err, &serverErr) {
				t.Errorf("want *ChannelBindingError or *ServerError, got %T: %v", err, err)
			}
		})
	}
}

// The transport speaks only TLS 1.3. A TLS 1.2 server is refused in the
// handshake.
func TestTransportRefusesTLS12(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	cfg := &tls.Config{Certificates: []tls.Certificate{throwawayCert(t)}, MaxVersion: tls.VersionTLS12}
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = tls.Server(conn, cfg).Handshake()
	}()
	transport := must[*PinnedRpcTransport](t)(NewPinnedRpcTransport(PinnedRpcTransportOptions{
		TCPAddress: ln.Addr().String(), Fingerprints: []string{"00"}, RequestTimeout: 5 * time.Second,
	}))
	_, err = transport.Call(context.Background(), "Ops", "healthcheck", nil)
	var tlsErr *TLSError
	if !errors.As(err, &tlsErr) {
		t.Fatalf("want *TLSError, got %T: %v", err, err)
	}
}

// An empty API key sends no auth field. ApplicationKeys on the home domain
// takes none.
func TestTransportWithoutAPIKeySendsNoAuth(t *testing.T) {
	payload := must[[]byte](t)(api.EncodeRpVerifyResponse(api.RpVerifyResponse{Verified: true}))
	reply := newFakeRpReply(rpctransport.NewRpcResponseOk("RpVerifyResponse", payload), bindGood)
	addr, pin := spawnFakeRp(t, reply)
	transport := must[*PinnedRpcTransport](t)(NewPinnedRpcTransport(PinnedRpcTransportOptions{
		TCPAddress: addr, Fingerprints: []string{pin}, RequestTimeout: 5 * time.Second,
	}))
	if _, err := api.NewRpClient(transport).VerifyAssertion(context.Background(), api.RpVerifyRequest{}); err != nil {
		t.Fatalf("call: %v", err)
	}
	if auth := <-reply.auth; auth != nil {
		t.Errorf("auth field sent without an API key")
	}
}

func TestNewPinnedRpcTransportValidates(t *testing.T) {
	if _, err := NewPinnedRpcTransport(PinnedRpcTransportOptions{Fingerprints: []string{"00"}}); err == nil {
		t.Error("an empty TCP address was accepted")
	}
	if _, err := NewPinnedRpcTransport(PinnedRpcTransportOptions{TCPAddress: "127.0.0.1:1"}); err == nil {
		t.Error("an empty fingerprint set was accepted")
	}
}

func TestCallReplySuccessArm(t *testing.T) {
	payload := must[[]byte](t)(api.EncodeRpVerifyResponse(api.RpVerifyResponse{Verified: true}))
	out, err := verifyThroughGeneratedClient(t, rpctransport.NewRpcResponseOk("RpVerifyResponse", payload))
	if err != nil {
		t.Fatalf("verify-assertion: %v", err)
	}
	if !out.Verified {
		t.Errorf("success arm did not decode: %+v", out)
	}
}

func TestCallReplyRpErrorIsTyped(t *testing.T) {
	payload := must[[]byte](t)(api.EncodeRpError(api.RpError{Code: api.RpErrorCodeApplicationMismatch, Message: "wrong application"}))
	_, err := verifyThroughGeneratedClient(t, rpctransport.NewRpcResponseOk("RpError", payload))
	var refusal *api.RPCApplicationError[api.RpError]
	if !errors.As(err, &refusal) {
		t.Fatalf("want *api.RPCApplicationError[api.RpError], got %T: %v", err, err)
	}
	if refusal.Value.Code != api.RpErrorCodeApplicationMismatch || refusal.Value.Message != "wrong application" {
		t.Errorf("RpError did not round-trip: %+v", refusal.Value)
	}
}

func TestCallReplyUnknownVariantIsError(t *testing.T) {
	payload := must[[]byte](t)(api.EncodeRpVerifyResponse(api.RpVerifyResponse{Verified: true}))
	_, err := verifyThroughGeneratedClient(t, rpctransport.NewRpcResponseOk("NotAnArm", payload))
	var decodeErr *api.RPCDecodeError
	if !errors.As(err, &decodeErr) {
		t.Fatalf("want *api.RPCDecodeError for an unknown variant, got %T: %v", err, err)
	}
}

func TestCallReplyMissingVariantIsError(t *testing.T) {
	payload := must[[]byte](t)(api.EncodeRpVerifyResponse(api.RpVerifyResponse{Verified: true}))
	_, err := verifyThroughGeneratedClient(t, rpctransport.RpcResponse{Status: rpctransport.StatusOk, Payload: payload})
	var decodeErr *api.RPCDecodeError
	if !errors.As(err, &decodeErr) {
		t.Fatalf("want *api.RPCDecodeError for a missing variant, got %T: %v", err, err)
	}
}

func TestCallReplyTransportStatusIsServerError(t *testing.T) {
	_, err := verifyThroughGeneratedClient(t, rpctransport.NewRpcResponseTransportError(rpctransport.StatusInternal, "boom"))
	var serverErr *ServerError
	if !errors.As(err, &serverErr) || serverErr.Message != "boom" {
		t.Fatalf("want *ServerError, got %T: %v", err, err)
	}
}

// transportAnswering returns a PinnedRpcTransport whose fake RP answers one
// request with resp.
func transportAnswering(t *testing.T, resp rpctransport.RpcResponse) *PinnedRpcTransport {
	t.Helper()
	addr, pin := spawnFakeRp(t, newFakeRpReply(resp, bindGood))
	transport, err := NewPinnedRpcTransport(PinnedRpcTransportOptions{
		TCPAddress:     addr,
		Fingerprints:   []string{pin},
		APIKey:         testAPIKey,
		RequestTimeout: 5 * time.Second,
	})
	if err != nil {
		t.Fatalf("transport: %v", err)
	}
	return transport
}

// An operation without an error arm uses Transport.Call. A reply that does
// not decode must give the same *api.RPCDecodeError as the CallReply path.
func TestCallMalformedReplyIsDecodeError(t *testing.T) {
	transport := transportAnswering(t, rpctransport.NewRpcResponseOk("CheckResult", []byte{0xff}))
	_, err := api.NewOpsClient(transport).Healthcheck(context.Background(), api.EmptyRequest{})
	var decodeErr *api.RPCDecodeError
	if !errors.As(err, &decodeErr) {
		t.Fatalf("want *api.RPCDecodeError on the Call path, got %T: %v", err, err)
	}
}

// The same applies to a malformed success arm on the CallReply path.
func TestCallReplyMalformedSuccessArmIsDecodeError(t *testing.T) {
	_, err := verifyThroughGeneratedClient(t, rpctransport.NewRpcResponseOk("RpVerifyResponse", []byte{0xff}))
	var decodeErr *api.RPCDecodeError
	if !errors.As(err, &decodeErr) {
		t.Fatalf("want *api.RPCDecodeError for a malformed success arm, got %T: %v", err, err)
	}
}

// A request with no wire form gives *api.RPCEncodeError before any bytes
// go to the transport.
func TestUnencodableRequestIsEncodeError(t *testing.T) {
	_, err := api.NewAdminClient(nil).GetApplicationUsage(context.Background(), api.GetApplicationUsageRequest{
		UserId:   "u",
		FirstDay: "not-a-date",
		LastDay:  "2026-11-23",
	})
	var encodeErr *api.RPCEncodeError
	if !errors.As(err, &encodeErr) {
		t.Fatalf("want *api.RPCEncodeError, got %T: %v", err, err)
	}
}

// canceledTransport fails every call with context.Canceled.
type canceledTransport struct{}

func (canceledTransport) Call(context.Context, string, string, []byte) ([]byte, error) {
	return nil, context.Canceled
}

func (canceledTransport) CallReply(context.Context, string, string, []byte) (api.WireReply, error) {
	return api.WireReply{}, context.Canceled
}

// The generated client passes a transport error through unchanged, on both
// the Call and the CallReply path.
func TestGeneratedClientKeepsTransportError(t *testing.T) {
	_, err := api.NewOpsClient(canceledTransport{}).Healthcheck(context.Background(), api.EmptyRequest{})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("Call path: want context.Canceled, got %T: %v", err, err)
	}
	_, err = api.NewRpClient(canceledTransport{}).VerifyAssertion(context.Background(), api.RpVerifyRequest{})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("CallReply path: want context.Canceled, got %T: %v", err, err)
	}
}
