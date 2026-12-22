package localrp_test

// The TCP channel binding (docs/post-quantum-migration.md §2.1) seen from the
// SDK: a loopback LinkKeys server with a throwaway certificate proves its
// domain over the TLS exporter. Only a good proof lets a request through.
// Every bad proof closes the connection before the SDK sends any request.

import (
	"errors"
	"net"
	"sync"
	"testing"

	rpctransport "github.com/catalystcommunity/csilgen/transports/go"
	localrp "github.com/catalystcommunity/linkkeys/sdks/local-rp/go"
	api "github.com/catalystcommunity/linkkeys/sdks/local-rp/go/generated"
)

// spawnBindingServer serves conns connections. On each it does the bind in
// mode, then answers every later request (the domain key, or no
// revocations) and records its service/op. wait blocks until the server is
// done and returns the record.
func spawnBindingServer(t *testing.T, mode bindMode, conns int) (addr string, wait func() []string) {
	t.Helper()
	serverConfig := throwawayServerTLSConfig(t, userDomainFlowTest)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	keys := must[[]byte](t)(api.EncodeGetDomainKeysResponse(api.GetDomainKeysResponse{Domain: userDomainFlowTest, Keys: []api.DomainPublicKey{domainPublicKeyFlowTest()}}))
	revocations := must[[]byte](t)(api.EncodeGetRevocationsResponse(api.GetRevocationsResponse{}))

	var seen []string
	var bindErr error
	serveOne := func() bool {
		conn, err := ln.Accept()
		if err != nil {
			return false
		}
		tlsConn := tls13Server(conn, serverConfig)
		defer tlsConn.Close()
		if err := tlsConn.Handshake(); err != nil {
			bindErr = err
			return false
		}
		carrier, err := rpctransport.NewStreamCarrierWithMaxFrame(tlsConn, fakeIDPMaxFrame)
		if err != nil {
			bindErr = err
			return false
		}
		if err := answerBind(tlsConn, carrier, userDomainFlowTest, domainSigningSeedFlowTest, mode); err != nil {
			bindErr = err
			return false
		}
		for {
			frame, err := carrier.RecvFrame()
			if err != nil || frame == nil {
				return true // the client closed this connection
			}
			req, err := rpctransport.DecodeRpcRequest(frame)
			if err != nil {
				return false
			}
			seen = append(seen, req.Service+"/"+req.Op)
			reply := rpctransport.NewRpcResponseOk("GetDomainKeysResponse", keys)
			if req.Op == "get-revocations" {
				reply = rpctransport.NewRpcResponseOk("GetRevocationsResponse", revocations)
			}
			encoded, err := reply.Encode()
			if err != nil || carrier.SendFrame(encoded) != nil {
				return false
			}
		}
	}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer ln.Close()
		for i := 0; i < conns; i++ {
			if !serveOne() {
				return
			}
		}
	}()
	return ln.Addr().String(), func() []string {
		wg.Wait()
		if bindErr != nil {
			t.Fatalf("fake server bind: %v", bindErr)
		}
		return seen
	}
}

func bindingDNS(addr string) *fakeDNSResolver {
	return &fakeDNSResolver{
		linkkeysTXT: "v=lk1 fp=" + localrp.Fingerprint(localrp.MLDSA65PublicKeyFromSeed(domainSigningSeedFlowTest)),
		apisTXT:     "v=lk1 tcp=" + addr,
	}
}

func TestChannelBindingGoodProofLetsRequestsThrough(t *testing.T) {
	addr, wait := spawnBindingServer(t, bindGood, 2)
	if _, err := localrp.FetchDomainKeys(testTransport{}, bindingDNS(addr), userDomainFlowTest); err != nil {
		t.Fatalf("FetchDomainKeys: %v", err)
	}
	seen := wait()
	if len(seen) != 2 || seen[0] != "DomainKeys/get-domain-keys" || seen[1] != "DomainKeys/get-revocations" {
		t.Fatalf("server saw %v, want get-domain-keys and get-revocations after the binds", seen)
	}
}

func TestChannelBindingBadProofSendsNoRequest(t *testing.T) {
	for name, mode := range map[string]bindMode{
		"relayed exporter":         bindWrongExporter,
		"client role":              bindWrongRole,
		"key not in DNS":           bindUnpinnedKey,
		"confirms a client domain": bindConfirmsClientDomain,
	} {
		t.Run(name, func(t *testing.T) {
			addr, wait := spawnBindingServer(t, mode, 1)
			_, err := localrp.FetchDomainKeys(testTransport{}, bindingDNS(addr), userDomainFlowTest)
			var tlsErr *localrp.TLSError
			if !errors.As(err, &tlsErr) {
				t.Fatalf("want *localrp.TLSError, got %T: %v", err, err)
			}
			if seen := wait(); len(seen) != 0 {
				t.Fatalf("the SDK sent %v after a bad proof", seen)
			}
		})
	}
}

// A server that cannot do TLS 1.3 is refused in the handshake.
func TestChannelBindingRefusesTLS12(t *testing.T) {
	serverConfig := throwawayServerTLSConfig(t, userDomainFlowTest)
	serverConfig.MinVersion = 0
	serverConfig.MaxVersion = tls12
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		s := tls13Server(conn, serverConfig)
		_ = s.Handshake()
		_ = s.Close()
	}()
	_, err = localrp.FetchDomainKeys(testTransport{}, bindingDNS(ln.Addr().String()), userDomainFlowTest)
	var tlsErr *localrp.TLSError
	if !errors.As(err, &tlsErr) {
		t.Fatalf("want *localrp.TLSError for a TLS 1.2 server, got %T: %v", err, err)
	}
}
