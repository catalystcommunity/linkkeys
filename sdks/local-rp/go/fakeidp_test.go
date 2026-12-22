package localrp_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"testing"
	"time"

	rpctransport "github.com/catalystcommunity/csilgen/transports/go"
	localrp "github.com/catalystcommunity/linkkeys/sdks/local-rp/go"
	api "github.com/catalystcommunity/linkkeys/sdks/local-rp/go/generated"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// Shared fake-server parts for the tests that run a loopback LinkKeys
// server: a throwaway TLS certificate (no party pins it) and the server side
// of the channel binding (docs/post-quantum-migration.md §2.1).

// throwawayServerTLSConfig is a TLS 1.3 server config with a fresh,
// self-signed ECDSA P-256 certificate, as the LinkKeys server makes at
// startup (crates/linkkeys-rpc-client/src/tls.rs).
func throwawayServerTLSConfig(t *testing.T, domain string) *tls.Config {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("throwaway key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: domain},
		DNSNames:     []string{domain},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("throwaway certificate: %v", err)
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
	}
}

// bindMode selects the proof a fake server sends in the channel bind.
type bindMode int

const (
	bindGood bindMode = iota
	bindWrongExporter
	bindWrongRole
	bindUnpinnedKey
	bindConfirmsClientDomain
)

// unpinnedSeed signs the bindUnpinnedKey proof: no test DNS answer pins it.
var unpinnedSeed = [32]byte{0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08, 0x08}

// answerBind reads the first frame, which must be `Handshake/bind` with no
// client proof, and answers it with the proof that mode selects, signed by
// the ML-DSA-65 key of seed for domain. It runs on the server goroutine, so
// it returns errors and never calls t.Fatal.
func answerBind(conn *tls.Conn, carrier *rpctransport.StreamCarrier, domain string, seed [32]byte, mode bindMode) error {
	frame, err := carrier.RecvFrame()
	if err != nil || frame == nil {
		return fmt.Errorf("read bind frame: %v", err)
	}
	req, err := rpctransport.DecodeRpcRequest(frame)
	if err != nil {
		return err
	}
	if req.Service != "Handshake" || req.Op != "bind" {
		return fmt.Errorf("first frame is %s/%s, not Handshake/bind", req.Service, req.Op)
	}
	bindReq, err := api.DecodeChannelBindRequest(req.Payload)
	if err != nil {
		return err
	}
	if bindReq.ClientProof != nil {
		return fmt.Errorf("an SDK must not send a client proof")
	}
	state := conn.ConnectionState()
	exporter, err := state.ExportKeyingMaterial(localrp.ExporterLabel, nil, localrp.ExporterLen)
	if err != nil {
		return err
	}
	role := api.ChannelBindingRoleServer
	switch mode {
	case bindWrongExporter:
		exporter = make([]byte, localrp.ExporterLen)
		for i := range exporter {
			exporter[i] = 0x5b
		}
	case bindWrongRole:
		role = api.ChannelBindingRoleClient
	case bindUnpinnedKey:
		seed = unpinnedSeed
	}
	proof, err := localrp.MakeChannelBindingProof(domain, role, exporter, seed)
	if err != nil {
		return err
	}
	response := api.ChannelBindResponse{ServerProof: proof}
	if mode == bindConfirmsClientDomain {
		other := "client.example.test"
		response.ClientDomain = &other
	}
	payload, err := api.EncodeChannelBindResponse(response)
	if err != nil {
		return err
	}
	encoded, err := rpctransport.NewRpcResponseOk("ChannelBindResponse", payload).Encode()
	if err != nil {
		return err
	}
	return carrier.SendFrame(encoded)
}

// verifyMLDSA65 verifies a pure ML-DSA-65 signature (empty context) with
// circl directly, apart from the SDK's own verifier.
func verifyMLDSA65(pub, message, sig []byte) bool {
	var pk mldsa65.PublicKey
	if err := pk.UnmarshalBinary(pub); err != nil {
		return false
	}
	return mldsa65.Verify(&pk, message, nil, sig)
}

const tls12 = tls.VersionTLS12

func tls13Server(conn net.Conn, config *tls.Config) *tls.Conn { return tls.Server(conn, config) }
