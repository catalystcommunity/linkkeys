package regularrp

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	api "github.com/catalystcommunity/linkkeys/sdks/regular-rp/go/generated"
)

// Replays sdks/local-rp/conformance/channel_binding.json: the bind frame
// bytes, the binding payloads, and the server proof, with its negative
// cases (a relayed session, the wrong role, a fingerprint set without the
// server key).

type channelBindingVector struct {
	BindRequestCborHex  string `json:"bind_request_cbor_hex"`
	BindResponseCborHex string `json:"bind_response_cbor_hex"`
	ClientPayloadHex    string `json:"client_payload_hex"`
	Domain              string `json:"domain"`
	ExporterContext     *[]int `json:"exporter_context"`
	ExporterHex         string `json:"exporter_hex"`
	ExporterLabelInts   []int  `json:"exporter_label"`
	ExporterLen         int    `json:"exporter_len"`
	Negative            struct {
		OtherExporterHex string `json:"other_exporter_hex"`
	} `json:"negative"`
	Roles struct {
		Client int64 `json:"client"`
		Server int64 `json:"server"`
	} `json:"roles"`
	ServerFingerprint  string `json:"server_fingerprint"`
	ServerPayloadHex   string `json:"server_payload_hex"`
	ServerPublicKeyHex string `json:"server_public_key_hex"`
	ServerSignatureHex string `json:"server_signature_hex"`
	Tag                string `json:"tag"`
}

func TestConformanceChannelBinding(t *testing.T) {
	dir, err := filepath.Abs(filepath.Join("..", "..", "local-rp", "conformance"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dir); err != nil {
		t.Fatalf("local-RP conformance dir not found: %v", err)
	}
	var v channelBindingVector
	loadVectorFile(t, dir, "channel_binding.json", &v)

	label := make([]byte, len(v.ExporterLabelInts))
	for i, b := range v.ExporterLabelInts {
		label[i] = byte(b)
	}
	if string(label) != ChannelBindingExporterLabel || v.ExporterLen != ChannelBindingExporterLen || v.ExporterContext != nil {
		t.Fatalf("exporter parameters differ: %q %d %v", label, v.ExporterLen, v.ExporterContext)
	}
	if v.Tag != ChannelBindingTag {
		t.Fatalf("tag differs: %s", v.Tag)
	}
	if v.Roles.Server != api.ChannelBindingRoleServer.ToNumber() || v.Roles.Client != api.ChannelBindingRoleClient.ToNumber() {
		t.Fatal("role numbers differ")
	}
	if got := must[[]byte](t)(api.EncodeChannelBindRequest(api.ChannelBindRequest{})); !bytes.Equal(got, mustHex(t, v.BindRequestCborHex)) {
		t.Fatalf("bind request %x, want %s", got, v.BindRequestCborHex)
	}

	exporter := mustHex(t, v.ExporterHex)
	if !bytes.Equal(BindingPayload(v.Domain, api.ChannelBindingRoleServer, exporter), mustHex(t, v.ServerPayloadHex)) {
		t.Fatal("server payload differs")
	}
	if !bytes.Equal(BindingPayload(v.Domain, api.ChannelBindingRoleClient, exporter), mustHex(t, v.ClientPayloadHex)) {
		t.Fatal("client payload differs")
	}

	response := must[api.ChannelBindResponse](t)(api.DecodeChannelBindResponse(mustHex(t, v.BindResponseCborHex)))
	proof := response.ServerProof
	if response.ClientDomain != nil || proof.Domain != v.Domain || proof.Role != api.ChannelBindingRoleServer ||
		proof.Algorithm != AlgorithmMlDsa65 || !bytes.Equal(proof.PublicKey, mustHex(t, v.ServerPublicKeyHex)) ||
		!bytes.Equal(proof.Signature, mustHex(t, v.ServerSignatureHex)) {
		t.Fatal("the bind response does not carry the published proof")
	}
	if Fingerprint(proof.PublicKey) != v.ServerFingerprint {
		t.Fatal("server fingerprint differs")
	}
	pinned := []string{v.ServerFingerprint}

	// Positive.
	domain, err := VerifyBindingProof(proof, api.ChannelBindingRoleServer, v.Domain, exporter, pinned)
	if err != nil || domain != v.Domain {
		t.Fatalf("the published proof is refused: %v", err)
	}
	if _, err := VerifyBindingProof(proof, api.ChannelBindingRoleServer, "", exporter, pinned); err != nil {
		t.Fatalf("the published proof without an expected domain: %v", err)
	}

	// Negative.
	asClient := proof
	asClient.Role = api.ChannelBindingRoleClient
	other, _ := seededMlDsaKey(0x77)
	for name, err := range map[string]error{
		"relayed session (other exporter)": second(VerifyBindingProof(proof, api.ChannelBindingRoleServer, "", mustHex(t, v.Negative.OtherExporterHex), pinned)),
		"server proof as a client proof":   second(VerifyBindingProof(proof, api.ChannelBindingRoleClient, "", exporter, pinned)),
		"role changed to client":           second(VerifyBindingProof(asClient, api.ChannelBindingRoleClient, "", exporter, pinned)),
		"fingerprint not pinned":           second(VerifyBindingProof(proof, api.ChannelBindingRoleServer, "", exporter, []string{Fingerprint(other)})),
		"empty fingerprint set":            second(VerifyBindingProof(proof, api.ChannelBindingRoleServer, "", exporter, nil)),
		"another domain expected":          second(VerifyBindingProof(proof, api.ChannelBindingRoleServer, "other.example", exporter, pinned)),
		"short exporter":                   second(VerifyBindingProof(proof, api.ChannelBindingRoleServer, "", exporter[:31], pinned)),
	} {
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// The signature does not verify over the client payload.
	if resolveAndVerify(AlgorithmMlDsa65, mustHex(t, v.ClientPayloadHex), proof.Signature, proof.PublicKey) == nil {
		t.Error("the server signature verifies over the client payload")
	}
	// A KEM algorithm cannot sign.
	kem := proof
	kem.Algorithm = AlgorithmXWing
	if _, err := VerifyBindingProof(kem, api.ChannelBindingRoleServer, "", exporter, pinned); err == nil {
		t.Error("an X-Wing proof was accepted")
	}
}

func second[T any](_ T, err error) error { return err }
