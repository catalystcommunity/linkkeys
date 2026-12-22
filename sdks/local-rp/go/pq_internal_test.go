package localrp

// White-box tests for the post-quantum primitives and the vectors that need
// package internals: ML-DSA-65 and X-Wing known answers, the callback-box
// reseal with fixed randomness, channel_binding.json, and the Ed25519
// classical sunset.

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"

	api "github.com/catalystcommunity/linkkeys/sdks/local-rp/go/generated"
)

func loadVectorFile(t *testing.T, path string, out any) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if err := json.Unmarshal(b, out); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
}

func hexBytes(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex: %v", err)
	}
	return b
}

func hex32(t *testing.T, s string) [32]byte {
	t.Helper()
	b := hexBytes(t, s)
	if len(b) != 32 {
		t.Fatalf("want 32 bytes, got %d", len(b))
	}
	var out [32]byte
	copy(out[:], b)
	return out
}

// pqKnownAnswersPath is the KAT file liblinkkeys checks itself against
// (NIST ACVP ML-DSA-65 keyGen/sigVer, X-Wing draft test vectors).
var pqKnownAnswersPath = filepath.Join("..", "..", "..", "crates", "liblinkkeys", "tests", "data", "pq_known_answers.json")

type pqKnownAnswers struct {
	MLDSA65KeyGen struct {
		Cases []struct {
			Seed string `json:"seed"`
			Pk   string `json:"pk"`
		} `json:"cases"`
	} `json:"ml_dsa_65_keygen"`
	MLDSA65SigVer struct {
		Cases []struct {
			TcID       int    `json:"tcId"`
			TestPassed bool   `json:"testPassed"`
			Pk         string `json:"pk"`
			Message    string `json:"message"`
			Context    string `json:"context"`
			Signature  string `json:"signature"`
		} `json:"cases"`
	} `json:"ml_dsa_65_sigver"`
	XWing struct {
		Cases []struct {
			Seed  string `json:"seed"`
			Sk    string `json:"sk"`
			Pk    string `json:"pk"`
			Eseed string `json:"eseed"`
			Ct    string `json:"ct"`
			Ss    string `json:"ss"`
		} `json:"cases"`
	} `json:"x_wing"`
}

func TestMLDSA65KnownAnswers(t *testing.T) {
	var kat pqKnownAnswers
	loadVectorFile(t, pqKnownAnswersPath, &kat)
	if len(kat.MLDSA65KeyGen.Cases) == 0 || len(kat.MLDSA65SigVer.Cases) == 0 {
		t.Fatal("no ML-DSA-65 known answers")
	}
	for i, c := range kat.MLDSA65KeyGen.Cases {
		if got := mldsa65PublicKey(hex32(t, c.Seed)); !bytes.Equal(got, hexBytes(t, c.Pk)) {
			t.Errorf("keygen case %d: public key differs", i)
		}
	}
	for _, c := range kat.MLDSA65SigVer.Cases {
		// The ACVP cases have a non-empty context, which LinkKeys never
		// uses, so they go to circl directly. verifyMLDSA65 is the same call
		// with an empty context.
		var pk mldsa65.PublicKey
		got := pk.UnmarshalBinary(hexBytes(t, c.Pk)) == nil &&
			mldsa65.Verify(&pk, hexBytes(t, c.Message), hexBytes(t, c.Context), hexBytes(t, c.Signature))
		if got != c.TestPassed {
			t.Errorf("sigver tcId %d: got %v want %v", c.TcID, got, c.TestPassed)
		}
	}
}

func TestMLDSA65SignVerifyRoundTrip(t *testing.T) {
	seed := [32]byte{9}
	pub := mldsa65PublicKey(seed)
	if len(pub) != MLDSA65PublicKeySize {
		t.Fatalf("public key length %d", len(pub))
	}
	sig, err := signMLDSA65(seed, []byte("message"))
	if err != nil {
		t.Fatal(err)
	}
	if len(sig) != MLDSA65SignatureSize {
		t.Fatalf("signature length %d", len(sig))
	}
	if !verifyMLDSA65(pub, []byte("message"), sig) {
		t.Fatal("own signature does not verify")
	}
	if verifyMLDSA65(pub, []byte("other"), sig) {
		t.Fatal("signature verifies over another message")
	}
}

func TestXWingKnownAnswers(t *testing.T) {
	var kat pqKnownAnswers
	loadVectorFile(t, pqKnownAnswersPath, &kat)
	if len(kat.XWing.Cases) == 0 {
		t.Fatal("no X-Wing known answers")
	}
	for i, c := range kat.XWing.Cases {
		seed := hex32(t, c.Seed)
		if !bytes.Equal(seed[:], hexBytes(t, c.Sk)) {
			t.Fatalf("case %d: the private key is not the seed", i)
		}
		pub := xwingPublicKey(seed)
		if !bytes.Equal(pub, hexBytes(t, c.Pk)) {
			t.Errorf("case %d: public key differs", i)
		}
		var eseed [64]byte
		copy(eseed[:], hexBytes(t, c.Eseed))
		ct, ss, err := xwingEncapsulate(pub, eseed)
		if err != nil {
			t.Fatalf("case %d: encapsulate: %v", i, err)
		}
		if !bytes.Equal(ct, hexBytes(t, c.Ct)) || !bytes.Equal(ss, hexBytes(t, c.Ss)) {
			t.Errorf("case %d: encapsulation differs", i)
		}
		ss2, recipient, err := xwingDecapsulate(hexBytes(t, c.Ct), seed)
		if err != nil {
			t.Fatalf("case %d: decapsulate: %v", i, err)
		}
		if !bytes.Equal(ss2, hexBytes(t, c.Ss)) || !bytes.Equal(recipient, pub) {
			t.Errorf("case %d: decapsulation differs", i)
		}
	}
}

func TestXWingRefusesBadCiphertextLengths(t *testing.T) {
	seed := [32]byte{4}
	for _, n := range []int{0, 32, XWingCiphertextSize - 1, XWingCiphertextSize + 1} {
		if _, _, err := xwingDecapsulate(make([]byte, n), seed); err == nil {
			t.Errorf("ciphertext of %d bytes was accepted", n)
		}
	}
}

// The callback_box.json positive cases reseal byte for byte when the KEM
// randomness and AEAD nonce are the vector's.
func TestCallbackBoxResealIsByteIdentical(t *testing.T) {
	var d struct {
		PositiveCases []struct {
			Suite                 string `json:"suite"`
			Fingerprint           string `json:"fingerprint"`
			NonceHex              string `json:"nonce_hex"`
			StateHex              string `json:"state_hex"`
			IssuedAt              string `json:"issued_at"`
			ExpiresAt             string `json:"expires_at"`
			HeaderCborHex         string `json:"header_cbor_hex"`
			PlaintextCborHex      string `json:"plaintext_cbor_hex"`
			CiphertextHex         string `json:"ciphertext_hex"`
			KemRandomnessHex      string `json:"kem_randomness_hex"`
			AeadNonceHex          string `json:"aead_nonce_hex"`
			RecipientPublicKeyHex string `json:"recipient_public_key_hex"`
			DecryptPrivateKeyHex  string `json:"decrypt_private_key_hex"`
			KemSharedSecretHex    string `json:"kem_shared_secret_hex"`
			KemCiphertextHex      string `json:"kem_ciphertext_hex"`
		} `json:"positive_cases"`
	}
	loadVectorFile(t, filepath.Join("..", "conformance", "callback_box.json"), &d)
	if len(d.PositiveCases) != 2 {
		t.Fatalf("expected 2 positive cases, got %d", len(d.PositiveCases))
	}
	for _, c := range d.PositiveCases {
		suite, ok := ParseAeadSuite(c.Suite)
		if !ok {
			t.Fatalf("unknown suite %q", c.Suite)
		}
		recipient := hexBytes(t, c.RecipientPublicKeyHex)
		if !bytes.Equal(recipient, xwingPublicKey(hex32(t, c.DecryptPrivateKeyHex))) {
			t.Fatalf("%s: recipient public key does not match the private key", c.Suite)
		}
		ss, _, err := xwingDecapsulate(hexBytes(t, c.KemCiphertextHex), hex32(t, c.DecryptPrivateKeyHex))
		if err != nil || !bytes.Equal(ss, hexBytes(t, c.KemSharedSecretHex)) {
			t.Fatalf("%s: KEM shared secret differs: %v", c.Suite, err)
		}
		signed, err := api.DecodeSignedLocalRpCallbackPayload(hexBytes(t, c.PlaintextCborHex))
		if err != nil {
			t.Fatalf("decode plaintext: %v", err)
		}
		var kemRandomness [64]byte
		copy(kemRandomness[:], hexBytes(t, c.KemRandomnessHex))
		var aeadNonce [12]byte
		copy(aeadNonce[:], hexBytes(t, c.AeadNonceHex))
		issuedAt, _ := time.Parse(time.RFC3339, c.IssuedAt)
		expiresAt, _ := time.Parse(time.RFC3339, c.ExpiresAt)
		sealed, err := sealLocalRpCallbackInner(signed, suite, recipient, c.Fingerprint, hexBytes(t, c.NonceHex), hexBytes(t, c.StateHex), issuedAt.UTC(), expiresAt.UTC(), kemRandomness, aeadNonce)
		if err != nil {
			t.Fatalf("%s: seal: %v", c.Suite, err)
		}
		if hex.EncodeToString(sealed.Header) != c.HeaderCborHex {
			t.Errorf("%s: resealed header differs", c.Suite)
		}
		if hex.EncodeToString(sealed.Ciphertext) != c.CiphertextHex {
			t.Errorf("%s: resealed ciphertext differs", c.Suite)
		}
	}
}

type channelBindingVector struct {
	Domain              string `json:"domain"`
	Tag                 string `json:"tag"`
	ExporterLabelRaw    []int  `json:"exporter_label"`
	ExporterContext     *any   `json:"exporter_context"`
	ExporterLen         int    `json:"exporter_len"`
	Roles               struct{ Server, Client int64 }
	ExporterHex         string `json:"exporter_hex"`
	ServerPayloadHex    string `json:"server_payload_hex"`
	ClientPayloadHex    string `json:"client_payload_hex"`
	BindRequestCborHex  string `json:"bind_request_cbor_hex"`
	BindResponseCborHex string `json:"bind_response_cbor_hex"`
	ServerPublicKeyHex  string `json:"server_public_key_hex"`
	ServerSignatureHex  string `json:"server_signature_hex"`
	ServerFingerprint   string `json:"server_fingerprint"`
	Negative            struct {
		OtherExporterHex string `json:"other_exporter_hex"`
	} `json:"negative"`
}

func TestChannelBindingVector(t *testing.T) {
	var v channelBindingVector
	loadVectorFile(t, filepath.Join("..", "conformance", "channel_binding.json"), &v)

	label := make([]byte, len(v.ExporterLabelRaw))
	for i, b := range v.ExporterLabelRaw {
		label[i] = byte(b)
	}
	if string(label) != ExporterLabel || v.ExporterContext != nil || v.ExporterLen != ExporterLen || v.Tag != ChannelBindingTag {
		t.Fatal("exporter parameters or tag differ from the vector")
	}
	if api.ChannelBindingRoleServer.ToNumber() != v.Roles.Server || api.ChannelBindingRoleClient.ToNumber() != v.Roles.Client {
		t.Fatal("role numbers differ from the vector")
	}

	exporter := hexBytes(t, v.ExporterHex)
	if hex.EncodeToString(BindingPayload(v.Domain, api.ChannelBindingRoleServer, exporter)) != v.ServerPayloadHex {
		t.Error("server payload differs")
	}
	if hex.EncodeToString(BindingPayload(v.Domain, api.ChannelBindingRoleClient, exporter)) != v.ClientPayloadHex {
		t.Error("client payload differs")
	}
	request, err := api.EncodeChannelBindRequest(api.ChannelBindRequest{ClientProof: nil})
	if err != nil || hex.EncodeToString(request) != v.BindRequestCborHex {
		t.Errorf("bind request encodes as %x (%v), want %s", request, err, v.BindRequestCborHex)
	}

	response, err := api.DecodeChannelBindResponse(hexBytes(t, v.BindResponseCborHex))
	if err != nil {
		t.Fatalf("decode bind response: %v", err)
	}
	proof := response.ServerProof
	if response.ClientDomain != nil || proof.Domain != v.Domain || proof.Algorithm != api.KeyAlgorithmMlDsa65 ||
		hex.EncodeToString(proof.PublicKey) != v.ServerPublicKeyHex || hex.EncodeToString(proof.Signature) != v.ServerSignatureHex {
		t.Fatal("decoded bind response differs from the vector fields")
	}
	if Fingerprint(proof.PublicKey) != v.ServerFingerprint {
		t.Fatal("server fingerprint differs")
	}
	pinned := []string{v.ServerFingerprint}
	domain, err := VerifyChannelBindingProof(proof, api.ChannelBindingRoleServer, exporter, pinned)
	if err != nil || domain != v.Domain {
		t.Fatalf("vector proof does not verify: %v", err)
	}

	var tlsErr *TLSError
	if _, err := VerifyChannelBindingProof(proof, api.ChannelBindingRoleServer, hexBytes(t, v.Negative.OtherExporterHex), pinned); !errors.As(err, &tlsErr) {
		t.Errorf("relayed exporter accepted: %v", err)
	}
	asClient := proof
	asClient.Role = api.ChannelBindingRoleClient
	if _, err := VerifyChannelBindingProof(asClient, api.ChannelBindingRoleServer, exporter, pinned); !errors.As(err, &tlsErr) {
		t.Errorf("client-role proof accepted: %v", err)
	}
	if _, err := VerifyChannelBindingProof(asClient, api.ChannelBindingRoleClient, exporter, pinned); !errors.As(err, &tlsErr) {
		t.Errorf("server signature verified over the client payload: %v", err)
	}
	if _, err := VerifyChannelBindingProof(proof, api.ChannelBindingRoleServer, exporter, []string{Fingerprint([]byte("other key"))}); !errors.As(err, &tlsErr) {
		t.Errorf("unpinned key accepted: %v", err)
	}
}

// Ed25519 verifies only before ClassicalSunset; ML-DSA-65 verifies on both
// sides of it.
func TestClassicalSunsetForEd25519(t *testing.T) {
	message := []byte("sunset")
	edPriv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))
	edPub := []byte(edPriv.Public().(ed25519.PublicKey))
	edSig := ed25519.Sign(edPriv, message)

	seed := [32]byte{7}
	pqPub := mldsa65PublicKey(seed)
	pqSig, err := signMLDSA65(seed, message)
	if err != nil {
		t.Fatal(err)
	}

	before := ClassicalSunset.Add(-time.Second)
	after := ClassicalSunset
	if err := resolveAndVerifyAt(api.KeyAlgorithmEd25519, message, edSig, edPub, before); err != nil {
		t.Errorf("Ed25519 refused before the sunset: %v", err)
	}
	var le *LocalRpError
	if err := resolveAndVerifyAt(api.KeyAlgorithmEd25519, message, edSig, edPub, after); !errors.As(err, &le) || le.Kind != ErrKindUnsupportedAlgorithm {
		t.Errorf("Ed25519 at the sunset: want unsupported algorithm, got %v", err)
	}
	if err := resolveAndVerifyAt(api.KeyAlgorithmEd25519, []byte("other"), edSig, edPub, before); err == nil {
		t.Error("a bad Ed25519 signature verified before the sunset")
	}
	for _, at := range []time.Time{before, after} {
		if err := resolveAndVerifyAt(api.KeyAlgorithmMlDsa65, message, pqSig, pqPub, at); err != nil {
			t.Errorf("ML-DSA-65 refused at %v: %v", at, err)
		}
	}
	if ClassicalAcceptedAt(after) || !ClassicalAcceptedAt(before) {
		t.Error("ClassicalAcceptedAt does not match the sunset")
	}
}
