package regularrp

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"golang.org/x/crypto/chacha20poly1305"

	api "github.com/catalystcommunity/linkkeys/sdks/regular-rp/go/generated"
)

// Known-answer tests for the post-quantum primitives, from
// crates/liblinkkeys/tests/data/pq_known_answers.json (NIST ACVP ML-DSA-65
// vectors and the draft-connolly-cfrg-xwing-kem-06 X-Wing vectors), plus the
// sealing side of the sealed challenge, which this SDK needs only in tests.

type pqKnownAnswers struct {
	MlDsa65Keygen struct {
		Cases []struct {
			TcID int    `json:"tcId"`
			Seed string `json:"seed"`
			Pk   string `json:"pk"`
		} `json:"cases"`
	} `json:"ml_dsa_65_keygen"`
	MlDsa65Sigver struct {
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
			Pk    string `json:"pk"`
			Eseed string `json:"eseed"`
			Ct    string `json:"ct"`
			Ss    string `json:"ss"`
		} `json:"cases"`
	} `json:"x_wing"`
}

func loadPQKnownAnswers(t *testing.T) pqKnownAnswers {
	t.Helper()
	path := filepath.Join("..", "..", "..", "crates", "liblinkkeys", "tests", "data", "pq_known_answers.json")
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var out pqKnownAnswers
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("parse %s: %v", path, err)
	}
	return out
}

func hexBytes(t *testing.T, s string) []byte {
	t.Helper()
	return mustHex(t, strings.ToLower(s))
}

// xWingEncapsulateDeterministic is X-Wing encapsulation with the 64-byte
// eseed of the draft: eseed[0:32] is the ML-KEM-768 randomness, eseed[32:64]
// the X25519 ephemeral private key. Test-only: crypto/mlkem/mlkemtest is
// for known-answer tests, and this SDK never seals in production.
func xWingEncapsulateDeterministic(t *testing.T, publicKey, eseed []byte) (ciphertext, sharedSecret []byte) {
	t.Helper()
	if len(publicKey) != XWingPublicKeySize || len(eseed) != 64 {
		t.Fatalf("bad X-Wing encapsulation input lengths %d, %d", len(publicKey), len(eseed))
	}
	pkM, pkX := publicKey[:mlkem.EncapsulationKeySize768], publicKey[mlkem.EncapsulationKeySize768:]
	ek, err := mlkem.NewEncapsulationKey768(pkM)
	if err != nil {
		t.Fatalf("ML-KEM key: %v", err)
	}
	ssM, ctM, err := mlkemtest.Encapsulate768(ek, eseed[:32])
	if err != nil {
		t.Fatalf("ML-KEM encapsulate: %v", err)
	}
	ephemeral, err := ecdh.X25519().NewPrivateKey(eseed[32:64])
	if err != nil {
		t.Fatalf("X25519 key: %v", err)
	}
	peer, err := ecdh.X25519().NewPublicKey(pkX)
	if err != nil {
		t.Fatalf("X25519 public key: %v", err)
	}
	ssX, err := ephemeral.ECDH(peer)
	if err != nil {
		t.Fatalf("X25519: %v", err)
	}
	ctX := ephemeral.PublicKey().Bytes()
	return append(append([]byte(nil), ctM...), ctX...), xWingCombine(ssM, ssX, ctX, pkX)
}

// sealChallengeForTest is the home domain's seal_challenge_with_randomness
// (chacha20-poly1305, X-Wing), for tests only.
func sealChallengeForTest(t *testing.T, nonce, recipientPublic, kemRandomness, aeadNonce []byte) []byte {
	t.Helper()
	kemCiphertext, sharedSecret := xWingEncapsulateDeterministic(t, recipientPublic, kemRandomness)
	key, aad, err := kemBoxKDF(sealedBoxTag, "chacha20-poly1305", AlgorithmXWing, kemCiphertext, recipientPublic, sharedSecret)
	if err != nil {
		t.Fatalf("kdf: %v", err)
	}
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		t.Fatalf("aead: %v", err)
	}
	ciphertext := aead.Seal(nil, aeadNonce, nonce, aad)
	return cborTuple(
		cborInt(int64(api.AeadSuiteChacha20Poly1305)),
		cborInt(AlgorithmXWing.ToNumber()),
		cborBytesVal(kemCiphertext),
		cborBytesVal(aeadNonce),
		cborBytesVal(ciphertext),
	)
}

func TestXWingKnownAnswers(t *testing.T) {
	kat := loadPQKnownAnswers(t)
	if len(kat.XWing.Cases) == 0 {
		t.Fatal("no X-Wing vectors")
	}
	for i, c := range kat.XWing.Cases {
		seed := [32]byte(hexBytes(t, c.Seed))
		pub := must[[]byte](t)(KemPublicKey(seed))
		if !bytes.Equal(pub, hexBytes(t, c.Pk)) {
			t.Errorf("case %d: public key differs", i)
		}
		ct, ss := xWingEncapsulateDeterministic(t, pub, hexBytes(t, c.Eseed))
		if !bytes.Equal(ct, hexBytes(t, c.Ct)) || !bytes.Equal(ss, hexBytes(t, c.Ss)) {
			t.Errorf("case %d: encapsulation differs", i)
		}
		key := must[*xWingKey](t)(newXWingKey(seed))
		got := must[[]byte](t)(key.decapsulate(hexBytes(t, c.Ct)))
		if !bytes.Equal(got, hexBytes(t, c.Ss)) {
			t.Errorf("case %d: decapsulation differs", i)
		}
	}
}

// A ciphertext whose X25519 part is a low-order point (all zero) is refused,
// like the Rust DecapsulationKeyRejectNonContrib.
func TestXWingRefusesNonContributoryCiphertext(t *testing.T) {
	pub, seed, err := GenerateKemKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	ct, _ := xWingEncapsulateDeterministic(t, pub, bytes.Repeat([]byte{7}, 64))
	copy(ct[mlkem.CiphertextSize768:], make([]byte, 32))
	key := must[*xWingKey](t)(newXWingKey(seed))
	if _, err := key.decapsulate(ct); err == nil {
		t.Fatal("a non-contributory X25519 part was accepted")
	}
	if _, err := key.decapsulate(ct[:len(ct)-1]); err == nil {
		t.Fatal("a short ciphertext was accepted")
	}
}

func TestMlDsa65KnownAnswers(t *testing.T) {
	kat := loadPQKnownAnswers(t)
	for _, c := range kat.MlDsa65Keygen.Cases {
		pub := must[[]byte](t)(SigningPublicKey(AlgorithmMlDsa65, [32]byte(hexBytes(t, c.Seed))))
		if !bytes.Equal(pub, hexBytes(t, c.Pk)) {
			t.Errorf("keygen %d: public key differs", c.TcID)
		}
	}
	for _, c := range kat.MlDsa65Sigver.Cases {
		var pk mldsa65.PublicKey
		if err := pk.UnmarshalBinary(hexBytes(t, c.Pk)); err != nil {
			t.Fatalf("sigver %d: public key: %v", c.TcID, err)
		}
		got := mldsa65.Verify(&pk, hexBytes(t, c.Message), hexBytes(t, c.Context), hexBytes(t, c.Signature))
		if want := c.TestPassed; got != want {
			t.Errorf("sigver %d: verify = %v, want %v", c.TcID, got, want)
		}
	}
}

// Production signing is hedged: two signatures of one message differ, and
// both verify. The empty context is part of the signature: a signature with
// another context does not verify.
func TestMlDsa65SigningIsHedged(t *testing.T) {
	pub, priv := seededMlDsaKey(9)
	msg := []byte("message")
	a, b := testSign(priv, msg), testSign(priv, msg)
	if bytes.Equal(a, b) {
		t.Fatal("two hedged signatures are equal")
	}
	for _, sig := range [][]byte{a, b, signDeterministic(t, priv.Seed(), msg)} {
		if err := resolveAndVerify(AlgorithmMlDsa65, msg, sig, pub); err != nil {
			t.Fatalf("verify: %v", err)
		}
	}
	_, sk := mldsa65.NewKeyFromSeed((*[32]byte)(priv.Seed()))
	withContext := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(sk, msg, []byte("ctx"), false, withContext); err != nil {
		t.Fatal(err)
	}
	if resolveAndVerify(AlgorithmMlDsa65, msg, withContext, pub) == nil {
		t.Fatal("a signature with a context verified")
	}
	if err := VerifySignature(AlgorithmMlDsa65, pub, msg, a); err != nil {
		t.Fatalf("VerifySignature: %v", err)
	}
	if VerifySignature(AlgorithmMlDsa65, pub, []byte("other"), a) == nil {
		t.Fatal("VerifySignature accepted another message")
	}
	if resolveAndVerify(AlgorithmMlDsa65, msg, a[:len(a)-1], pub) == nil {
		t.Fatal("a short signature verified")
	}
	if resolveAndVerify(AlgorithmXWing, msg, a, pub) == nil {
		t.Fatal("an X-Wing algorithm verified a signature")
	}
}

// Ed25519 verifies only before the classical sunset.
func TestClassicalSignaturesStopAtTheSunset(t *testing.T) {
	seed := bytes.Repeat([]byte{1}, 32)
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	msg := []byte("m")
	sig := must[[]byte](t)(signWithAlgorithm(AlgorithmEd25519, msg, seed))
	sunset := time.Unix(ClassicalSunsetUnix, 0)
	if err := verifyWithAlgorithmAt(AlgorithmEd25519, msg, sig, pub, sunset.Add(-time.Second)); err != nil {
		t.Fatalf("before the sunset: %v", err)
	}
	if err := verifyWithAlgorithmAt(AlgorithmEd25519, msg, sig, pub, sunset); err == nil {
		t.Fatal("an Ed25519 signature verified at the sunset")
	}
	if ClassicalAcceptedAt(sunset) || !ClassicalAcceptedAt(sunset.Add(-time.Second)) {
		t.Fatal("ClassicalAcceptedAt has the wrong boundary")
	}
	// An existing classical key has an acceptable shape only before the
	// sunset.
	if err := checkKeyShapeAt(KeyUsageSign, AlgorithmEd25519, pub, Fingerprint(pub), sunset.Add(-time.Second)); err != nil {
		t.Fatalf("classical key shape before the sunset: %v", err)
	}
	if err := checkKeyShapeAt(KeyUsageSign, AlgorithmEd25519, pub, Fingerprint(pub), sunset); err == nil {
		t.Fatal("classical key shape accepted at the sunset")
	}
}

func TestKeyShapeLengths(t *testing.T) {
	signPub, _ := seededMlDsaKey(1)
	kemPub := must[[]byte](t)(KemPublicKey([32]byte(bytes.Repeat([]byte{2}, 32))))
	if len(signPub) != MlDsa65PublicKeySize || len(kemPub) != XWingPublicKeySize {
		t.Fatalf("key sizes %d, %d", len(signPub), len(kemPub))
	}
	if err := CheckKeyShape(KeyUsageSign, AlgorithmMlDsa65, signPub, Fingerprint(signPub)); err != nil {
		t.Fatal(err)
	}
	if err := CheckKeyShape(KeyUsageAgree, AlgorithmXWing, kemPub, Fingerprint(kemPub)); err != nil {
		t.Fatal(err)
	}
	for name, err := range map[string]error{
		"short ML-DSA key":     CheckKeyShape(KeyUsageSign, AlgorithmMlDsa65, signPub[1:], Fingerprint(signPub[1:])),
		"long X-Wing key":      CheckKeyShape(KeyUsageAgree, AlgorithmXWing, append(kemPub, 0), Fingerprint(append(kemPub, 0))),
		"X-Wing as a sign key": CheckKeyShape(KeyUsageSign, AlgorithmXWing, kemPub, Fingerprint(kemPub)),
		"ML-DSA as agree key":  CheckKeyShape(KeyUsageAgree, AlgorithmMlDsa65, signPub, Fingerprint(signPub)),
	} {
		if err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// The sealing side, built here from the vector's published randomness, makes
// exactly the vector's sealed bytes. This checks the X-Wing encapsulation,
// the KDF context, the AAD, and the five-element layout together.
func TestSealedChallengeBytesMatchTheVector(t *testing.T) {
	var f struct {
		NonceHex         string `json:"nonce_hex"`
		KemRandomnessHex string `json:"kem_randomness_hex"`
		AeadNonceHex     string `json:"aead_nonce_hex"`
		KemCiphertextHex string `json:"kem_ciphertext_hex"`
		SealedCborHex    string `json:"sealed_cbor_hex"`
		Recipient        struct {
			PublicKeyHex string `json:"public_key_hex"`
			SeedHex      string `json:"seed_hex"`
		} `json:"recipient"`
	}
	loadVectorFile(t, conformanceDir(t), "application_key_sealed_challenge.json", &f)
	pub := mustHex(t, f.Recipient.PublicKeyHex)
	if derived := must[[]byte](t)(KemPublicKey([32]byte(mustHex(t, f.Recipient.SeedHex)))); !bytes.Equal(derived, pub) {
		t.Fatal("the recipient public key does not derive from its seed")
	}
	sealed := sealChallengeForTest(t, mustHex(t, f.NonceHex), pub, mustHex(t, f.KemRandomnessHex), mustHex(t, f.AeadNonceHex))
	if hex.EncodeToString(sealed) != f.SealedCborHex {
		t.Fatal("sealed challenge bytes differ from the vector")
	}
	got := must[[]byte](t)(OpenChallenge(sealed, [32]byte(mustHex(t, f.Recipient.SeedHex))))
	if !bytes.Equal(got, mustHex(t, f.NonceHex)) {
		t.Fatal("the opened nonce differs")
	}
	// The same box under the aes-256-gcm suite number does not open: the
	// suite is bound into the KDF and the AAD.
	relabeled := append([]byte(nil), sealed...)
	relabeled[1] = byte(api.AeadSuiteAes256Gcm)
	if _, err := OpenChallenge(relabeled, [32]byte(mustHex(t, f.Recipient.SeedHex))); err == nil {
		t.Fatal("a relabeled suite opened")
	}
}
