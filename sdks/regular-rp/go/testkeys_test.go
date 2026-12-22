package regularrp

import (
	"bytes"
	"crypto/rand"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

// Test-only ML-DSA-65 keys. Every test key is ML-DSA-65, the current signing
// algorithm, so no test depends on the classical sunset. Tests that check
// the classical path build Ed25519 keys on purpose.

// mlDsaPrivateKey is a test ML-DSA-65 private key: its 32-byte seed.
type mlDsaPrivateKey struct{ seed [32]byte }

// Seed is the 32-byte private seed, the form ApplicationSigner takes.
func (k mlDsaPrivateKey) Seed() []byte { return append([]byte(nil), k.seed[:]...) }

// newMlDsaKey makes a random test ML-DSA-65 key pair.
func newMlDsaKey(t *testing.T) ([]byte, mlDsaPrivateKey) {
	t.Helper()
	var k mlDsaPrivateKey
	if _, err := rand.Read(k.seed[:]); err != nil {
		t.Fatalf("random seed: %v", err)
	}
	return mlDsa65PublicKey(k.seed), k
}

// seededMlDsaKey makes the test ML-DSA-65 key pair of a seed of 32 equal
// bytes, as the Rust tests do (`keypair_from_seed(MlDsa65, &[seed; 32])`).
func seededMlDsaKey(seed byte) ([]byte, mlDsaPrivateKey) {
	var k mlDsaPrivateKey
	copy(k.seed[:], bytes.Repeat([]byte{seed}, 32))
	return mlDsa65PublicKey(k.seed), k
}

// testSign signs message with a test key in hedged mode.
func testSign(k mlDsaPrivateKey, message []byte) []byte {
	sig, err := signWithAlgorithm(AlgorithmMlDsa65, message, k.seed[:])
	if err != nil {
		panic(err)
	}
	return sig
}

// signDeterministic signs with the FIPS 204 deterministic variant (rnd = 32
// zero bytes), the mode the conformance-vector generators use. Production
// code signs hedged; only tests compare exact signature bytes.
func signDeterministic(t *testing.T, seed []byte, message []byte) []byte {
	t.Helper()
	if len(seed) != 32 {
		t.Fatalf("seed must be 32 bytes, got %d", len(seed))
	}
	_, sk := mldsa65.NewKeyFromSeed((*[32]byte)(seed))
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(sk, message, nil, false, sig); err != nil {
		t.Fatalf("sign: %v", err)
	}
	return sig
}

// assertHedgedSignature checks one signature that this SDK made in hedged
// mode against a conformance vector that the generator signed with the
// deterministic variant. It verifies the hedged signature over input, then
// puts the deterministic signature by seed in its place and requires the
// re-encoded structure to equal want byte for byte. Thus the unsigned bytes
// agree with Rust, and so does the ML-DSA-65 signing itself.
func assertHedgedSignature(t *testing.T, what string, sig *[]byte, input, seed []byte, encode func() ([]byte, error), want []byte) {
	t.Helper()
	pub := mlDsa65PublicKey([32]byte(seed))
	if err := resolveAndVerify(AlgorithmMlDsa65, input, *sig, pub); err != nil {
		t.Errorf("%s: the hedged signature does not verify: %v", what, err)
	}
	*sig = signDeterministic(t, seed, input)
	got, err := encode()
	if err != nil {
		t.Fatalf("%s: encode: %v", what, err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s: bytes with the deterministic signature differ from the vector", what)
	}
}
