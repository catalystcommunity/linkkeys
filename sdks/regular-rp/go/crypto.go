package regularrp

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"golang.org/x/crypto/chacha20poly1305"

	api "github.com/catalystcommunity/linkkeys/sdks/regular-rp/go/generated"
)

// Crypto primitives this SDK needs. Mirrors crates/liblinkkeys/src/crypto.rs:
// the fingerprint, ML-DSA-65 signing and verification, the classical Ed25519
// path that stays until the classical sunset, the X-Wing KEM, and the
// KEM-based sealed box that application_keys::open_challenge uses.
//
// Libraries:
//
//   - ML-DSA-65 (FIPS 204) comes from github.com/cloudflare/circl. The Go
//     standard library has no public ML-DSA package (Go 1.26 keeps it in
//     crypto/internal).
//   - X-Wing (draft-connolly-cfrg-xwing-kem-06) is built here from the
//     standard library: crypto/mlkem (ML-KEM-768), crypto/ecdh (X25519) and
//     crypto/sha3. xwing_test.go proves it with the X-Wing known-answer
//     vectors in crates/liblinkkeys/tests/data/pq_known_answers.json.
//   - ChaCha20-Poly1305 comes from golang.org/x/crypto. AES-256-GCM, HKDF and
//     SHA-256 are standard library.

// Byte lengths of the post-quantum keys, signatures and ciphertexts
// (crates/liblinkkeys/src/crypto.rs).
const (
	// MlDsa65PublicKeySize is the length of an ML-DSA-65 public key.
	MlDsa65PublicKeySize = mldsa65.PublicKeySize
	// MlDsa65SignatureSize is the length of an ML-DSA-65 signature.
	MlDsa65SignatureSize = mldsa65.SignatureSize
	// XWingPublicKeySize is the length of an X-Wing public (encapsulation)
	// key: the ML-KEM-768 encapsulation key, then the X25519 public key.
	XWingPublicKeySize = mlkem.EncapsulationKeySize768 + 32
	// XWingCiphertextSize is the length of an X-Wing ciphertext: the
	// ML-KEM-768 ciphertext, then the X25519 ephemeral public key.
	XWingCiphertextSize = mlkem.CiphertextSize768 + 32
	// PrivateKeySeedSize is the length of every private key this SDK makes
	// or reads: the 32-byte seed. ML-DSA-65, X-Wing and Ed25519 all derive
	// the full key from it.
	PrivateKeySeedSize = 32
)

// ClassicalSunsetUnix is the end of the classical migration window,
// 2027-01-21T00:00:00Z (30 days after the post-quantum release). From this
// instant this SDK refuses every Ed25519 signature, and a classical key
// (Ed25519 or X25519) is no longer an acceptable existing key. Matches
// CLASSICAL_SUNSET_UNIX in crates/liblinkkeys/src/crypto.rs.
const ClassicalSunsetUnix int64 = 1_800_489_600

// ClassicalAcceptedAt reports whether classical (Ed25519) signatures are
// still accepted at now.
func ClassicalAcceptedAt(now time.Time) bool {
	return now.Unix() < ClassicalSunsetUnix
}

// Fingerprint is `sha256(public_key_bytes)`, lowercase hex — the canonical
// LinkKeys fingerprint format. Matches `liblinkkeys::crypto::fingerprint`
// exactly.
func Fingerprint(publicKeyBytes []byte) string {
	sum := sha256.Sum256(publicKeyBytes)
	return hex.EncodeToString(sum[:])
}

// PublicKeyLen is the expected public-key length of a key algorithm, or 0
// for an unknown algorithm.
func PublicKeyLen(algorithm api.KeyAlgorithm) int {
	switch algorithm {
	case AlgorithmMlDsa65:
		return MlDsa65PublicKeySize
	case AlgorithmXWing:
		return XWingPublicKeySize
	case AlgorithmEd25519, AlgorithmX25519:
		return 32
	}
	return 0
}

// isSigningAlgorithm reports whether a key of algorithm can sign.
func isSigningAlgorithm(algorithm api.KeyAlgorithm) bool {
	return algorithm == AlgorithmMlDsa65 || algorithm == AlgorithmEd25519
}

// isClassicalAlgorithm reports whether algorithm is from before the
// post-quantum migration.
func isClassicalAlgorithm(algorithm api.KeyAlgorithm) bool {
	return algorithm == AlgorithmEd25519 || algorithm == AlgorithmX25519
}

// ---------------------------------------------------------------------------
// Key generation
// ---------------------------------------------------------------------------

// GenerateSigningKeyPair makes a new ML-DSA-65 signing key pair. The private
// key is the 32-byte seed (FIPS 204 xi).
func GenerateSigningKeyPair() (publicKey []byte, seed [32]byte, err error) {
	if _, err = rand.Read(seed[:]); err != nil {
		return nil, seed, err
	}
	return mlDsa65PublicKey(seed), seed, nil
}

// SigningPublicKey derives the public key of a signing seed under algorithm
// (ML-DSA-65, or Ed25519 for a key from before the migration).
func SigningPublicKey(algorithm api.KeyAlgorithm, seed [32]byte) ([]byte, error) {
	switch algorithm {
	case AlgorithmMlDsa65:
		return mlDsa65PublicKey(seed), nil
	case AlgorithmEd25519:
		return []byte(ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey)), nil
	}
	return nil, unsupportedAlgorithm(algorithm)
}

// GenerateKemKeyPair makes a new X-Wing key pair. The private key is the
// 32-byte decapsulation seed. A dedicated encryption key, never derived from
// a signing key.
func GenerateKemKeyPair() (publicKey []byte, seed [32]byte, err error) {
	if _, err = rand.Read(seed[:]); err != nil {
		return nil, seed, err
	}
	key, err := newXWingKey(seed)
	if err != nil {
		return nil, seed, err
	}
	return key.publicKey(), seed, nil
}

// KemPublicKey derives the X-Wing public key of a KEM seed.
func KemPublicKey(seed [32]byte) ([]byte, error) {
	key, err := newXWingKey(seed)
	if err != nil {
		return nil, err
	}
	return key.publicKey(), nil
}

func mlDsa65PublicKey(seed [32]byte) []byte {
	pub, _ := mldsa65.NewKeyFromSeed(&seed)
	return pub.Bytes()
}

// ---------------------------------------------------------------------------
// Signing and verification
// ---------------------------------------------------------------------------

// unsupportedAlgorithmError says that a key algorithm cannot sign, is
// unknown, or is classical after the sunset. Callers that report the
// algorithm separately (claims.go) detect it with errors.As.
type unsupportedAlgorithmError struct{ label string }

func (e *unsupportedAlgorithmError) Error() string {
	return "unsupported signing algorithm: " + e.label
}

func unsupportedAlgorithm(algorithm api.KeyAlgorithm) error {
	return &unsupportedAlgorithmError{label: enumLabel(algorithm)}
}

// signWithAlgorithm signs message with the 32-byte seed privateKeyBytes.
// Mirrors `liblinkkeys::crypto::sign_with_algorithm`: ML-DSA-65 signs in
// hedged (randomized) mode with an empty context. Ed25519 still signs, only
// so that an application can authorize its post-quantum keys with its
// current classical quorum before the sunset; verifiers refuse it after.
func signWithAlgorithm(algorithm api.KeyAlgorithm, message []byte, privateKeyBytes []byte) ([]byte, error) {
	if len(privateKeyBytes) != PrivateKeySeedSize {
		return nil, &ApplicationKeyError{Kind: ErrCrypto, Detail: "invalid private key length"}
	}
	var seed [32]byte
	copy(seed[:], privateKeyBytes)
	switch algorithm {
	case AlgorithmMlDsa65:
		_, sk := mldsa65.NewKeyFromSeed(&seed)
		sig := make([]byte, mldsa65.SignatureSize)
		if err := mldsa65.SignTo(sk, message, nil, true, sig); err != nil {
			return nil, &ApplicationKeyError{Kind: ErrCrypto, Detail: "ML-DSA-65 signing failed: " + err.Error()}
		}
		return sig, nil
	case AlgorithmEd25519:
		return ed25519.Sign(ed25519.NewKeyFromSeed(seed[:]), message), nil
	}
	return nil, &ApplicationKeyError{Kind: ErrCrypto, Detail: unsupportedAlgorithm(algorithm).Error()}
}

// resolveAndVerify checks the wire algorithm and verifies a signature at the
// current instant. Mirrors `liblinkkeys::crypto::resolve_and_verify`: it
// refuses a key algorithm that cannot sign, and an Ed25519 signature after
// the classical sunset. The error is *unsupportedAlgorithmError or
// *ApplicationKeyError.
func resolveAndVerify(algorithm api.KeyAlgorithm, message, sig, pubKey []byte) error {
	return verifyWithAlgorithmAt(algorithm, message, sig, pubKey, time.Now())
}

// VerifySignature verifies signature over message with a public key of
// algorithm: ML-DSA-65 (pure, empty context), or Ed25519 until
// ClassicalSunsetUnix. Use it with an attestation from
// VerifiedApplicationKeySet.SigningKeyForUse:
// VerifySignature(key.Algorithm, key.PublicKey, message, signature).
func VerifySignature(algorithm api.KeyAlgorithm, publicKey, message, signature []byte) error {
	return resolveAndVerify(algorithm, message, signature, publicKey)
}

// verifyWithAlgorithmAt is resolveAndVerify at an explicit instant now.
func verifyWithAlgorithmAt(algorithm api.KeyAlgorithm, message, sig, pubKey []byte, now time.Time) error {
	badSignature := &ApplicationKeyError{Kind: ErrCrypto, Detail: "signature verification failed"}
	switch algorithm {
	case AlgorithmMlDsa65:
		if len(pubKey) != mldsa65.PublicKeySize || len(sig) != mldsa65.SignatureSize {
			return badSignature
		}
		var pk mldsa65.PublicKey
		if err := pk.UnmarshalBinary(pubKey); err != nil {
			return badSignature
		}
		if !mldsa65.Verify(&pk, message, nil, sig) {
			return badSignature
		}
		return nil
	case AlgorithmEd25519:
		if !ClassicalAcceptedAt(now) {
			return &unsupportedAlgorithmError{label: "ed25519 (classical sunset passed)"}
		}
		if len(pubKey) != ed25519.PublicKeySize {
			return badSignature
		}
		if !ed25519.Verify(ed25519.PublicKey(pubKey), message, sig) {
			return badSignature
		}
		return nil
	}
	return unsupportedAlgorithm(algorithm)
}

// ---------------------------------------------------------------------------
// X-Wing (draft-connolly-cfrg-xwing-kem-06)
// ---------------------------------------------------------------------------

// xWingLabel is the X-Wing combiner label: the ASCII art `\./` `/^\`.
const xWingLabel = "\\./" + "/^\\"

// xWingKey is an expanded X-Wing decapsulation key.
type xWingKey struct {
	mlkem  *mlkem.DecapsulationKey768
	x25519 *ecdh.PrivateKey
}

// newXWingKey expands a 32-byte X-Wing seed: SHAKE256(seed, 96) gives the
// 64-byte ML-KEM-768 seed (d || z) and the 32-byte X25519 private key.
func newXWingKey(seed [32]byte) (*xWingKey, error) {
	expanded := sha3.SumSHAKE256(seed[:], 96)
	dk, err := mlkem.NewDecapsulationKey768(expanded[:64])
	if err != nil {
		return nil, err
	}
	sk, err := ecdh.X25519().NewPrivateKey(expanded[64:96])
	if err != nil {
		return nil, err
	}
	return &xWingKey{mlkem: dk, x25519: sk}, nil
}

func (k *xWingKey) publicKey() []byte {
	out := make([]byte, 0, XWingPublicKeySize)
	out = append(out, k.mlkem.EncapsulationKey().Bytes()...)
	return append(out, k.x25519.PublicKey().Bytes()...)
}

// xWingCombine is the X-Wing combiner:
// SHA3-256(ss_M || ss_X || ct_X || pk_X || label).
func xWingCombine(ssM, ssX, ctX, pkX []byte) []byte {
	h := sha3.New256()
	h.Write(ssM)
	h.Write(ssX)
	h.Write(ctX)
	h.Write(pkX)
	h.Write([]byte(xWingLabel))
	return h.Sum(nil)
}

// decapsulate opens an X-Wing ciphertext. It refuses a non-contributory
// X25519 part (an all-zero X25519 shared secret), like the Rust
// `DecapsulationKeyRejectNonContrib`.
func (k *xWingKey) decapsulate(ciphertext []byte) ([]byte, error) {
	if len(ciphertext) != XWingCiphertextSize {
		return nil, fmt.Errorf("invalid X-Wing ciphertext length %d", len(ciphertext))
	}
	ctM, ctX := ciphertext[:mlkem.CiphertextSize768], ciphertext[mlkem.CiphertextSize768:]
	ssM, err := k.mlkem.Decapsulate(ctM)
	if err != nil {
		return nil, err
	}
	peer, err := ecdh.X25519().NewPublicKey(ctX)
	if err != nil {
		return nil, err
	}
	// crypto/ecdh returns an error for an all-zero (low-order) result.
	ssX, err := k.x25519.ECDH(peer)
	if err != nil {
		return nil, fmt.Errorf("non-contributory KEM ciphertext")
	}
	return xWingCombine(ssM, ssX, ctX, k.x25519.PublicKey().Bytes()), nil
}

// ---------------------------------------------------------------------------
// The KEM sealed box — recipient side
// ---------------------------------------------------------------------------

// aeadSuiteTextID maps an AeadSuite wire number to the suite's text id. The
// sealed-box KDF context binds the text id, not the number.
func aeadSuiteTextID(number uint64) (string, bool) {
	switch number {
	case uint64(api.AeadSuiteAes256Gcm):
		return "aes-256-gcm", true
	case uint64(api.AeadSuiteChacha20Poly1305):
		return "chacha20-poly1305", true
	}
	return "", false
}

// sealedBoxTag is SEALED_BOX_TAG from crates/liblinkkeys/src/crypto.rs.
const sealedBoxTag = "linkkeys-sealed-box-v1alpha"

// kemBoxKDF derives the AEAD key of a KEM box via HKDF-SHA256 (no salt), and
// returns the context bytes that double as AEAD associated data. Layout:
// `tag || suite_id_utf8 || kem_id_utf8 || kem_ciphertext || recipient_public`.
// Mirrors `liblinkkeys::crypto::kem_box_kdf` exactly.
func kemBoxKDF(tag, suite string, kem api.KeyAlgorithm, kemCiphertext, recipientPublic, sharedSecret []byte) (key []byte, context []byte, err error) {
	kemID := enumLabel(kem)
	context = make([]byte, 0, len(tag)+len(suite)+len(kemID)+len(kemCiphertext)+len(recipientPublic))
	context = append(context, tag...)
	context = append(context, suite...)
	context = append(context, kemID...)
	context = append(context, kemCiphertext...)
	context = append(context, recipientPublic...)
	key, err = hkdf.Key(sha256.New, sharedSecret, nil, string(context), 32)
	if err != nil {
		return nil, nil, err
	}
	return key, context, nil
}

func newAEAD(suite string, key []byte) (cipher.AEAD, error) {
	switch suite {
	case "aes-256-gcm":
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(block)
	case "chacha20-poly1305":
		return chacha20poly1305.New(key)
	}
	return nil, fmt.Errorf("unsupported AEAD suite: %s", suite)
}

// sealedBoxDecrypt opens a KEM sealed box addressed to the KEM seed
// recipientSeed. Mirrors `liblinkkeys::crypto::sealed_box_decrypt`. kem and
// suite come from the wire; a mismatch fails the KDF and AAD binding.
func sealedBoxDecrypt(kem api.KeyAlgorithm, kemCiphertext, nonce, ciphertext []byte, recipientSeed [32]byte, suite string) ([]byte, error) {
	if kem != AlgorithmXWing {
		return nil, &ApplicationKeyError{Kind: ErrCrypto, Detail: "unsupported sealed box KEM: " + enumLabel(kem)}
	}
	if len(nonce) != 12 {
		return nil, &ApplicationKeyError{Kind: ErrCrypto, Detail: "invalid nonce length"}
	}
	key, err := newXWingKey(recipientSeed)
	if err != nil {
		return nil, &ApplicationKeyError{Kind: ErrCrypto, Detail: "invalid recipient key: " + err.Error()}
	}
	sharedSecret, err := key.decapsulate(kemCiphertext)
	if err != nil {
		return nil, &ApplicationKeyError{Kind: ErrCrypto, Detail: "KEM decapsulation failed: " + err.Error()}
	}
	aeadKey, aad, err := kemBoxKDF(sealedBoxTag, suite, kem, kemCiphertext, key.publicKey(), sharedSecret)
	if err != nil {
		return nil, &ApplicationKeyError{Kind: ErrCrypto, Detail: "HKDF derivation failed: " + err.Error()}
	}
	aead, err := newAEAD(suite, aeadKey)
	if err != nil {
		return nil, &ApplicationKeyError{Kind: ErrCrypto, Detail: err.Error()}
	}
	plaintext, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, &ApplicationKeyError{Kind: ErrCrypto, Detail: "decryption failed: " + err.Error()}
	}
	return plaintext, nil
}
