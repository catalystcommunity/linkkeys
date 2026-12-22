package localrp

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha3"
	"encoding/hex"
	"fmt"
	"time"

	"github.com/cloudflare/circl/kem/xwing"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"golang.org/x/crypto/chacha20poly1305"

	api "github.com/catalystcommunity/linkkeys/sdks/local-rp/go/generated"
)

// Crypto primitives this SDK needs: ML-DSA-65 signatures and the X-Wing KEM
// from github.com/cloudflare/circl (Go 1.26 has no ML-DSA and no X-Wing
// primitive), AES-256-GCM via crypto/aes+cipher, crypto/hkdf, crypto/sha3,
// crypto/ed25519 for classical verification before the sunset, and
// golang.org/x/crypto/chacha20poly1305 for the optional second AEAD suite
// (see go.mod for the dependency justification).
//
// This mirrors crates/liblinkkeys/src/crypto.rs's fingerprint/keypair/AEAD
// helpers and crates/liblinkkeys/src/local_rp.rs's callback-box KDF —
// deliberately only the subset the local-RP protocol needs (this SDK does not
// need the generic sealed_box_encrypt/decrypt, password hashing, or
// private-key-at-rest encryption liblinkkeys also has, since those aren't
// part of the local-RP wire protocol).

// randomBytes fills b with cryptographically secure random bytes.
func randomBytes(b []byte) error {
	_, err := rand.Read(b)
	return err
}

// Fingerprint is `sha256(public_key_bytes)`, lowercase hex — the canonical
// LinkKeys fingerprint format used everywhere (DNS `fp=` records, channel
// binding keys, local RP identity). Matches `liblinkkeys::crypto::fingerprint`
// exactly.
func Fingerprint(publicKeyBytes []byte) string {
	sum := sha256.Sum256(publicKeyBytes)
	return hex.EncodeToString(sum[:])
}

// Key and signature sizes of the post-quantum suite
// (docs/post-quantum-migration.md §1). Every private key is its 32-byte seed.
const (
	MLDSA65PublicKeySize = mldsa65.PublicKeySize // 1952
	MLDSA65SignatureSize = mldsa65.SignatureSize // 3309
	XWingPublicKeySize   = xwing.PublicKeySize   // 1216
	XWingCiphertextSize  = xwing.CiphertextSize  // 1120
	PrivateKeySeedSize   = 32
)

// ClassicalSunset is the end of the classical migration window,
// 2027-01-21T00:00:00Z (liblinkkeys::crypto::CLASSICAL_SUNSET_UNIX). From this
// instant no verifier accepts an Ed25519 signature.
var ClassicalSunset = time.Unix(1_800_489_600, 0).UTC()

// ClassicalAcceptedAt reports whether Ed25519 signatures are still accepted
// at now.
func ClassicalAcceptedAt(now time.Time) bool {
	return now.Before(ClassicalSunset)
}

// mldsa65PublicKey derives the ML-DSA-65 public key of a 32-byte seed
// (FIPS 204 ML-DSA.KeyGen_internal with xi = seed).
func mldsa65PublicKey(seed [32]byte) []byte {
	pk, _ := mldsa65.NewKeyFromSeed(&seed)
	return pk.Bytes()
}

// generateMLDSA65Keypair makes a new ML-DSA-65 key pair. Returns the public
// key (1952 bytes) and the 32-byte seed, which is the private key.
func generateMLDSA65Keypair() (pub []byte, seed [32]byte, err error) {
	if err := randomBytes(seed[:]); err != nil {
		return nil, seed, err
	}
	return mldsa65PublicKey(seed), seed, nil
}

// signMLDSA65 signs message with the ML-DSA-65 key of seed: FIPS 204 pure
// ML-DSA.Sign, empty context, hedged (fresh randomness for each signature).
func signMLDSA65(seed [32]byte, message []byte) ([]byte, error) {
	_, sk := mldsa65.NewKeyFromSeed(&seed)
	sig := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(sk, message, nil, true, sig); err != nil {
		return nil, err
	}
	return sig, nil
}

// verifyMLDSA65 verifies a pure ML-DSA-65 signature with an empty context.
// Returns false (never panics) for a malformed key or signature.
func verifyMLDSA65(pub, message, sig []byte) bool {
	if len(pub) != mldsa65.PublicKeySize || len(sig) != mldsa65.SignatureSize {
		return false
	}
	var pk mldsa65.PublicKey
	if err := pk.UnmarshalBinary(pub); err != nil {
		return false
	}
	return mldsa65.Verify(&pk, message, nil, sig)
}

// verifyEd25519 verifies a classical Ed25519 signature. Returns false (never
// panics) for a malformed public key. Callers go through resolveAndVerifyAt,
// which applies the classical sunset.
func verifyEd25519(pub []byte, message, sig []byte) bool {
	if len(pub) != ed25519.PublicKeySize {
		return false
	}
	return ed25519.Verify(ed25519.PublicKey(pub), message, sig)
}

// keyAlgorithmLabel is a key algorithm's label for error details; an
// unknown number is shown as its decimal value.
func keyAlgorithmLabel(algorithm api.KeyAlgorithm) string {
	if text, err := algorithm.MarshalText(); err == nil {
		return string(text)
	}
	return fmt.Sprintf("%d", int64(algorithm))
}

// resolveAndVerify is resolveAndVerifyAt at the current time.
func resolveAndVerify(algorithm api.KeyAlgorithm, message, sig, pubKey []byte) error {
	return resolveAndVerifyAt(algorithm, message, sig, pubKey, time.Now())
}

// resolveAndVerifyAt resolves a wire algorithm and verifies a signature,
// returning a *LocalRpError classifying the failure. Mirrors
// liblinkkeys::crypto::verify_with_algorithm_at: ML-DSA-65 always; Ed25519
// only before ClassicalSunset (a domain that has not finished its migration
// still signs with Ed25519); a KEM key algorithm never signs.
func resolveAndVerifyAt(algorithm api.KeyAlgorithm, message, sig, pubKey []byte, now time.Time) error {
	var ok bool
	switch algorithm {
	case api.KeyAlgorithmMlDsa65:
		ok = verifyMLDSA65(pubKey, message, sig)
	case api.KeyAlgorithmEd25519:
		if !ClassicalAcceptedAt(now) {
			return &LocalRpError{Kind: ErrKindUnsupportedAlgorithm, Detail: "ed25519 (classical sunset passed)"}
		}
		ok = verifyEd25519(pubKey, message, sig)
	default:
		return &LocalRpError{Kind: ErrKindUnsupportedAlgorithm, Detail: keyAlgorithmLabel(algorithm)}
	}
	if !ok {
		return &LocalRpError{Kind: ErrKindSignatureInvalid}
	}
	return nil
}

// xwingPublicKey derives the X-Wing public key of a 32-byte seed
// (draft-connolly-cfrg-xwing-kem: the seed is the private key).
func xwingPublicKey(seed [32]byte) []byte {
	_, pk := xwing.DeriveKeyPairPacked(seed[:])
	return pk
}

// generateXWingKeypair makes a new X-Wing encryption key pair — a *separate*
// key from any signing key, never derived from it (design doc: "Encryption
// Key Is Separate, Not Derived"). Returns the 32-byte seed (the private key)
// and the public key (1216 bytes).
func generateXWingKeypair() (seed [32]byte, pub []byte, err error) {
	if err := randomBytes(seed[:]); err != nil {
		return seed, nil, err
	}
	return seed, xwingPublicKey(seed), nil
}

// xwingEncapsulate encapsulates to an X-Wing public key with the 64 bytes of
// randomness eseed. Returns the ciphertext (1120 bytes) and the 32-byte shared
// secret.
func xwingEncapsulate(recipientPublic []byte, eseed [64]byte) (ct, ss []byte, err error) {
	if len(recipientPublic) != xwing.PublicKeySize {
		return nil, nil, fmt.Errorf("x_wing public key must be %d bytes, got %d", xwing.PublicKeySize, len(recipientPublic))
	}
	ss, ct, err = xwing.Encapsulate(recipientPublic, eseed[:])
	if err != nil {
		return nil, nil, err
	}
	return ct, ss, nil
}

// xwingDecapsulate decapsulates ct with the X-Wing key of seed. Returns the
// shared secret and the recipient public key (for the KDF context).
//
// It refuses a non-contributory ciphertext: one whose X25519 part gives an
// all-zero X25519 shared secret (liblinkkeys uses
// x_wing::DecapsulationKeyRejectNonContrib). The X25519 private key is
// SHAKE256(seed, 96)[64:96], as in the draft's key derivation; Go's
// crypto/ecdh returns an error for an all-zero X25519 result.
func xwingDecapsulate(ct []byte, seed [32]byte) (ss, recipientPublic []byte, err error) {
	if len(ct) != xwing.CiphertextSize {
		return nil, nil, fmt.Errorf("x_wing ciphertext must be %d bytes, got %d", xwing.CiphertextSize, len(ct))
	}
	expanded := sha3.SumSHAKE256(seed[:], 96)
	xPriv, err := ecdh.X25519().NewPrivateKey(expanded[64:96])
	if err != nil {
		return nil, nil, err
	}
	xPeer, err := ecdh.X25519().NewPublicKey(ct[xwing.CiphertextSize-32:])
	if err != nil {
		return nil, nil, err
	}
	if _, err := xPriv.ECDH(xPeer); err != nil {
		return nil, nil, fmt.Errorf("non-contributory KEM ciphertext")
	}
	return xwing.Decapsulate(ct, seed[:]), xwingPublicKey(seed), nil
}

// AeadSuite is the negotiated AEAD suite registry (design doc, Wire
// Precision "AEAD suite registry"). It is the generated api.AeadSuite
// named-number enum: on the wire a suite is a CBOR unsigned integer
// (aes-256-gcm=1, chacha20-poly1305=2). The callback-box KDF context still
// binds the suite's text id (see AeadSuiteKDFLabel). Mirrors
// `liblinkkeys::crypto::AeadSuite`.
type AeadSuite = api.AeadSuite

const (
	// AeadSuiteAES256GCM is the mandatory-to-implement baseline.
	AeadSuiteAES256GCM = api.AeadSuiteAes256Gcm
	// AeadSuiteChaCha20Poly1305 is the optional second suite.
	AeadSuiteChaCha20Poly1305 = api.AeadSuiteChacha20Poly1305
)

// AeadSuiteKDFLabel returns the exact, case-sensitive text id the
// callback-box KDF context binds for suite ("aes-256-gcm",
// "chacha20-poly1305"). Returns false for a value outside the registry.
func AeadSuiteKDFLabel(suite AeadSuite) (string, bool) {
	switch suite {
	case AeadSuiteAES256GCM:
		return "aes-256-gcm", true
	case AeadSuiteChaCha20Poly1305:
		return "chacha20-poly1305", true
	default:
		return "", false
	}
}

// ParseAeadSuite parses a suite text id ("aes-256-gcm",
// "chacha20-poly1305"). Exact match only, never case-folded. Returns false
// for an id outside the registry.
func ParseAeadSuite(s string) (AeadSuite, bool) {
	switch s {
	case "aes-256-gcm":
		return AeadSuiteAES256GCM, true
	case "chacha20-poly1305":
		return AeadSuiteChaCha20Poly1305, true
	default:
		return 0, false
	}
}

// AllSupportedSuites returns every registry suite, in preference order
// (baseline first).
func AllSupportedSuites() []AeadSuite {
	return []AeadSuite{AeadSuiteAES256GCM, AeadSuiteChaCha20Poly1305}
}

// SelectSupportedSuite picks the first suite in advertised (preference
// order) that this implementation supports. Never returns a suite outside
// advertised, even if this implementation also supports it.
func SelectSupportedSuite(advertised []AeadSuite) (AeadSuite, bool) {
	for _, s := range advertised {
		if _, ok := AeadSuiteKDFLabel(s); ok {
			return s, true
		}
	}
	return 0, false
}

func containsSuite(suites []AeadSuite, target AeadSuite) bool {
	for _, s := range suites {
		if s == target {
			return true
		}
	}
	return false
}

func newAEAD(suite AeadSuite, key [32]byte) (cipher.AEAD, error) {
	switch suite {
	case AeadSuiteAES256GCM:
		block, err := aes.NewCipher(key[:])
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(block)
	case AeadSuiteChaCha20Poly1305:
		return chacha20poly1305.New(key[:])
	default:
		return nil, fmt.Errorf("unsupported AEAD suite: %d", suite)
	}
}

// aeadEncrypt encrypts under suite, dispatching to the concrete AEAD
// implementation. Shared dispatch point for both suites, mirroring
// `liblinkkeys::crypto::aead_encrypt`.
func aeadEncrypt(suite AeadSuite, key [32]byte, nonce [12]byte, aad, plaintext []byte) ([]byte, error) {
	aead, err := newAEAD(suite, key)
	if err != nil {
		return nil, err
	}
	return aead.Seal(nil, nonce[:], plaintext, aad), nil
}

// aeadDecrypt decrypts under suite. See aeadEncrypt.
func aeadDecrypt(suite AeadSuite, key [32]byte, nonce [12]byte, aad, ciphertext []byte) ([]byte, error) {
	aead, err := newAEAD(suite, key)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, nonce[:], ciphertext, aad)
}

// localRpCallbackBoxTag is the domain-separation tag for the local-RP
// callback sealed box (Wire Precision), distinct from liblinkkeys' generic
// sealed-box tag. The construction also binds the cleartext header into the
// AEAD associated data.
const localRpCallbackBoxTag = "linkkeys-local-rp-callback-box-v1alpha"

// kemBoxKDF derives the AEAD key of a KEM-based box via HKDF-SHA256, and
// returns the context bytes that double as the AEAD associated-data prefix.
// Mirrors liblinkkeys::crypto::kem_box_kdf. Layout:
// `tag || suite_id_utf8 || kem_id_utf8 || kem_ciphertext || recipient_public`.
func kemBoxKDF(tag string, suite AeadSuite, kem api.KeyAlgorithm, kemCiphertext, recipientPublic, sharedSecret []byte) (key [32]byte, context []byte, err error) {
	suiteID, ok := AeadSuiteKDFLabel(suite)
	if !ok {
		return key, nil, fmt.Errorf("unsupported AEAD suite: %d", suite)
	}
	kemID, err := kem.MarshalText()
	if err != nil {
		return key, nil, err
	}
	context = make([]byte, 0, len(tag)+len(suiteID)+len(kemID)+len(kemCiphertext)+len(recipientPublic))
	context = append(context, tag...)
	context = append(context, suiteID...)
	context = append(context, kemID...)
	context = append(context, kemCiphertext...)
	context = append(context, recipientPublic...)

	// HKDF-SHA256(salt=none, ikm=shared_secret).expand(info=context, 32
	// bytes) — crypto/hkdf.Key with a nil salt performs Extract with the
	// RFC 5869 default (zero-filled) salt then Expand, matching Rust's
	// `Hkdf::<Sha256>::new(None, shared_secret)` + `expand`.
	derived, err := hkdf.Key(sha256.New, sharedSecret, nil, string(context), 32)
	if err != nil {
		return key, nil, err
	}
	copy(key[:], derived)
	return key, context, nil
}

// MLDSA65PublicKeyFromSeed returns the ML-DSA-65 public key (1952 bytes) of
// a 32-byte signing seed.
func MLDSA65PublicKeyFromSeed(seed [32]byte) []byte { return mldsa65PublicKey(seed) }

// XWingPublicKeyFromSeed returns the X-Wing public key (1216 bytes) of a
// 32-byte encryption seed.
func XWingPublicKeyFromSeed(seed [32]byte) []byte { return xwingPublicKey(seed) }
