package regularrp

import (
	"fmt"
	"math"
	"time"

	api "github.com/catalystcommunity/linkkeys/sdks/regular-rp/go/generated"
)

// The local signing keyring: everything the APPLICATION side needs to
// generate its own key pairs and build/sign the requests that authorize
// adding, renewing, and revoking application keys. Mirrors the signing half
// of crates/liblinkkeys/src/application_keys.rs (`sign_addition`,
// `sign_renewal`, `sign_revocation`) plus the SDK side of the sealed
// challenge (`open_challenge`).
//
// Private keys never leave this process: every function here takes key
// material in and returns signed wire structures out. Submitting a signed
// request to a home domain (ApplicationKeys/add-key, /renew-attestation,
// /revoke-key — all unauthenticated at the transport layer, per
// docs/application-keys.md's Operations table: the signed request IS the
// authentication) is the caller's job, using the generated
// api.ApplicationKeysClient directly; this package only builds and signs.

// NewSigningKeyPair generates a fresh ML-DSA-65 application signing key pair
// and its fingerprint. The private key is the 32-byte seed.
func NewSigningKeyPair() (publicKey []byte, seed [32]byte, fingerprint string, err error) {
	publicKey, seed, err = GenerateSigningKeyPair()
	if err != nil {
		return nil, seed, "", err
	}
	return publicKey, seed, Fingerprint(publicKey), nil
}

// NewAgreementKeyPair generates a fresh X-Wing application KEM (agree) key
// pair and its fingerprint. The private key is the 32-byte seed.
func NewAgreementKeyPair() (publicKey []byte, seed [32]byte, fingerprint string, err error) {
	publicKey, seed, err = GenerateKemKeyPair()
	if err != nil {
		return nil, seed, "", err
	}
	return publicKey, seed, Fingerprint(publicKey), nil
}

// SignAddition builds and signs an addition request. quorumSigners must be
// two DISTINCT currently-valid signing keys of the instance (AdditionQuorum),
// and must not include the new key. newKeySigner is the new key itself for a
// signing key, and nil for a key-agreement key (which cannot sign — it
// proves possession by returning the sealed-challenge plaintext in
// addition.Challenge instead).
func SignAddition(addition api.ApplicationKeyAddition, quorumSigners []ApplicationSigner, newKeySigner *ApplicationSigner) (api.SignedApplicationKeyAddition, error) {
	bytes, err := api.EncodeApplicationKeyAddition(addition)
	if err != nil {
		return api.SignedApplicationKeyAddition{}, encodeFailed("ApplicationKeyAddition", err)
	}
	quorumMessage := AdditionSignatureInput(bytes)

	signatures := make([]api.ApplicationKeySignature, 0, len(quorumSigners))
	for _, signer := range quorumSigners {
		sig, err := signWithAlgorithm(signer.Algorithm, quorumMessage, signer.PrivateKeyBytes)
		if err != nil {
			return api.SignedApplicationKeyAddition{}, err
		}
		signatures = append(signatures, api.ApplicationKeySignature{SignedByKeyId: signer.KeyID, Signature: sig})
	}

	var possessionProof *[]byte
	if newKeySigner != nil {
		proof, err := signWithAlgorithm(newKeySigner.Algorithm, PossessionSignatureInput(bytes), newKeySigner.PrivateKeyBytes)
		if err != nil {
			return api.SignedApplicationKeyAddition{}, err
		}
		possessionProof = &proof
	}

	return api.SignedApplicationKeyAddition{
		Addition:        bytes,
		Signatures:      signatures,
		PossessionProof: possessionProof,
	}, nil
}

// SignRenewal builds and signs a renewal request. For a signing (ML-DSA-65)
// target the key signs for itself in the returned PossessionProof, which is
// both the proof and the authentication (pass targetSigner, leave
// siblingSigners empty). For a KEM (X-Wing) target, pass sibling
// siblingSigners — it cannot sign for itself (leave targetSigner nil).
func SignRenewal(renewal api.ApplicationKeyRenewal, siblingSigners []ApplicationSigner, targetSigner *ApplicationSigner) (api.SignedApplicationKeyRenewal, error) {
	bytes, err := api.EncodeApplicationKeyRenewal(renewal)
	if err != nil {
		return api.SignedApplicationKeyRenewal{}, encodeFailed("ApplicationKeyRenewal", err)
	}
	message := RenewalSignatureInput(bytes)

	signatures := make([]api.ApplicationKeySignature, 0, len(siblingSigners))
	for _, signer := range siblingSigners {
		sig, err := signWithAlgorithm(signer.Algorithm, message, signer.PrivateKeyBytes)
		if err != nil {
			return api.SignedApplicationKeyRenewal{}, err
		}
		signatures = append(signatures, api.ApplicationKeySignature{SignedByKeyId: signer.KeyID, Signature: sig})
	}

	var possessionProof *[]byte
	if targetSigner != nil {
		proof, err := signWithAlgorithm(targetSigner.Algorithm, PossessionSignatureInput(bytes), targetSigner.PrivateKeyBytes)
		if err != nil {
			return api.SignedApplicationKeyRenewal{}, err
		}
		possessionProof = &proof
	}

	return api.SignedApplicationKeyRenewal{
		Renewal:         bytes,
		Signatures:      signatures,
		PossessionProof: possessionProof,
	}, nil
}

// SignRevocation builds a revocation co-signed by sibling keys. The caller
// must not include the target among signers — the target never signs its
// own revocation, and the home domain rejects it regardless.
// revokedAt must be whole seconds: a signed timestamp with a fraction of a
// second is refused (use time.Truncate(time.Second)).
func SignRevocation(instance InstanceRef, targetKeyID, targetFingerprint string, revokedAt time.Time, signers []ApplicationSigner) (api.ApplicationKeyRevocation, error) {
	revokedAt = revokedAt.UTC()
	message, err := RevocationPayload(instance.SubjectUserID, instance.SubjectDomain, instance.ApplicationID, instance.InstanceID, targetKeyID, targetFingerprint, revokedAt)
	if err != nil {
		return api.ApplicationKeyRevocation{}, err
	}

	signatures := make([]api.ApplicationKeySignature, 0, len(signers))
	for _, signer := range signers {
		sig, err := signWithAlgorithm(signer.Algorithm, message, signer.PrivateKeyBytes)
		if err != nil {
			return api.ApplicationKeyRevocation{}, err
		}
		signatures = append(signatures, api.ApplicationKeySignature{SignedByKeyId: signer.KeyID, Signature: sig})
	}

	return api.ApplicationKeyRevocation{
		SubjectUserId:     instance.SubjectUserID,
		SubjectDomain:     instance.SubjectDomain,
		ApplicationId:     instance.ApplicationID,
		InstanceId:        instance.InstanceID,
		TargetKeyId:       targetKeyID,
		TargetFingerprint: targetFingerprint,
		RevokedAt:         revokedAt,
		Signatures:        signatures,
	}, nil
}

// OpenChallenge opens a sealed proof-of-possession challenge with the
// application's own X-Wing seed — the SDK side of the home domain's
// `seal_challenge`. The sealed bytes are the five-element CBOR array
// `[suite, kem, kem_ciphertext, aead_nonce, ciphertext]`. The recovered bytes
// ARE the proof-of-possession secret for the KEM key: return them verbatim
// inside the addition or renewal request's Challenge field, never log them.
func OpenChallenge(sealed []byte, recipientSeed [32]byte) ([]byte, error) {
	decodeErr := func(err error) ([]byte, error) {
		return nil, &ApplicationKeyError{Kind: ErrDecode, Detail: err.Error()}
	}
	count, rest, err := cborReadArray(sealed)
	if err != nil {
		return decodeErr(err)
	}
	if count != 5 {
		return nil, &ApplicationKeyError{Kind: ErrDecode, Detail: "sealed challenge is not a 5-element array"}
	}
	// The first element is the AeadSuite NUMBER. The box KDF binds the
	// suite TEXT id, so map the number to its text id here.
	suiteNumber, rest, err := cborReadUint(rest)
	if err != nil {
		return decodeErr(err)
	}
	suiteID, ok := aeadSuiteTextID(suiteNumber)
	if !ok {
		return nil, &ApplicationKeyError{Kind: ErrCrypto, Detail: fmt.Sprintf("unknown sealed challenge suite %d", suiteNumber)}
	}
	kemNumber, rest, err := cborReadUint(rest)
	if err != nil {
		return decodeErr(err)
	}
	if kemNumber > math.MaxInt64 {
		return nil, &ApplicationKeyError{Kind: ErrCrypto, Detail: "unknown sealed challenge KEM"}
	}
	kem, err := api.KeyAlgorithmFromNumber(int64(kemNumber))
	if err != nil {
		return nil, &ApplicationKeyError{Kind: ErrCrypto, Detail: fmt.Sprintf("unknown sealed challenge KEM %d", kemNumber)}
	}
	kemCiphertext, rest, err := cborReadBytes(rest)
	if err != nil {
		return decodeErr(err)
	}
	nonce, rest, err := cborReadBytes(rest)
	if err != nil {
		return decodeErr(err)
	}
	ciphertext, _, err := cborReadBytes(rest)
	if err != nil {
		return decodeErr(err)
	}
	return sealedBoxDecrypt(kem, kemCiphertext, nonce, ciphertext, recipientSeed, suiteID)
}
