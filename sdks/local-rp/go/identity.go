package localrp

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"

	api "github.com/catalystcommunity/linkkeys/sdks/local-rp/go/generated"
)

// GenerateLocalRpIdentity and the raw-byte storage helpers (design doc:
// "SDK API Shape", "Byte Storage Helpers"). Mirrors
// sdks/local-rp/rust/src/identity.rs.
//
// A local RP identity is one ML-DSA-65 signing key pair, one X-Wing
// encryption key pair, and a self-signed SignedLocalRpDescriptor that binds
// them together. Each private key is its 32-byte seed; the public key comes
// from the seed. There is no continuity across rotation: a new identity has
// a new fingerprint.
//
// Upgrade (docs/post-quantum-migration.md, D14): an identity that an older
// SDK made has Ed25519 and X25519 keys. The IDP refuses it.
// LoadLocalRpIdentity sees such a bundle and makes a new post-quantum
// identity. The app saves the new bundle, and only then deletes the old one.
// The operator approves the new fingerprint at the IDP again.
//
// Security note (design doc, "Byte Storage Helpers"): the private key
// fields in LocalRpKeyMaterial do not directly identify a user, but they
// control this app's entire local RP identity — anyone holding them can
// sign login requests and redeem claim tickets as this app. Store them with
// ordinary application-secret care (the same care as a database credential
// or API key), not merely as configuration.

// DefaultLifetime is the default local RP key lifetime: 10 years (design
// doc, "One Signing Key and One Encryption Key" — "Default lifetime: 10
// years. Rotation is a deliberate operator event.").
const DefaultLifetime = 3650 * 24 * time.Hour

// GenerateLocalRpIdentityConfig is the input to GenerateLocalRpIdentity.
// Big-config, single struct, per the design doc's "SDK API Shape".
type GenerateLocalRpIdentityConfig struct {
	// AppName is the display name shown on the IDP's consent screen. NOT
	// identity — the design doc is explicit that approval keys on the
	// fingerprint alone; this is audit/display metadata only.
	AppName string
	// LocalDomainHint is an optional local domain/origin hint (e.g.
	// "jukebox.lan"), also display/audit metadata, never an identity input.
	LocalDomainHint *string
	// SupportedSuites are the AEAD suites this app can decrypt callbacks
	// with, in preference order. Defaults to both registry suites
	// (aes-256-gcm first, mandatory baseline; chacha20-poly1305 second,
	// optional) when nil.
	SupportedSuites []AeadSuite
	// Lifetime is the key/descriptor lifetime from Now. Defaults to
	// DefaultLifetime (10 years) when zero.
	Lifetime time.Duration
	// Now is the current time — never read from the system clock inside
	// this package's pure logic, so callers control determinism.
	Now time.Time
}

// LocalRpKeyMaterial is a local RP's full key material: signing keypair,
// encryption keypair, the self-signed descriptor binding them (which also
// carries app_name, local_domain_hint, supported_suites, and the
// created/expires timestamps), and the identity fingerprint.
type LocalRpKeyMaterial struct {
	SigningPrivateKey    [32]byte // ML-DSA-65 seed
	SigningPublicKey     []byte   // ML-DSA-65, 1952 bytes
	EncryptionPrivateKey [32]byte // X-Wing seed
	EncryptionPublicKey  []byte   // X-Wing, 1216 bytes
	// Descriptor is the self-signed envelope, reused as-is in every
	// BeginLocalLogin call rather than re-signed per login, so the
	// identity's descriptor stays a single stable object for the key's
	// whole lifetime.
	Descriptor api.SignedLocalRpDescriptor
	// Fingerprint is sha256(signing_public_key) hex — the canonical
	// identity anchor.
	Fingerprint string
}

// GenerateLocalRpIdentity implements `generate_local_rp_identity(config) ->
// LocalRpKeyMaterial` (design doc, "SDK API Shape"). Generates a fresh
// ML-DSA-65 signing keypair and a *separate* X-Wing encryption keypair (never
// algebraically derived), builds and self-signs the SignedLocalRpDescriptor
// binding them, and returns everything the app needs to persist.
func GenerateLocalRpIdentity(config GenerateLocalRpIdentityConfig) (*LocalRpKeyMaterial, error) {
	if strings.TrimSpace(config.AppName) == "" {
		return nil, &InvalidInputError{Detail: "app_name must not be empty"}
	}

	signingPublicKey, signingPrivateKey, err := generateMLDSA65Keypair()
	if err != nil {
		return nil, err
	}
	encryptionPrivateKey, encryptionPublicKey, err := generateXWingKeypair()
	if err != nil {
		return nil, err
	}

	suites := config.SupportedSuites
	if suites == nil {
		suites = AllSupportedSuites()
	}
	if len(suites) == 0 {
		return nil, &InvalidInputError{Detail: "supported_suites must not be empty"}
	}

	lifetime := config.Lifetime
	if lifetime == 0 {
		lifetime = DefaultLifetime
	}
	createdAt := config.Now.UTC()
	expiresAt := config.Now.Add(lifetime).UTC()

	descriptor := BuildLocalRpDescriptor(config.AppName, config.LocalDomainHint, signingPublicKey, encryptionPublicKey, suites, createdAt, expiresAt)
	fingerprint := descriptor.Fingerprint
	signedDescriptor, err := SignLocalRpDescriptor(descriptor, signingPrivateKey)
	if err != nil {
		return nil, err
	}

	return &LocalRpKeyMaterial{
		SigningPrivateKey:    signingPrivateKey,
		SigningPublicKey:     signingPublicKey,
		EncryptionPrivateKey: encryptionPrivateKey,
		EncryptionPublicKey:  encryptionPublicKey,
		Descriptor:           signedDescriptor,
		Fingerprint:          fingerprint,
	}, nil
}

// ---------------------------------------------------------------------
// Byte storage helpers (design doc: "Byte Storage Helpers")
// ---------------------------------------------------------------------

// SigningKeyToBytes returns the signing private key (its 32-byte seed) as
// bytes. The public key travels in the descriptor; it is not stored apart.
func SigningKeyToBytes(key [32]byte) []byte { return append([]byte{}, key[:]...) }

// SigningKeyFromBytes parses a signing private key seed. Errors if the input
// is not exactly 32 bytes.
func SigningKeyFromBytes(b []byte) ([32]byte, error) {
	var out [32]byte
	if len(b) != PrivateKeySeedSize {
		return out, &InvalidInputError{Detail: fmt.Sprintf("signing private key must be 32 bytes, got %d", len(b))}
	}
	copy(out[:], b)
	return out, nil
}

// EncryptionKeyToBytes returns the encryption private key (its 32-byte X-Wing
// seed) as bytes.
func EncryptionKeyToBytes(key [32]byte) []byte { return append([]byte{}, key[:]...) }

// EncryptionKeyFromBytes parses an encryption private key seed. Errors if the
// input is not exactly 32 bytes.
func EncryptionKeyFromBytes(b []byte) ([32]byte, error) {
	var out [32]byte
	if len(b) != PrivateKeySeedSize {
		return out, &InvalidInputError{Detail: fmt.Sprintf("encryption private key must be 32 bytes, got %d", len(b))}
	}
	copy(out[:], b)
	return out, nil
}

// FingerprintToString is the canonical fingerprint string form — a
// pass-through, since in this SDK the fingerprint IS a hex string (design
// doc: "fingerprint: hex string ... the existing LinkKeys fingerprint
// format, everywhere, with no bytes variant").
func FingerprintToString(fingerprint string) string { return fingerprint }

// FingerprintFromString parses/validates a fingerprint string: exactly 64
// lowercase-normalized hex characters (a SHA-256 digest). Rejects anything
// else so a malformed value can never silently pass as a pin or an
// identity.
func FingerprintFromString(s string) (string, error) {
	if !IsValidFingerprint(s) {
		return "", &InvalidInputError{Detail: fmt.Sprintf("not a valid fingerprint (want 64 hex chars): %q", s)}
	}
	return strings.ToLower(s), nil
}

// identityBundleMagic is the magic prefix for the identity-bundle byte
// format below. This is an SDK-local storage convenience, NOT a protocol
// wire format — nothing in dns-less-local-rp-design.md's Wire Precision
// governs it, and no conformance vector covers it. "LKI2" holds ML-DSA-65 and
// X-Wing seeds.
var identityBundleMagic = []byte("LKI2")

// classicalIdentityBundleMagic is the magic of a bundle from an SDK before
// the post-quantum release: Ed25519 and X25519 keys, same layout.
// LoadLocalRpIdentity re-keys it.
var classicalIdentityBundleMagic = []byte("LKI1")

const identityBundleHeaderLen = 4 + 32 + 32 + 4

// LocalRpIdentityToBytes implements `local_rp_identity_to_bytes(identity) ->
// bytes` (design doc, "SDK API Shape" + "Byte Storage Helpers": "identity
// bundle"). Packs both private keys and the signed descriptor (which
// already carries both public keys, app_name, local_domain_hint,
// supported_suites, and the created/expires timestamps) into one opaque
// blob an app can store as a single secret/config value. Layout:
// `MAGIC(4) || signing_private_key(32) || encryption_private_key(32) ||
// descriptor_len(4, BE) || descriptor_cbor`.
func LocalRpIdentityToBytes(identity *LocalRpKeyMaterial) ([]byte, error) {
	descriptorBytes, err := api.EncodeSignedLocalRpDescriptor(identity.Descriptor)
	if err != nil {
		return nil, encodeFailed("SignedLocalRpDescriptor", err)
	}
	out := make([]byte, 0, identityBundleHeaderLen+len(descriptorBytes))
	out = append(out, identityBundleMagic...)
	out = append(out, identity.SigningPrivateKey[:]...)
	out = append(out, identity.EncryptionPrivateKey[:]...)
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(descriptorBytes)))
	out = append(out, lenBuf[:]...)
	out = append(out, descriptorBytes...)
	return out, nil
}

// LocalRpIdentityFromBytes is the inverse of LocalRpIdentityToBytes. The
// public keys and the fingerprint come from the embedded descriptor. The
// function checks that the descriptor names ML-DSA-65 and X-Wing and that
// both public keys come from the stored seeds, so a damaged or mixed-up
// bundle fails here and not at first use. It does no signature or expiry
// check (that is CheckExpirations's and the protocol verification chain's
// job).
//
// A classical bundle (from an SDK before the post-quantum release) gives
// ErrClassicalIdentity. Use LoadLocalRpIdentity to re-key it.
func LocalRpIdentityFromBytes(b []byte) (*LocalRpKeyMaterial, error) {
	if len(b) < identityBundleHeaderLen {
		return nil, &InvalidInputError{Detail: "identity bundle too short"}
	}
	if bytes.Equal(b[0:4], classicalIdentityBundleMagic) {
		return nil, ErrClassicalIdentity
	}
	if !bytes.Equal(b[0:4], identityBundleMagic) {
		return nil, &InvalidInputError{Detail: "identity bundle has an unrecognized magic prefix"}
	}

	var signingPriv, encPriv [32]byte
	copy(signingPriv[:], b[4:36])
	copy(encPriv[:], b[36:68])
	descLen := binary.BigEndian.Uint32(b[68:72])

	if uint64(identityBundleHeaderLen)+uint64(descLen) > uint64(len(b)) {
		return nil, &InvalidInputError{Detail: "identity bundle descriptor length exceeds available bytes"}
	}
	descriptorBytes := b[identityBundleHeaderLen : uint64(identityBundleHeaderLen)+uint64(descLen)]

	signedDescriptor, err := api.DecodeSignedLocalRpDescriptor(descriptorBytes)
	if err != nil {
		return nil, &DecodeError{Detail: "identity bundle descriptor: " + err.Error()}
	}
	descriptor, err := api.DecodeLocalRpDescriptor(signedDescriptor.Descriptor)
	if err != nil {
		return nil, &DecodeError{Detail: "identity bundle descriptor payload: " + err.Error()}
	}

	if descriptor.SigningAlgorithm != api.KeyAlgorithmMlDsa65 || descriptor.EncryptionAlgorithm != api.KeyAlgorithmXWing {
		return nil, ErrClassicalIdentity
	}
	signingPub := mldsa65PublicKey(signingPriv)
	encPub := xwingPublicKey(encPriv)
	if !bytes.Equal(signingPub, descriptor.SigningPublicKey) || !bytes.Equal(encPub, descriptor.EncryptionPublicKey) {
		return nil, &InvalidInputError{Detail: "identity bundle private keys do not match its descriptor"}
	}

	return &LocalRpKeyMaterial{
		SigningPrivateKey:    signingPriv,
		SigningPublicKey:     signingPub,
		EncryptionPrivateKey: encPriv,
		EncryptionPublicKey:  encPub,
		Descriptor:           signedDescriptor,
		Fingerprint:          descriptor.Fingerprint,
	}, nil
}

// LoadedLocalRpIdentity is what LoadLocalRpIdentity returns.
type LoadedLocalRpIdentity struct {
	// Identity is the identity to use.
	Identity *LocalRpKeyMaterial
	// ReplacedFingerprint is set when the stored bundle was classical and
	// this call made a new identity. It is the fingerprint of the old
	// identity, so the operator can revoke it at the IDP. When it is set, the
	// app must save Identity (LocalRpIdentityToBytes) and only then delete
	// the old bundle.
	ReplacedFingerprint *string
}

// LoadLocalRpIdentity loads a stored identity bundle, and re-keys it when it
// is classical (docs/post-quantum-migration.md, D14). Call it at each start
// of the app.
//
//   - A post-quantum bundle loads as LocalRpIdentityFromBytes loads it, and
//     config is not used.
//   - A classical bundle (Ed25519 + X25519, from an older SDK) is not
//     deleted and not changed. The function makes a new ML-DSA-65 + X-Wing
//     identity from config and returns it with the old fingerprint. The app
//     saves the new bundle first, then deletes the old one. On the next
//     login, the IDP shows the new descriptor, and the operator approves it
//     again.
//   - Any other bad bundle is an error. The function never replaces a bundle
//     that it cannot read: that can be damage, not an old format.
func LoadLocalRpIdentity(b []byte, config GenerateLocalRpIdentityConfig) (*LoadedLocalRpIdentity, error) {
	identity, err := LocalRpIdentityFromBytes(b)
	if err == nil {
		return &LoadedLocalRpIdentity{Identity: identity}, nil
	}
	if !errors.Is(err, ErrClassicalIdentity) {
		return nil, err
	}
	fresh, err := GenerateLocalRpIdentity(config)
	if err != nil {
		return nil, err
	}
	loaded := &LoadedLocalRpIdentity{Identity: fresh}
	if len(b) >= 36 && bytes.Equal(b[0:4], classicalIdentityBundleMagic) {
		// An Ed25519 public key comes from its 32-byte seed.
		old := Fingerprint(ed25519.NewKeyFromSeed(b[4:36]).Public().(ed25519.PublicKey))
		loaded.ReplacedFingerprint = &old
	}
	return loaded, nil
}

// CheckExpirations implements `check_expirations(identity, now) ->
// ExpirationStatus` (design doc, "SDK API Shape" / "Expiration Helper").
// Thin wrapper over CheckExpirationsAt, taking the identity's descriptor
// expires_at directly. The SDK reports facts; the app decides whether to
// warn admins, warn users, block login, renew, or ignore.
func CheckExpirations(identity *LocalRpKeyMaterial, now time.Time) (*ExpirationStatus, error) {
	descriptor, err := api.DecodeLocalRpDescriptor(identity.Descriptor.Descriptor)
	if err != nil {
		return nil, &DecodeError{Detail: "identity descriptor: " + err.Error()}
	}
	status := CheckExpirationsAt(descriptor.ExpiresAt, now)
	return &status, nil
}
