package localrp_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"testing"
	"time"

	localrp "github.com/catalystcommunity/linkkeys/sdks/local-rp/go"
	api "github.com/catalystcommunity/linkkeys/sdks/local-rp/go/generated"
)

var identityTestNow = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

func newTestIdentity(t *testing.T) *localrp.LocalRpKeyMaterial {
	t.Helper()
	id, err := localrp.GenerateLocalRpIdentity(localrp.GenerateLocalRpIdentityConfig{AppName: "identity-test", Now: identityTestNow})
	if err != nil {
		t.Fatalf("GenerateLocalRpIdentity: %v", err)
	}
	return id
}

// classicalBundle is a bundle as an SDK before the post-quantum release
// stored it: "LKI1" || Ed25519 seed || X25519 key || len || descriptor.
func classicalBundle(edSeed [32]byte) []byte {
	descriptor := []byte{0xa0} // the layout only; LoadLocalRpIdentity never reads it
	out := append([]byte("LKI1"), edSeed[:]...)
	out = append(out, bytes.Repeat([]byte{0x22}, 32)...)
	out = binary.BigEndian.AppendUint32(out, uint32(len(descriptor)))
	return append(out, descriptor...)
}

func TestGeneratedIdentityIsMLDSAAndXWing(t *testing.T) {
	id := newTestIdentity(t)
	descriptor, err := localrp.VerifyLocalRpDescriptor(id.Descriptor, identityTestNow, localrp.DefaultClockSkewSeconds)
	if err != nil {
		t.Fatalf("own descriptor does not verify: %v", err)
	}
	if descriptor.SigningAlgorithm != api.KeyAlgorithmMlDsa65 || descriptor.EncryptionAlgorithm != api.KeyAlgorithmXWing {
		t.Fatalf("algorithms %v / %v", descriptor.SigningAlgorithm, descriptor.EncryptionAlgorithm)
	}
	if len(id.SigningPublicKey) != localrp.MLDSA65PublicKeySize || len(id.EncryptionPublicKey) != localrp.XWingPublicKeySize {
		t.Fatalf("public key lengths %d / %d", len(id.SigningPublicKey), len(id.EncryptionPublicKey))
	}
	if id.Fingerprint != localrp.Fingerprint(id.SigningPublicKey) {
		t.Fatal("fingerprint is not over the ML-DSA-65 public key")
	}
}

func TestIdentityBundleRoundTrip(t *testing.T) {
	id := newTestIdentity(t)
	b := must[[]byte](t)(localrp.LocalRpIdentityToBytes(id))
	loaded, err := localrp.LoadLocalRpIdentity(b, localrp.GenerateLocalRpIdentityConfig{AppName: "unused", Now: identityTestNow})
	if err != nil {
		t.Fatalf("LoadLocalRpIdentity: %v", err)
	}
	if loaded.ReplacedFingerprint != nil {
		t.Fatal("a post-quantum bundle was re-keyed")
	}
	if loaded.Identity.Fingerprint != id.Fingerprint || loaded.Identity.SigningPrivateKey != id.SigningPrivateKey ||
		loaded.Identity.EncryptionPrivateKey != id.EncryptionPrivateKey || !bytes.Equal(loaded.Identity.EncryptionPublicKey, id.EncryptionPublicKey) {
		t.Fatal("the loaded identity differs from the stored one")
	}
}

func TestClassicalBundleIsRefusedByFromBytes(t *testing.T) {
	_, err := localrp.LocalRpIdentityFromBytes(classicalBundle([32]byte{1}))
	if !errors.Is(err, localrp.ErrClassicalIdentity) {
		t.Fatalf("want ErrClassicalIdentity, got %v", err)
	}
}

func TestLoadRekeysAClassicalBundleAndReportsTheOldFingerprint(t *testing.T) {
	edSeed := [32]byte{0x11, 0x11, 0x11}
	old := classicalBundle(edSeed)
	stored := append([]byte{}, old...)

	loaded, err := localrp.LoadLocalRpIdentity(old, localrp.GenerateLocalRpIdentityConfig{AppName: "rekeyed", Now: identityTestNow})
	if err != nil {
		t.Fatalf("LoadLocalRpIdentity: %v", err)
	}
	want := localrp.Fingerprint(ed25519.NewKeyFromSeed(edSeed[:]).Public().(ed25519.PublicKey))
	if loaded.ReplacedFingerprint == nil || *loaded.ReplacedFingerprint != want {
		t.Fatalf("ReplacedFingerprint = %v, want %s", loaded.ReplacedFingerprint, want)
	}
	if !bytes.Equal(old, stored) {
		t.Fatal("the old bundle was changed")
	}
	descriptor, err := localrp.VerifyLocalRpDescriptor(loaded.Identity.Descriptor, identityTestNow, localrp.DefaultClockSkewSeconds)
	if err != nil || descriptor.AppName != "rekeyed" || descriptor.SigningAlgorithm != api.KeyAlgorithmMlDsa65 {
		t.Fatalf("new identity: %v %+v", err, descriptor)
	}
	if loaded.Identity.Fingerprint == want {
		t.Fatal("the new identity has the old fingerprint")
	}
	// The app saves the new identity; the next start loads it as is.
	again, err := localrp.LoadLocalRpIdentity(must[[]byte](t)(localrp.LocalRpIdentityToBytes(loaded.Identity)), localrp.GenerateLocalRpIdentityConfig{Now: identityTestNow})
	if err != nil || again.ReplacedFingerprint != nil || again.Identity.Fingerprint != loaded.Identity.Fingerprint {
		t.Fatalf("saved new identity does not load as is: %v", err)
	}
}

func TestLoadDoesNotReplaceADamagedBundle(t *testing.T) {
	config := localrp.GenerateLocalRpIdentityConfig{AppName: "x", Now: identityTestNow}
	for name, b := range map[string][]byte{
		"empty":         nil,
		"unknown magic": append([]byte("LKI9"), make([]byte, 80)...),
		"truncated":     must[[]byte](t)(localrp.LocalRpIdentityToBytes(newTestIdentity(t)))[:100],
	} {
		if loaded, err := localrp.LoadLocalRpIdentity(b, config); err == nil || errors.Is(err, localrp.ErrClassicalIdentity) {
			t.Errorf("%s: got %v / %v, want a non-classical error", name, loaded, err)
		}
	}
}

func TestBundleWithAWrongSeedIsRefused(t *testing.T) {
	b := must[[]byte](t)(localrp.LocalRpIdentityToBytes(newTestIdentity(t)))
	b[4] ^= 0xff // the signing seed no longer matches the descriptor
	var invalid *localrp.InvalidInputError
	if _, err := localrp.LocalRpIdentityFromBytes(b); !errors.As(err, &invalid) {
		t.Fatalf("want *InvalidInputError, got %T: %v", err, err)
	}
}
