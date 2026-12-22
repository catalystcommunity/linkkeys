package regularrp

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"fmt"
	"testing"
	"time"

	api "github.com/catalystcommunity/linkkeys/sdks/regular-rp/go/generated"
)

// MigrateToPostQuantum against a fake home domain that checks every request
// with this package's own verifiers (VerifyAddition, VerifyRevocation) and
// seals each KEM challenge to the claimed X-Wing key. This is the re-key of
// a classical application identity.

var migrationInstance = InstanceRef{
	SubjectUserID: "018f0000-0000-7000-8000-000000000001",
	SubjectDomain: "home.example",
	ApplicationID: "tinku",
	InstanceID:    "instance-a",
}

type fakeChallenge struct {
	nonce     []byte
	usage     api.KeyUsage
	algorithm api.KeyAlgorithm
	publicKey []byte
}

type fakeHomeDomain struct {
	t           *testing.T
	keys        []ApplicationKeyRef
	revocations []api.ApplicationKeyRevocation
	challenges  map[string]fakeChallenge
	adds        int
	failAddAt   int // the 1-based add-key call that fails; 0 for none
}

func (d *fakeHomeDomain) GetApplicationKeys(_ context.Context, req api.GetApplicationKeysRequest) (api.GetApplicationKeysResponse, error) {
	resp := api.GetApplicationKeysResponse{
		SubjectUserId: req.SubjectUserId, SubjectDomain: migrationInstance.SubjectDomain,
		ApplicationId: req.ApplicationId, InstanceId: req.InstanceId,
		Revocations: d.revocations,
	}
	now := time.Now().UTC().Truncate(time.Second)
	for _, k := range d.keys {
		b, err := api.EncodeApplicationKeyAttestation(api.ApplicationKeyAttestation{
			SubjectUserId: migrationInstance.SubjectUserID, SubjectDomain: migrationInstance.SubjectDomain,
			ApplicationId: migrationInstance.ApplicationID, InstanceId: migrationInstance.InstanceID,
			KeyId: k.KeyID, KeyUsage: k.KeyUsage, Algorithm: k.Algorithm, PublicKey: k.PublicKey, Fingerprint: k.Fingerprint,
			KeyCreatedAt: k.CreatedAt, KeyExpiresAt: k.ExpiresAt, AttestedAt: now, AttestationExpiresAt: now.Add(time.Hour),
		})
		if err != nil {
			return resp, err
		}
		resp.Keys = append(resp.Keys, api.SignedApplicationKeyAttestation{Attestation: b})
	}
	return resp, nil
}

func (d *fakeHomeDomain) StartKeyChallenge(_ context.Context, req api.StartApplicationKeyChallengeRequest) (api.StartApplicationKeyChallengeResponse, error) {
	if err := CheckKeyShape(req.KeyUsage, req.Algorithm, req.PublicKey, Fingerprint(req.PublicKey)); err != nil {
		return api.StartApplicationKeyChallengeResponse{}, err
	}
	nonce := make([]byte, 32)
	_, _ = rand.Read(nonce)
	id := fmt.Sprintf("challenge-%d", len(d.challenges)+1)
	d.challenges[id] = fakeChallenge{nonce: nonce, usage: req.KeyUsage, algorithm: req.Algorithm, publicKey: req.PublicKey}
	resp := api.StartApplicationKeyChallengeResponse{ChallengeId: id, ExpiresAt: time.Now().Add(5 * time.Minute)}
	if req.KeyUsage == KeyUsageAgree {
		kemRandomness := make([]byte, 64)
		aeadNonce := make([]byte, 12)
		_, _ = rand.Read(kemRandomness)
		_, _ = rand.Read(aeadNonce)
		sealed := sealChallengeForTest(d.t, nonce, req.PublicKey, kemRandomness, aeadNonce)
		resp.SealedChallenge = &sealed
	} else {
		resp.Challenge = &nonce
	}
	return resp, nil
}

func (d *fakeHomeDomain) liveKeys() []ApplicationKeyRef {
	var out []ApplicationKeyRef
	for _, k := range d.keys {
		if k.RevokedAt == nil {
			out = append(out, k)
		}
	}
	return out
}

func (d *fakeHomeDomain) AddKey(_ context.Context, req api.AddApplicationKeyRequest) (api.AddApplicationKeyResponse, error) {
	d.adds++
	if d.adds == d.failAddAt {
		return api.AddApplicationKeyResponse{}, &ServerError{Status: 14, Message: "unavailable"}
	}
	now := time.Now()
	addition, err := VerifyAddition(req.Request, d.liveKeys(), migrationInstance, now, 300)
	if err != nil {
		return api.AddApplicationKeyResponse{}, err
	}
	c, ok := d.challenges[addition.ChallengeId]
	if !ok || !bytes.Equal(c.nonce, addition.Challenge) || !bytes.Equal(c.publicKey, addition.PublicKey) ||
		c.usage != addition.KeyUsage || c.algorithm != addition.Algorithm {
		return api.AddApplicationKeyResponse{}, errors.New("the challenge does not match")
	}
	delete(d.challenges, addition.ChallengeId)
	for _, k := range d.keys {
		if k.KeyID == addition.KeyId {
			return api.AddApplicationKeyResponse{}, errors.New("key id taken")
		}
	}
	d.keys = append(d.keys, ApplicationKeyRef{
		KeyID: addition.KeyId, KeyUsage: addition.KeyUsage, Algorithm: addition.Algorithm,
		PublicKey: addition.PublicKey, Fingerprint: addition.Fingerprint,
		CreatedAt: now.Add(-time.Second).Truncate(time.Second), ExpiresAt: now.Add(time.Duration(addition.RequestedKeyLifetimeSeconds) * time.Second).Truncate(time.Second),
	})
	return api.AddApplicationKeyResponse{}, nil
}

func (d *fakeHomeDomain) RevokeKey(_ context.Context, req api.RevokeApplicationKeyRequest) (api.RevokeApplicationKeyResponse, error) {
	if err := VerifyRevocation(req.Revocation, d.keys, migrationInstance); err != nil {
		return api.RevokeApplicationKeyResponse{}, err
	}
	for i := range d.keys {
		if d.keys[i].KeyID == req.Revocation.TargetKeyId {
			at := req.Revocation.RevokedAt
			d.keys[i].RevokedAt = &at
		}
	}
	d.revocations = append(d.revocations, req.Revocation)
	return api.RevokeApplicationKeyResponse{RevokedAt: req.Revocation.RevokedAt}, nil
}

// classicalInstance gives an instance with three Ed25519 signing keys and
// one X25519 agree key, attested by a fake home domain.
func classicalInstance(t *testing.T) ([]HeldApplicationKey, *fakeHomeDomain) {
	t.Helper()
	if !ClassicalAcceptedAt(time.Now()) {
		t.Skip("the classical sunset has passed; a classical instance cannot migrate")
	}
	now := time.Now().UTC().Truncate(time.Second)
	domain := &fakeHomeDomain{t: t, challenges: map[string]fakeChallenge{}}
	var held []HeldApplicationKey
	for i, id := range []string{"sign-a", "sign-b", "sign-c"} {
		var seed [32]byte
		seed[0] = byte(i + 1)
		pub := must[[]byte](t)(SigningPublicKey(AlgorithmEd25519, seed))
		held = append(held, HeldApplicationKey{KeyID: id, KeyUsage: KeyUsageSign, Algorithm: AlgorithmEd25519, PublicKey: pub, Seed: seed})
	}
	var agreeSeed [32]byte
	agreeSeed[0] = 9
	x := must[*ecdh.PrivateKey](t)(ecdh.X25519().NewPrivateKey(agreeSeed[:]))
	held = append(held, HeldApplicationKey{KeyID: "agree", KeyUsage: KeyUsageAgree, Algorithm: AlgorithmX25519, PublicKey: x.PublicKey().Bytes(), Seed: agreeSeed})
	for _, k := range held {
		domain.keys = append(domain.keys, ApplicationKeyRef{
			KeyID: k.KeyID, KeyUsage: k.KeyUsage, Algorithm: k.Algorithm, PublicKey: k.PublicKey, Fingerprint: k.Fingerprint(),
			CreatedAt: now.Add(-24 * time.Hour), ExpiresAt: now.Add(30 * 24 * time.Hour),
		})
	}
	return held, domain
}

func TestMigrateToPostQuantumRekeysAClassicalInstance(t *testing.T) {
	held, domain := classicalInstance(t)
	var saves [][]HeldApplicationKey
	result, err := MigrateToPostQuantum(context.Background(), domain, PostQuantumMigration{
		Instance: migrationInstance,
		Keys:     held,
		Save: func(keys []HeldApplicationKey) error {
			saves = append(saves, append([]HeldApplicationKey(nil), keys...))
			return nil
		},
	})
	if err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if len(result.Added) != 4 || len(result.Revoked) != 4 {
		t.Fatalf("added %v, revoked %v", result.Added, result.Revoked)
	}
	// The new keys are saved with the old keys before any request, and
	// the old keys go only after the revocations.
	if len(saves) != 2 || len(saves[0]) != 8 || len(saves[1]) != 4 {
		t.Fatalf("saves: %d calls", len(saves))
	}
	for _, k := range result.Keys {
		want, _ := ExpectedAlgorithm(k.KeyUsage)
		if k.IsClassical() || k.Algorithm != want || len(k.PublicKey) != PublicKeyLen(want) {
			t.Errorf("key %s is %s", k.KeyID, enumLabel(k.Algorithm))
		}
	}
	// The home domain now has four post-quantum keys and has revoked the
	// four classical keys.
	live := domain.liveKeys()
	if len(live) != 4 || len(domain.revocations) != 4 {
		t.Fatalf("home domain has %d live keys and %d revocations", len(live), len(domain.revocations))
	}
	for _, k := range live {
		if isClassicalAlgorithm(k.Algorithm) {
			t.Errorf("classical key %s is still live", k.KeyID)
		}
	}
	// A second run does nothing.
	again, err := MigrateToPostQuantum(context.Background(), domain, PostQuantumMigration{
		Instance: migrationInstance, Keys: result.Keys,
		Save: func([]HeldApplicationKey) error { t.Error("Save called with no classical key"); return nil },
	})
	if err != nil || len(again.Added) != 0 || len(again.Revoked) != 0 {
		t.Fatalf("second run: %v %+v", err, again)
	}
}

// A migration that stops in the middle continues on the next run with the
// saved keys. It makes no second key for an old key.
func TestMigrateToPostQuantumContinuesAfterAFailure(t *testing.T) {
	held, domain := classicalInstance(t)
	domain.failAddAt = 2
	var saved []HeldApplicationKey
	save := func(keys []HeldApplicationKey) error {
		saved = append([]HeldApplicationKey(nil), keys...)
		return nil
	}
	first, err := MigrateToPostQuantum(context.Background(), domain, PostQuantumMigration{Instance: migrationInstance, Keys: held, Save: save})
	var serverErr *ServerError
	if !errors.As(err, &serverErr) {
		t.Fatalf("want the add-key failure, got %v", err)
	}
	if len(first.Added) != 1 || len(first.Revoked) != 0 || len(saved) != 8 {
		t.Fatalf("first run: added %v, revoked %v, saved %d", first.Added, first.Revoked, len(saved))
	}
	pqBefore := map[string]string{}
	for _, k := range saved {
		if !k.IsClassical() {
			pqBefore[k.KeyID] = k.Fingerprint()
		}
	}

	second, err := MigrateToPostQuantum(context.Background(), domain, PostQuantumMigration{Instance: migrationInstance, Keys: saved, Save: save})
	if err != nil {
		t.Fatalf("second run: %v", err)
	}
	if len(second.Added) != 3 || len(second.Revoked) != 4 || len(saved) != 4 {
		t.Fatalf("second run: added %v, revoked %v, saved %d", second.Added, second.Revoked, len(saved))
	}
	for _, k := range saved {
		if pqBefore[k.KeyID] != k.Fingerprint() {
			t.Errorf("key %s changed between runs", k.KeyID)
		}
	}
}

func TestMigrateToPostQuantumAfterTheSunset(t *testing.T) {
	held, domain := classicalInstance(t)
	_, err := MigrateToPostQuantum(context.Background(), domain, PostQuantumMigration{
		Instance: migrationInstance,
		Keys:     held,
		Save:     func([]HeldApplicationKey) error { t.Error("Save called after the sunset"); return nil },
		Now:      func() time.Time { return time.Unix(ClassicalSunsetUnix, 0) },
	})
	var ake *ApplicationKeyError
	if !errors.As(err, &ake) || ake.Kind != ErrClassicalSunset {
		t.Fatalf("want ErrClassicalSunset, got %v", err)
	}
}

func TestMigrateToPostQuantumNeedsSaveAndStopsWhenSaveFails(t *testing.T) {
	held, domain := classicalInstance(t)
	if _, err := MigrateToPostQuantum(context.Background(), domain, PostQuantumMigration{Instance: migrationInstance, Keys: held}); err == nil {
		t.Fatal("a migration without Save ran")
	}
	_, err := MigrateToPostQuantum(context.Background(), domain, PostQuantumMigration{
		Instance: migrationInstance, Keys: held,
		Save: func([]HeldApplicationKey) error { return errors.New("disk full") },
	})
	if err == nil || domain.adds != 0 || len(domain.challenges) != 0 {
		t.Fatalf("a failed Save did not stop the migration: %v, %d adds", err, domain.adds)
	}
}
