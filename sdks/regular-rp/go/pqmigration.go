package regularrp

import (
	"context"
	"fmt"
	"sort"
	"time"

	api "github.com/catalystcommunity/linkkeys/sdks/regular-rp/go/generated"
)

// Automatic move of an application instance to post-quantum keys
// (docs/post-quantum-migration.md §3.3 and §2.4). An instance that holds
// classical keys (Ed25519 sign keys, X25519 agree keys) makes one ML-DSA-65
// or X-Wing key for each of them, adds each new key with its current quorum
// of signing keys, and then revokes the old keys. The home domain accepts an
// addition that the old Ed25519 sibling keys sign only until
// ClassicalSunsetUnix. After that, the instance needs a new registration.

// HeldApplicationKey is one application key that this application holds,
// with its private seed. Only the calling process sees the seed.
type HeldApplicationKey struct {
	KeyID     string
	KeyUsage  api.KeyUsage
	Algorithm api.KeyAlgorithm
	PublicKey []byte
	// Seed is the 32-byte private key seed.
	Seed [32]byte
}

// Fingerprint is the fingerprint of the public key.
func (k HeldApplicationKey) Fingerprint() string { return Fingerprint(k.PublicKey) }

// Signer is the ApplicationSigner of a signing key.
func (k HeldApplicationKey) Signer() ApplicationSigner {
	seed := k.Seed
	return ApplicationSigner{KeyID: k.KeyID, Algorithm: k.Algorithm, PrivateKeyBytes: seed[:]}
}

// IsClassical reports whether the key has an algorithm from before the
// post-quantum migration.
func (k HeldApplicationKey) IsClassical() bool { return isClassicalAlgorithm(k.Algorithm) }

// ApplicationKeyService is the part of the home domain's ApplicationKeys
// service that MigrateToPostQuantum uses. *api.ApplicationKeysClient
// satisfies it. These operations take no API key: the signed request is the
// authentication.
type ApplicationKeyService interface {
	GetApplicationKeys(ctx context.Context, req api.GetApplicationKeysRequest) (api.GetApplicationKeysResponse, error)
	StartKeyChallenge(ctx context.Context, req api.StartApplicationKeyChallengeRequest) (api.StartApplicationKeyChallengeResponse, error)
	AddKey(ctx context.Context, req api.AddApplicationKeyRequest) (api.AddApplicationKeyResponse, error)
	RevokeKey(ctx context.Context, req api.RevokeApplicationKeyRequest) (api.RevokeApplicationKeyResponse, error)
}

var _ ApplicationKeyService = (*api.ApplicationKeysClient)(nil)

// PostQuantumMigration configures MigrateToPostQuantum.
type PostQuantumMigration struct {
	// Instance is the application instance that holds Keys.
	Instance InstanceRef
	// Keys are all the keys that the application holds for Instance.
	Keys []HeldApplicationKey
	// Save stores the whole key set durably. It is required.
	// MigrateToPostQuantum calls it with the old and the new keys before it
	// sends the first addition, and with only the remaining keys after the
	// last revocation. When Save fails, the migration stops. Do not delete
	// an old key from storage before the second call.
	Save func([]HeldApplicationKey) error
	// KeyLifetime is the requested lifetime of each new key. The home
	// domain can make it shorter. Defaults to 365 days.
	KeyLifetime time.Duration
	// RequestLifetime is the validity window of each signed request.
	// Defaults to 5 minutes.
	RequestLifetime time.Duration
	// NewKeyID gives the key id of the post-quantum key that replaces old.
	// It must be the same for the same old key on each run, so that a
	// stopped migration continues. Defaults to old.KeyID + "-pq".
	NewKeyID func(old HeldApplicationKey) string
	// Now gives the current time. Defaults to time.Now.
	Now func() time.Time
}

// PostQuantumMigrationResult tells what MigrateToPostQuantum did.
type PostQuantumMigrationResult struct {
	// Keys is the key set that the application holds now.
	Keys []HeldApplicationKey
	// Added are the key ids that the home domain attested in this run.
	Added []string
	// Revoked are the key ids that this run revoked.
	Revoked []string
}

const (
	defaultMigrationKeyLifetime     = 365 * 24 * time.Hour
	defaultMigrationRequestLifetime = 5 * time.Minute
)

// MigrateToPostQuantum moves an application instance from classical keys to
// post-quantum keys. Call it at startup; it does nothing when no classical
// key is left. It can stop at any step and continue on the next run:
//
//  1. It asks the home domain which keys are attested and which are revoked
//     (ApplicationKeys/get-application-keys). It uses that answer only to
//     plan the steps; every step is authorized by signatures.
//  2. For each classical key that is not revoked, it makes a new key of the
//     same use (ML-DSA-65 for sign, X-Wing for agree), unless the
//     replacement already exists in Keys. It saves the old and the new keys
//     (Save) before it sends a write request.
//  3. For each replacement that is not attested, it gets a challenge
//     (start-key-challenge) and adds the key (add-key). Two attested
//     signing keys sign each addition. Before the sunset these can be the
//     old Ed25519 keys. A new signing key also signs its own possession
//     proof. A new X-Wing key opens its sealed challenge.
//  4. It revokes each old key with two attested post-quantum signing keys
//     (revoke-key), and saves the remaining keys (Save).
//
// After ClassicalSunsetUnix the home domain refuses classical signatures, so
// a migration that is not complete fails with ErrClassicalSunset.
func MigrateToPostQuantum(ctx context.Context, service ApplicationKeyService, m PostQuantumMigration) (PostQuantumMigrationResult, error) {
	if m.Save == nil {
		return PostQuantumMigrationResult{}, &ApplicationKeyError{Kind: ErrBadConfiguration, Detail: "Save is required"}
	}
	if m.KeyLifetime <= 0 {
		m.KeyLifetime = defaultMigrationKeyLifetime
	}
	if m.RequestLifetime <= 0 {
		m.RequestLifetime = defaultMigrationRequestLifetime
	}
	if m.NewKeyID == nil {
		m.NewKeyID = func(old HeldApplicationKey) string { return old.KeyID + "-pq" }
	}
	if m.Now == nil {
		m.Now = time.Now
	}

	held := append([]HeldApplicationKey(nil), m.Keys...)
	result := PostQuantumMigrationResult{Keys: held}
	var classical []HeldApplicationKey
	for _, k := range held {
		if k.IsClassical() {
			classical = append(classical, k)
		}
	}
	if len(classical) == 0 {
		return result, nil
	}
	if !ClassicalAcceptedAt(m.Now()) {
		return result, &ApplicationKeyError{Kind: ErrClassicalSunset, Detail: "the instance still holds classical keys; it needs a new registration"}
	}

	// The home domain's view of the instance. It only plans the steps;
	// every step is authorized by signatures.
	current, err := service.GetApplicationKeys(ctx, api.GetApplicationKeysRequest{
		SubjectUserId: m.Instance.SubjectUserID,
		ApplicationId: m.Instance.ApplicationID,
		InstanceId:    m.Instance.InstanceID,
	})
	if err != nil {
		return result, err
	}
	attested, revoked := attestedKeyState(current, m.Instance)

	// One replacement for each classical key that is not revoked. Save
	// before any write request, so that no attested key exists whose seed
	// is lost.
	replacements := make([]HeldApplicationKey, 0, len(classical))
	generated := false
	for _, old := range classical {
		if revoked[old.KeyID] {
			continue
		}
		id := m.NewKeyID(old)
		if existing, ok := findHeldKey(held, id); ok {
			if want, _ := ExpectedAlgorithm(old.KeyUsage); existing.Algorithm != want || existing.KeyUsage != old.KeyUsage {
				return result, &ApplicationKeyError{Kind: ErrBadConfiguration, Detail: "key " + id + " exists and is not a post-quantum " + enumLabel(old.KeyUsage) + " key"}
			}
			replacements = append(replacements, existing)
			continue
		}
		fresh, err := newHeldKey(id, old.KeyUsage)
		if err != nil {
			return result, err
		}
		held = append(held, fresh)
		replacements = append(replacements, fresh)
		generated = true
	}
	if generated {
		if err := m.Save(held); err != nil {
			return result, fmt.Errorf("saving the new application keys: %w", err)
		}
		result.Keys = held
	}

	// Add the replacements. Signing keys first, so that the new signing
	// keys can authorize the later additions too.
	sort.SliceStable(replacements, func(i, j int) bool {
		return replacements[i].KeyUsage == KeyUsageSign && replacements[j].KeyUsage != KeyUsageSign
	})
	for _, key := range replacements {
		if attested[key.KeyID] == key.Fingerprint() {
			continue
		}
		if err := addHeldKey(ctx, service, m, held, attested, revoked, key); err != nil {
			return result, fmt.Errorf("adding application key %s: %w", key.KeyID, err)
		}
		attested[key.KeyID] = key.Fingerprint()
		result.Added = append(result.Added, key.KeyID)
	}

	// Revoke the old keys, then save the remaining set.
	for _, old := range classical {
		if revoked[old.KeyID] {
			continue
		}
		signers := quorumSigners(held, attested, revoked, old.KeyID, true)
		if len(signers) < RevocationQuorum {
			return result, &ApplicationKeyError{Kind: ErrInsufficientSignatures, Got: len(signers), Need: RevocationQuorum, Detail: "post-quantum signing keys to revoke " + old.KeyID}
		}
		revocation, err := SignRevocation(m.Instance, old.KeyID, old.Fingerprint(), m.Now().UTC().Truncate(time.Second), signers[:RevocationQuorum])
		if err != nil {
			return result, err
		}
		if _, err := service.RevokeKey(ctx, api.RevokeApplicationKeyRequest{Revocation: revocation}); err != nil {
			return result, fmt.Errorf("revoking application key %s: %w", old.KeyID, err)
		}
		revoked[old.KeyID] = true
		result.Revoked = append(result.Revoked, old.KeyID)
	}
	remaining := make([]HeldApplicationKey, 0, len(held))
	for _, k := range held {
		if !(k.IsClassical() && revoked[k.KeyID]) {
			remaining = append(remaining, k)
		}
	}
	if err := m.Save(remaining); err != nil {
		return result, fmt.Errorf("saving the application keys after the revocations: %w", err)
	}
	result.Keys = remaining
	return result, nil
}

func findHeldKey(keys []HeldApplicationKey, keyID string) (HeldApplicationKey, bool) {
	for _, k := range keys {
		if k.KeyID == keyID {
			return k, true
		}
	}
	return HeldApplicationKey{}, false
}

func newHeldKey(keyID string, usage api.KeyUsage) (HeldApplicationKey, error) {
	key := HeldApplicationKey{KeyID: keyID, KeyUsage: usage}
	var err error
	switch usage {
	case KeyUsageSign:
		key.Algorithm = AlgorithmMlDsa65
		key.PublicKey, key.Seed, err = GenerateSigningKeyPair()
	case KeyUsageAgree:
		key.Algorithm = AlgorithmXWing
		key.PublicKey, key.Seed, err = GenerateKemKeyPair()
	default:
		return key, &ApplicationKeyError{Kind: ErrUsageMismatch, Detail: "expected sign or agree, got " + enumLabel(usage)}
	}
	return key, err
}

// attestedKeyState reads the home domain's answer: the fingerprint of each
// attested key id, and the revoked key ids. A record of another instance is
// ignored.
func attestedKeyState(resp api.GetApplicationKeysResponse, instance InstanceRef) (map[string]string, map[string]bool) {
	attested := make(map[string]string)
	revoked := make(map[string]bool)
	for _, signed := range resp.Keys {
		a, err := api.DecodeApplicationKeyAttestation(signed.Attestation)
		if err != nil || checkIdentity(instance, a.SubjectUserId, a.SubjectDomain, a.ApplicationId, a.InstanceId) != nil {
			continue
		}
		attested[a.KeyId] = a.Fingerprint
	}
	for _, rev := range resp.Revocations {
		if checkIdentity(instance, rev.SubjectUserId, rev.SubjectDomain, rev.ApplicationId, rev.InstanceId) == nil {
			revoked[rev.TargetKeyId] = true
		}
	}
	return attested, revoked
}

// quorumSigners gives the held signing keys that the home domain attests,
// are not revoked, and are not excluded. Post-quantum keys come first. With
// pqOnly, classical keys are left out.
func quorumSigners(held []HeldApplicationKey, attested map[string]string, revoked map[string]bool, excluded string, pqOnly bool) []ApplicationSigner {
	var pq, classical []ApplicationSigner
	for _, k := range held {
		if k.KeyID == excluded || k.KeyUsage != KeyUsageSign || revoked[k.KeyID] || attested[k.KeyID] != k.Fingerprint() {
			continue
		}
		if k.IsClassical() {
			classical = append(classical, k.Signer())
		} else {
			pq = append(pq, k.Signer())
		}
	}
	if pqOnly {
		return pq
	}
	return append(pq, classical...)
}

func addHeldKey(ctx context.Context, service ApplicationKeyService, m PostQuantumMigration, held []HeldApplicationKey, attested map[string]string, revoked map[string]bool, key HeldApplicationKey) error {
	signers := quorumSigners(held, attested, revoked, key.KeyID, false)
	if len(signers) < AdditionQuorum {
		return &ApplicationKeyError{Kind: ErrInsufficientSignatures, Got: len(signers), Need: AdditionQuorum}
	}
	challenge, err := service.StartKeyChallenge(ctx, api.StartApplicationKeyChallengeRequest{
		SubjectUserId: m.Instance.SubjectUserID,
		ApplicationId: m.Instance.ApplicationID,
		InstanceId:    m.Instance.InstanceID,
		Purpose:       PurposeAdd,
		KeyUsage:      key.KeyUsage,
		Algorithm:     key.Algorithm,
		PublicKey:     key.PublicKey,
	})
	if err != nil {
		return err
	}
	var nonce []byte
	var possessionSigner *ApplicationSigner
	switch key.KeyUsage {
	case KeyUsageSign:
		if challenge.Challenge == nil {
			return &ApplicationKeyError{Kind: ErrDecode, Detail: "the home domain sent no challenge for a signing key"}
		}
		nonce = *challenge.Challenge
		signer := key.Signer()
		possessionSigner = &signer
	default:
		if challenge.SealedChallenge == nil {
			return &ApplicationKeyError{Kind: ErrDecode, Detail: "the home domain sent no sealed challenge for a KEM key"}
		}
		if nonce, err = OpenChallenge(*challenge.SealedChallenge, key.Seed); err != nil {
			return err
		}
	}
	now := m.Now().UTC().Truncate(time.Second)
	addition := api.ApplicationKeyAddition{
		SubjectUserId:               m.Instance.SubjectUserID,
		SubjectDomain:               m.Instance.SubjectDomain,
		ApplicationId:               m.Instance.ApplicationID,
		InstanceId:                  m.Instance.InstanceID,
		KeyId:                       key.KeyID,
		KeyUsage:                    key.KeyUsage,
		Algorithm:                   key.Algorithm,
		PublicKey:                   key.PublicKey,
		Fingerprint:                 key.Fingerprint(),
		RequestedKeyLifetimeSeconds: int64(m.KeyLifetime / time.Second),
		ChallengeId:                 challenge.ChallengeId,
		Challenge:                   nonce,
		RequestedAt:                 now,
		ExpiresAt:                   now.Add(m.RequestLifetime),
	}
	signed, err := SignAddition(addition, signers[:AdditionQuorum], possessionSigner)
	if err != nil {
		return err
	}
	_, err = service.AddKey(ctx, api.AddApplicationKeyRequest{Request: signed})
	return err
}
