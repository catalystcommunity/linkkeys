package regularrp

import (
	"context"
	"crypto/rand"
	"errors"
	"sync"
	"time"

	api "github.com/catalystcommunity/linkkeys/sdks/regular-rp/go/generated"
)

// The audience side of an application session: issue challenges, open
// sessions, and verify each call. See appsession.go for the protocol.
//
// The audience must keep two kinds of state:
//
//   - The challenges it issued, until each one is used or expires. Each
//     challenge is accepted one time (ChallengeStore).
//   - A replay window for each session (ReplayStore).
//
// It can also keep each verified session between requests
// (VerifiedApplicationSession.ToAudienceStorage).
//
// The in-memory stores work for one process. When more than one process
// serves the audience, supply stores that all of them share.

// ChallengeBytes is the size of a session challenge.
const ChallengeBytes = 32

// NewApplicationSessionChallenge makes a challenge for one session open: 32
// random bytes that expire at now + lifetime (whole seconds). requested is
// the application claims that the audience asks for, or nil. Keep the
// challenge in a ChallengeStore before you give it to the caller.
func NewApplicationSessionChallenge(audience api.ApplicationRef, lifetime time.Duration, requested *api.ApplicationClaimRequest, now time.Time) (api.ApplicationSessionChallenge, error) {
	challenge := make([]byte, ChallengeBytes)
	if _, err := rand.Read(challenge); err != nil {
		return api.ApplicationSessionChallenge{}, &ApplicationSessionError{Kind: ErrAppSessionCrypto, Cause: err}
	}
	return api.ApplicationSessionChallenge{
		Audience:        audience,
		Challenge:       challenge,
		ExpiresAt:       wholeSeconds(now.Add(lifetime)),
		RequestedClaims: requested,
	}, nil
}

// ---------------------------------------------------------------------------
// Stores
// ---------------------------------------------------------------------------

// ChallengeStore keeps the challenges that the audience issued. Each
// challenge is accepted one time.
type ChallengeStore interface {
	// Put keeps an issued challenge until expiresAt.
	Put(ctx context.Context, challenge []byte, expiresAt time.Time) error
	// Take removes a challenge and gives its expiry. found is false when
	// the store does not hold the challenge. Take must be atomic: when two
	// calls take the same challenge, only one of them finds it.
	Take(ctx context.Context, challenge []byte) (expiresAt time.Time, found bool, err error)
}

// ReplayStore keeps one ReplayWindow for each session.
type ReplayStore interface {
	// CheckAndRecord gives counter to the replay window of the session with
	// sessionKey (VerifiedApplicationSession.ReplayKey), and keeps the
	// changed window. It must be atomic for each sessionKey. A new key starts
	// with an empty window. The store can forget a window after expiresAt.
	//
	// A store in a database keeps the two values of ReplayWindow.Parts. It
	// loads them with ReplayWindowFromParts, calls CheckAndRecord, and
	// writes the new parts, in one transaction that locks the row.
	CheckAndRecord(ctx context.Context, sessionKey string, expiresAt time.Time, counter uint64) (accepted bool, err error)
}

// ErrChallengeStoreFull is the error of MemoryChallengeStore.Put when the
// store holds MaxEntries challenges that have not expired.
var ErrChallengeStoreFull = errors.New("challenge store is full")

// MemoryChallengeStore is a ChallengeStore in the memory of one process. It
// holds at most MaxEntries challenges, so a party that asks for many
// challenges cannot make it grow without limit.
type MemoryChallengeStore struct {
	maxEntries int
	now        func() time.Time

	mu      sync.Mutex
	entries map[string]time.Time
}

// NewMemoryChallengeStore makes a MemoryChallengeStore. maxEntries <= 0 means
// 10000.
func NewMemoryChallengeStore(maxEntries int) *MemoryChallengeStore {
	if maxEntries <= 0 {
		maxEntries = 10_000
	}
	return &MemoryChallengeStore{maxEntries: maxEntries, now: time.Now, entries: make(map[string]time.Time)}
}

// Put keeps challenge until expiresAt. When the store is full, it first
// removes the expired challenges. If it is still full, it refuses with
// ErrChallengeStoreFull.
func (s *MemoryChallengeStore) Put(_ context.Context, challenge []byte, expiresAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.entries) >= s.maxEntries {
		now := s.now()
		for k, exp := range s.entries {
			if !now.Before(exp) {
				delete(s.entries, k)
			}
		}
		if len(s.entries) >= s.maxEntries {
			return ErrChallengeStoreFull
		}
	}
	s.entries[string(challenge)] = expiresAt
	return nil
}

// Take removes challenge and gives its expiry.
func (s *MemoryChallengeStore) Take(_ context.Context, challenge []byte) (time.Time, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	exp, ok := s.entries[string(challenge)]
	if ok {
		delete(s.entries, string(challenge))
	}
	return exp, ok, nil
}

// MemoryReplayStore is a ReplayStore in the memory of one process. It
// removes the window of an expired session from time to time.
type MemoryReplayStore struct {
	now func() time.Time

	mu        sync.Mutex
	windows   map[string]*memoryReplayEntry
	lastSweep time.Time
}

type memoryReplayEntry struct {
	window    ReplayWindow
	expiresAt time.Time
}

// replaySweepInterval is how often MemoryReplayStore removes expired
// windows, at most.
const replaySweepInterval = time.Minute

// NewMemoryReplayStore makes an empty MemoryReplayStore.
func NewMemoryReplayStore() *MemoryReplayStore {
	return &MemoryReplayStore{now: time.Now, windows: make(map[string]*memoryReplayEntry)}
}

// CheckAndRecord gives counter to the window of sessionKey.
func (s *MemoryReplayStore) CheckAndRecord(_ context.Context, sessionKey string, expiresAt time.Time, counter uint64) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.windows[sessionKey]
	if !ok {
		s.sweep()
		entry = &memoryReplayEntry{expiresAt: expiresAt}
		s.windows[sessionKey] = entry
	}
	if expiresAt.After(entry.expiresAt) {
		entry.expiresAt = expiresAt
	}
	return entry.window.CheckAndRecord(counter), nil
}

// sweep removes the windows of expired sessions. VerifyCall refuses each
// call of an expired session before the replay check, so such a window is
// not needed. The caller holds s.mu.
func (s *MemoryReplayStore) sweep() {
	now := s.now()
	if now.Sub(s.lastSweep) < replaySweepInterval {
		return
	}
	s.lastSweep = now
	for k, e := range s.windows {
		if !now.Before(e.expiresAt) {
			delete(s.windows, k)
		}
	}
}

// ---------------------------------------------------------------------------
// The audience
// ---------------------------------------------------------------------------

// KeyResolver gives the verified application keys of one instance.
// *CachedResolver is a KeyResolver.
type KeyResolver interface {
	Resolve(ctx context.Context, instance InstanceRef, maxCacheAgeSeconds *int64) (ResolveResult, error)
}

// AudienceOptions configures an Audience.
type AudienceOptions struct {
	// OwnApplication is this audience's own application, from its
	// configuration. Never take it from a request. Required.
	OwnApplication api.ApplicationRef
	// Keys resolves the attested keys of a caller instance, usually a
	// *CachedResolver over your RP. Required.
	Keys KeyResolver
	// MaxCacheAgeSeconds is given to Keys.Resolve. nil uses the RP default.
	MaxCacheAgeSeconds *int64
	// AllowStaleKeys lets a session open with a stale resolver result
	// (FreshnessStale: the RP could not be reached, and the result is the
	// last verified material). A session open gives a session, so the
	// default (false) refuses a stale result. Set it to true only when you
	// accept that a key revoked since the last fetch can open a session.
	AllowStaleKeys bool
	// Challenges keeps the issued challenges. nil uses a new
	// MemoryChallengeStore.
	Challenges ChallengeStore
	// Replay keeps the replay window of each session. nil uses a new
	// MemoryReplayStore.
	Replay ReplayStore
	// ChallengeLifetime is how long a challenge is valid. Defaults to 5
	// minutes.
	ChallengeLifetime time.Duration
	// MaxLifetimeSeconds is the longest session the audience accepts.
	// Defaults to 3600.
	MaxLifetimeSeconds int64
	// MaxCallAgeSeconds is the largest age of a call. Defaults to 300.
	MaxCallAgeSeconds int64
	// SkewSeconds is the clock skew allowed between caller and audience.
	// Defaults to 60.
	SkewSeconds int64
	// Now overrides the clock (tests only). Defaults to time.Now.
	Now func() time.Time
}

// Audience serves the audience side of application sessions. It is safe for
// concurrent use when its stores are.
type Audience struct {
	opts AudienceOptions
}

// NewAudience makes an Audience. It fills in the defaults of opts.
func NewAudience(opts AudienceOptions) (*Audience, error) {
	own := opts.OwnApplication
	if own.SubjectUserId == "" || own.SubjectDomain == "" || own.ApplicationId == "" {
		return nil, &ProtocolError{Detail: "audience: OwnApplication must have all three fields"}
	}
	if opts.Keys == nil {
		return nil, &ProtocolError{Detail: "audience: Keys must not be nil"}
	}
	if opts.Challenges == nil {
		opts.Challenges = NewMemoryChallengeStore(0)
	}
	if opts.Replay == nil {
		opts.Replay = NewMemoryReplayStore()
	}
	if opts.ChallengeLifetime <= 0 {
		opts.ChallengeLifetime = 5 * time.Minute
	}
	if opts.MaxLifetimeSeconds <= 0 {
		opts.MaxLifetimeSeconds = 3_600
	}
	if opts.MaxCallAgeSeconds <= 0 {
		opts.MaxCallAgeSeconds = 300
	}
	if opts.SkewSeconds <= 0 {
		opts.SkewSeconds = 60
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	return &Audience{opts: opts}, nil
}

// Challenge makes a challenge, keeps it in the challenge store, and gives it
// to you to send to the caller. requested is the application claims that you
// ask for, or nil.
func (a *Audience) Challenge(ctx context.Context, requested *api.ApplicationClaimRequest) (api.ApplicationSessionChallenge, error) {
	challenge, err := NewApplicationSessionChallenge(a.opts.OwnApplication, a.opts.ChallengeLifetime, requested, a.opts.Now())
	if err != nil {
		return api.ApplicationSessionChallenge{}, err
	}
	if err := a.opts.Challenges.Put(ctx, challenge.Challenge, challenge.ExpiresAt); err != nil {
		return api.ApplicationSessionChallenge{}, &ApplicationSessionError{Kind: ErrAppSessionStore, Cause: err}
	}
	return challenge, nil
}

// OpenSession verifies a session open from a caller:
//
//  1. It takes the open's challenge from the challenge store. The challenge
//     is then used, whatever the result.
//  2. It runs the checks of VerifySessionOpen that need no keys (audience,
//     challenge, times, session id). Thus an open that fails them causes no
//     RP call.
//  3. It resolves the keys of the caller instance. It refuses a stale result
//     unless AllowStaleKeys is set.
//  4. It runs VerifySessionOpen with those keys.
//
// On success, send session.Accepted() to the caller. Keep the session (for
// example with ToAudienceStorage) and use it for each call. The claims in
// signed.Claims are not checked here: check them with
// VerifyApplicationClaims and session.Caller().
//
// A valid session proves the origin of the calls. It gives no authority.
// Your own policy decides what the caller can do.
func (a *Audience) OpenSession(ctx context.Context, signed api.SignedApplicationSessionOpen) (VerifiedApplicationSession, error) {
	now := a.opts.Now()
	open, err := decodeOpen(signed)
	if err != nil {
		return VerifiedApplicationSession{}, err
	}
	var issued []byte
	var challengeExpiresAt time.Time
	if len(open.Challenge) > 0 {
		exp, found, err := a.opts.Challenges.Take(ctx, open.Challenge)
		if err != nil {
			return VerifiedApplicationSession{}, &ApplicationSessionError{Kind: ErrAppSessionStore, Cause: err}
		}
		if found {
			issued, challengeExpiresAt = open.Challenge, exp
		}
	}
	verifyCtx := SessionOpenContext{
		OwnApplication:     a.opts.OwnApplication,
		IssuedChallenge:    issued,
		ChallengeExpiresAt: challengeExpiresAt,
		MaxLifetimeSeconds: a.opts.MaxLifetimeSeconds,
		Now:                now,
		SkewSeconds:        a.opts.SkewSeconds,
	}
	// With no keys, VerifySessionOpen fails at check 6 (untrusted key) when
	// checks 1 to 5 pass, and gives the same refusal as the full check when
	// one of them fails.
	if _, err := VerifySessionOpen(signed, verifyCtx); !isSessionErrorKind(err, ErrAppSessionUntrustedKey) {
		if err == nil {
			// An empty key set holds no key, so this does not occur.
			err = sessionErr(ErrAppSessionUntrustedKey, "")
		}
		return VerifiedApplicationSession{}, err
	}

	caller := UnverifiedSessionCaller{Caller: open.Caller, InstanceID: open.InstanceId}
	result, err := a.opts.Keys.Resolve(ctx, caller.InstanceRef(), a.opts.MaxCacheAgeSeconds)
	if err != nil {
		return VerifiedApplicationSession{}, &ApplicationSessionError{Kind: ErrAppSessionKeysUnavailable, Cause: err}
	}
	if result.Freshness == FreshnessStale && !a.opts.AllowStaleKeys {
		return VerifiedApplicationSession{}, sessionErr(ErrAppSessionStaleKeys, "the RP could not refresh the caller's keys")
	}
	verifyCtx.CallerKeys = result.Keys
	return VerifySessionOpen(signed, verifyCtx)
}

func isSessionErrorKind(err error, kind ApplicationSessionErrorKind) bool {
	var e *ApplicationSessionError
	return errors.As(err, &e) && e.Kind == kind
}

// VerifyCall verifies one CSIL-RPC request in a session. authText is the
// `auth` field of the envelope. service, op, and payload are the values of
// the envelope. It runs VerifyCall, then gives the counter to the replay
// store, and refuses a counter that the store refuses (ErrAppSessionReplay).
func (a *Audience) VerifyCall(ctx context.Context, session VerifiedApplicationSession, authText, service, op string, payload []byte) (VerifiedApplicationCall, error) {
	signed, err := DecodeCallAuth(authText)
	if err != nil {
		return VerifiedApplicationCall{}, err
	}
	return a.VerifySignedCall(ctx, session, signed, CSILRPCRequestDigest(service, op, payload))
}

// VerifySignedCall verifies one signed call whose request digest your own
// protocol defines. It runs VerifyCall and the replay check, as
// Audience.VerifyCall does.
func (a *Audience) VerifySignedCall(ctx context.Context, session VerifiedApplicationSession, signed api.SignedApplicationCall, requestDigest []byte) (VerifiedApplicationCall, error) {
	call, err := VerifyCall(session, signed, requestDigest, a.opts.Now(), a.opts.MaxCallAgeSeconds, a.opts.SkewSeconds)
	if err != nil {
		return VerifiedApplicationCall{}, err
	}
	accepted, err := a.opts.Replay.CheckAndRecord(ctx, session.ReplayKey(), session.ExpiresAt(), call.Counter)
	if err != nil {
		return VerifiedApplicationCall{}, &ApplicationSessionError{Kind: ErrAppSessionStore, Cause: err}
	}
	if !accepted {
		return VerifiedApplicationCall{}, sessionErr(ErrAppSessionReplay, "")
	}
	return call, nil
}
