package regularrp

import (
	"crypto/rand"
	"math"
	"sync"
	"sync/atomic"
	"time"

	api "github.com/catalystcommunity/linkkeys/sdks/regular-rp/go/generated"
)

// The caller side of an application session: open a session with an
// audience, then sign each request. See appsession.go for the protocol.

// NewSessionID gives a new random session id of MaxSessionIDBytes bytes.
func NewSessionID() ([]byte, error) {
	id := make([]byte, MaxSessionIDBytes)
	if _, err := rand.Read(id); err != nil {
		return nil, &ApplicationSessionError{Kind: ErrAppSessionCrypto, Cause: err}
	}
	return id, nil
}

// CallerSession is a session that this application opened with an audience.
// It holds the session id, the signing key, the expiry, and the call
// counter. It is safe for concurrent use: each call gets its own counter.
//
// The private key stays in this process. A CallerSession holds the key, so
// keep it only in memory.
type CallerSession struct {
	sessionID []byte
	signer    ApplicationSigner
	// counter is the last counter used. The first call uses 1.
	counter atomic.Uint64

	mu        sync.Mutex
	expiresAt time.Time
}

// OpenCallerSession builds and signs a session open for challenge.
//
//   - audience is the application that you mean to call, from your own
//     configuration. It must equal challenge.Audience. Never take the
//     audience from the challenge alone: a party in the middle can relay a
//     challenge from another audience to you.
//   - caller and instanceID are your own application and instance.
//   - signer is one of the instance's attested signing keys (ML-DSA-65).
//   - lifetime is the session life that you ask for. The audience can give
//     less. Call Accept with its answer.
//   - claims are the application claims that you give to this audience.
//     Select them with SelectClaimsForRequest and challenge.RequestedClaims.
//
// Send the returned open to the audience.
func OpenCallerSession(challenge api.ApplicationSessionChallenge, audience, caller api.ApplicationRef, instanceID string, signer ApplicationSigner, lifetime time.Duration, claims []api.ApplicationClaim, now time.Time) (*CallerSession, api.SignedApplicationSessionOpen, error) {
	if !SameApplication(challenge.Audience, audience) {
		return nil, api.SignedApplicationSessionOpen{}, sessionMismatch("audience")
	}
	if !now.Before(challenge.ExpiresAt) {
		return nil, api.SignedApplicationSessionOpen{}, sessionErr(ErrAppSessionChallengeExpired, "")
	}
	sessionID, err := NewSessionID()
	if err != nil {
		return nil, api.SignedApplicationSessionOpen{}, err
	}
	open := api.ApplicationSessionOpen{
		Caller:     caller,
		InstanceId: instanceID,
		Audience:   audience,
		Challenge:  challenge.Challenge,
		SessionId:  sessionID,
		OpenedAt:   wholeSeconds(now),
		ExpiresAt:  wholeSeconds(now.Add(lifetime)),
	}
	signed, err := SignSessionOpen(open, signer, claims)
	if err != nil {
		return nil, api.SignedApplicationSessionOpen{}, err
	}
	return &CallerSession{sessionID: sessionID, signer: signer, expiresAt: open.ExpiresAt}, signed, nil
}

// Accept applies the audience's answer to the open. The audience can give a
// shorter session than you asked for, never a longer one: Accept refuses a
// later expiry.
func (s *CallerSession) Accept(accepted api.ApplicationSessionAccepted) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if accepted.ExpiresAt.After(s.expiresAt) {
		return sessionErr(ErrAppSessionBadLifetime, "the audience gave a later expiry than the caller asked for")
	}
	s.expiresAt = accepted.ExpiresAt
	return nil
}

// SessionID gives the session id.
func (s *CallerSession) SessionID() []byte { return append([]byte(nil), s.sessionID...) }

// ExpiresAt gives the session expiry.
func (s *CallerSession) ExpiresAt() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.expiresAt
}

// SignRequest signs one request with the next counter. requestDigest is the
// digest of the request, as the audience's protocol defines it (for a
// CSIL-RPC request, CSILRPCRequestDigest). It refuses when the session has
// expired at now.
//
// Counters are given in order, but concurrent requests can arrive out of
// order. The audience accepts that inside its 64-counter window. Do not hold
// back many signed requests: a request more than 64 counters behind the
// newest one is refused.
func (s *CallerSession) SignRequest(requestDigest []byte, now time.Time) (api.SignedApplicationCall, error) {
	if !now.Before(s.ExpiresAt()) {
		return api.SignedApplicationCall{}, sessionErr(ErrAppSessionExpired, "")
	}
	counter, ok := s.nextCounter()
	if !ok {
		return api.SignedApplicationCall{}, sessionErr(ErrAppSessionBadCounter, "the session has used all counters; open a new session")
	}
	return SignCall(s.sessionID, counter, requestDigest, now, s.signer)
}

// nextCounter gives each caller a different counter, starting at 1. It never
// wraps: after math.MaxInt64 it refuses.
func (s *CallerSession) nextCounter() (uint64, bool) {
	for {
		last := s.counter.Load()
		if last >= math.MaxInt64 {
			return 0, false
		}
		if s.counter.CompareAndSwap(last, last+1) {
			return last + 1, true
		}
	}
}

// AuthText signs one CSIL-RPC request and gives the `lkapp1.` text for the
// `auth` field of its envelope. service, op, and payload must be the exact
// values that the envelope carries.
func (s *CallerSession) AuthText(service, op string, payload []byte, now time.Time) (string, error) {
	signed, err := s.SignRequest(CSILRPCRequestDigest(service, op, payload), now)
	if err != nil {
		return "", err
	}
	return EncodeCallAuth(signed)
}
