package regularrp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	api "github.com/catalystcommunity/linkkeys/sdks/regular-rp/go/generated"
)

// A Go caller opens a session with a Go audience. The audience gets the
// caller's keys through a CachedResolver over a fake RP, and verifies the
// caller's application claims through the same fake RP. No test opens a
// network connection.

const (
	rtHomeDomain  = "caller-home.example"
	rtOtherDomain = "other.example"
	rtInstance    = "caller-instance-1"
)

var (
	rtCaller   = api.ApplicationRef{SubjectUserId: "018f0000-0000-7000-8000-0000000000c1", SubjectDomain: rtHomeDomain, ApplicationId: "billing"}
	rtAudience = api.ApplicationRef{SubjectUserId: "018f0000-0000-7000-8000-0000000000a1", SubjectDomain: "audience.example", ApplicationId: "ledger"}
)

// sessionFakeRP answers Rp/resolve-application-keys with the caller's
// attested keys, and Rp/verify-application-claims with CheckApplicationClaim
// over the known domain keys.
type sessionFakeRP struct {
	keys       api.RpResolveApplicationKeysResponse
	domainKeys []DomainKeySet
	fail       atomic.Bool
	calls      atomic.Int32
	// answer, when set, replaces the verify-application-claims answer.
	answer func(api.RpVerifyApplicationClaimsRequest) api.RpVerifyClaimsResponse
}

func (f *sessionFakeRP) Call(_ context.Context, service, op string, payload []byte) ([]byte, error) {
	f.calls.Add(1)
	if f.fail.Load() {
		return nil, errors.New("simulated RP failure")
	}
	switch {
	case service == "Rp" && op == "resolve-application-keys":
		req, err := api.DecodeRpResolveApplicationKeysRequest(payload)
		if err != nil {
			return nil, err
		}
		if req.InstanceId != f.keys.InstanceId || req.ApplicationId != f.keys.ApplicationId {
			return nil, fmt.Errorf("unknown instance %s/%s", req.ApplicationId, req.InstanceId)
		}
		return api.EncodeRpResolveApplicationKeysResponse(f.keys)
	case service == "Rp" && op == "verify-application-claims":
		req, err := api.DecodeRpVerifyApplicationClaimsRequest(payload)
		if err != nil {
			return nil, err
		}
		if f.answer != nil {
			return api.EncodeRpVerifyClaimsResponse(f.answer(req))
		}
		var resp api.RpVerifyClaimsResponse
		for _, c := range req.Claims {
			resp.Checks = append(resp.Checks, CheckApplicationClaim(c, req.Application, f.domainKeys, time.Now()))
		}
		return api.EncodeRpVerifyClaimsResponse(resp)
	}
	return nil, fmt.Errorf("unexpected call %s/%s", service, op)
}

func (f *sessionFakeRP) CallReply(_ context.Context, service, op string, _ []byte) (api.WireReply, error) {
	return api.WireReply{}, fmt.Errorf("unexpected CallReply %s/%s", service, op)
}

type rtWorld struct {
	rp        *sessionFakeRP
	signer    ApplicationSigner
	held      []api.ApplicationClaim
	clock     *testClock
	resolver  *CachedResolver
	homePriv  ed25519.PrivateKey
	otherPriv ed25519.PrivateKey
}

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func signAppClaim(t *testing.T, claimType, value, domain, keyID string, priv ed25519.PrivateKey, now time.Time) api.ApplicationClaim {
	t.Helper()
	attested := ActAsTime(now.Add(-time.Minute))
	expires := ActAsTime(now.Add(time.Hour))
	payload := must[[]byte](t)(ApplicationClaimSignPayload("claim-"+claimType, claimType, []byte(value), rtCaller, domain, expires, attested))
	return api.ApplicationClaim{
		ClaimId:     "claim-" + claimType,
		Application: rtCaller,
		ClaimType:   claimType,
		ClaimValue:  []byte(value),
		Signatures:  []api.ClaimSignature{{Domain: domain, SignedByKeyId: keyID, Signature: ed25519.Sign(priv, payload)}},
		AttestedAt:  attested,
		ExpiresAt:   expires,
	}
}

func newRTWorld(t *testing.T) *rtWorld {
	t.Helper()
	now := time.Now()
	homeKey, homePriv := newDomainKey(t, "home-key-1")
	otherKey, otherPriv := newDomainKey(t, "other-key-1")
	signer, ref := appKey(t, "caller-key-a")

	attestation := api.ApplicationKeyAttestation{
		SubjectUserId:        rtCaller.SubjectUserId,
		SubjectDomain:        rtCaller.SubjectDomain,
		ApplicationId:        rtCaller.ApplicationId,
		InstanceId:           rtInstance,
		KeyId:                ref.KeyID,
		KeyUsage:             KeyUsageSign,
		Algorithm:            AlgorithmEd25519,
		PublicKey:            ref.PublicKey,
		Fingerprint:          ref.Fingerprint,
		KeyCreatedAt:         ActAsTime(now.Add(-time.Hour)),
		KeyExpiresAt:         ActAsTime(now.Add(365 * 24 * time.Hour)),
		AttestedAt:           ActAsTime(now),
		AttestationExpiresAt: ActAsTime(now.Add(24 * time.Hour)),
	}
	attestationBytes := must[[]byte](t)(api.EncodeApplicationKeyAttestation(attestation))
	rp := &sessionFakeRP{
		keys: api.RpResolveApplicationKeysResponse{
			SubjectUserId: rtCaller.SubjectUserId,
			SubjectDomain: rtCaller.SubjectDomain,
			ApplicationId: rtCaller.ApplicationId,
			InstanceId:    rtInstance,
			ApplicationKeys: []api.SignedApplicationKeyAttestation{{
				Attestation: attestationBytes,
				Signatures: []api.ClaimSignature{{
					Domain:        rtHomeDomain,
					SignedByKeyId: homeKey.KeyId,
					Signature:     ed25519.Sign(homePriv, AttestationSignatureInput(attestationBytes)),
				}},
			}},
			HomeDomainKeys:       []api.DomainPublicKey{homeKey},
			FetchedAt:            ActAsTime(now),
			RevocationsCheckedAt: ActAsTime(now),
			CacheStatus:          api.RpCacheStatusRefreshed,
		},
		domainKeys: []DomainKeySet{
			{Domain: rtHomeDomain, Keys: []api.DomainPublicKey{homeKey}},
			{Domain: rtOtherDomain, Keys: []api.DomainPublicKey{otherKey}},
		},
	}
	clock := &testClock{now: now}
	return &rtWorld{
		rp:     rp,
		signer: signer,
		held: []api.ApplicationClaim{
			signAppClaim(t, "tier", "gold", rtHomeDomain, homeKey.KeyId, homePriv, now),
			// Only another domain signed this claim. It never counts.
			signAppClaim(t, "region", "eu", rtOtherDomain, otherKey.KeyId, otherPriv, now),
			signAppClaim(t, "secret", "x", rtHomeDomain, homeKey.KeyId, homePriv, now),
		},
		clock:     clock,
		resolver:  NewCachedResolver(rp, CachedResolverOptions{Now: clock.Now, TTL: time.Minute}),
		homePriv:  homePriv,
		otherPriv: otherPriv,
	}
}

func (w *rtWorld) audience(t *testing.T, allowStale bool) *Audience {
	t.Helper()
	return must[*Audience](t)(NewAudience(AudienceOptions{
		OwnApplication: rtAudience,
		Keys:           w.resolver,
		AllowStaleKeys: allowStale,
		Now:            w.clock.Now,
	}))
}

// open runs the caller side for one challenge and gives the signed open as
// the audience receives it (encoded and decoded).
func (w *rtWorld) open(t *testing.T, challenge api.ApplicationSessionChallenge) (*CallerSession, api.SignedApplicationSessionOpen) {
	t.Helper()
	var give []api.ApplicationClaim
	if challenge.RequestedClaims != nil {
		sel := SelectClaimsForRequest(*challenge.RequestedClaims, w.held, []string{"tier", "region"})
		give = sel.Claims
	}
	caller, signed, err := OpenCallerSession(challenge, rtAudience, rtCaller, rtInstance, w.signer, 30*time.Minute, give, w.clock.Now())
	if err != nil {
		t.Fatalf("open caller session: %v", err)
	}
	wire := must[[]byte](t)(api.EncodeSignedApplicationSessionOpen(signed))
	return caller, must[api.SignedApplicationSessionOpen](t)(api.DecodeSignedApplicationSessionOpen(wire))
}

func TestApplicationSessionRoundTrip(t *testing.T) {
	ctx := context.Background()
	w := newRTWorld(t)
	audience := w.audience(t, false)

	// 1. The audience makes a challenge and asks for claims.
	challenge := must[api.ApplicationSessionChallenge](t)(audience.Challenge(ctx, &api.ApplicationClaimRequest{Required: []string{"tier", "secret"}, Optional: []string{"region"}}))
	if len(challenge.Challenge) != ChallengeBytes || !SameApplication(challenge.Audience, rtAudience) {
		t.Fatalf("challenge %+v", challenge)
	}

	// 2. The caller opens the session. "secret" is held but not allowed.
	caller, signed := w.open(t, challenge)
	if len(signed.Claims) != 2 {
		t.Fatalf("caller gave %d claims", len(signed.Claims))
	}

	// 3. The audience verifies the open.
	session := must[VerifiedApplicationSession](t)(audience.OpenSession(ctx, signed))
	if !SameApplication(session.Caller(), rtCaller) || session.InstanceID() != rtInstance || session.KeyID() != w.signer.KeyID ||
		!bytes.Equal(session.SessionID(), caller.SessionID()) {
		t.Fatalf("session %+v", session)
	}
	if err := caller.Accept(session.Accepted()); err != nil {
		t.Fatalf("accept: %v", err)
	}

	// The challenge is single use.
	_, err := audience.OpenSession(ctx, signed)
	wantMismatch(t, "second use of a challenge", err, "challenge")

	// 4. The audience checks the claims through its RP, for the session's
	// caller.
	checks := must[[]api.ClaimCheck](t)(VerifyApplicationClaims(ctx, w.rp, session.Caller(), signed.Claims))
	if c, ok := ApplicationClaimVerified(checks, signed.Claims, session.Caller(), "tier"); !ok || string(c.ClaimValue) != "gold" {
		t.Fatalf("tier: %v %+v", ok, checks)
	}
	if _, ok := ApplicationClaimVerified(checks, signed.Claims, session.Caller(), "region"); ok {
		t.Fatal("a claim that only another domain signed counted")
	}
	other := session.Caller()
	other.ApplicationId = "someone-else"
	if _, ok := ApplicationClaimVerified(checks, signed.Claims, other, "tier"); ok {
		t.Fatal("a claim counted for another application")
	}

	// 5. The audience keeps the session in its own storage between requests.
	stored := session.ToAudienceStorage()
	restored := must[VerifiedApplicationSession](t)(RestoreSessionFromAudienceStorage(stored))

	// 6. The caller signs calls. Out of order is fine; a replay is not.
	payload := []byte("charge 10")
	first := must[string](t)(caller.AuthText("Billing", "charge", payload, w.clock.Now()))
	second := must[string](t)(caller.AuthText("Billing", "charge", payload, w.clock.Now()))
	for _, text := range []string{second, first} {
		if _, err := audience.VerifyCall(ctx, restored, text, "Billing", "charge", payload); err != nil {
			t.Fatalf("call: %v", err)
		}
	}
	_, err = audience.VerifyCall(ctx, session, first, "Billing", "charge", payload)
	wantSessionKind(t, "replay", err, ErrAppSessionReplay)
	third := must[string](t)(caller.AuthText("Billing", "charge", payload, w.clock.Now()))
	_, err = audience.VerifyCall(ctx, session, third, "Billing", "refund", payload)
	wantMismatch(t, "another op", err, "request_digest")
	_, err = audience.VerifyCall(ctx, session, "Bearer abc", "Billing", "charge", payload)
	wantSessionKind(t, "another auth scheme", err, ErrAppSessionBadAuthText)

	// A restored session uses the same replay window as the original.
	if session.ReplayKey() != restored.ReplayKey() {
		t.Fatal("a restored session has another replay key")
	}
}

func TestAudienceRefusesStaleKeysByDefault(t *testing.T) {
	ctx := context.Background()
	w := newRTWorld(t)
	strict := w.audience(t, false)
	lenient := must[*Audience](t)(NewAudience(AudienceOptions{OwnApplication: rtAudience, Keys: w.resolver, AllowStaleKeys: true, Challenges: strict.opts.Challenges, Now: w.clock.Now}))

	// A first open fills the resolver cache.
	_, signed := w.open(t, must[api.ApplicationSessionChallenge](t)(strict.Challenge(ctx, nil)))
	must[VerifiedApplicationSession](t)(strict.OpenSession(ctx, signed))

	// The RP goes down and the cache entry passes its TTL.
	w.rp.fail.Store(true)
	w.clock.advance(2 * time.Minute)
	_, signed = w.open(t, must[api.ApplicationSessionChallenge](t)(strict.Challenge(ctx, nil)))
	_, err := strict.OpenSession(ctx, signed)
	wantSessionKind(t, "stale keys", err, ErrAppSessionStaleKeys)

	_, signed = w.open(t, must[api.ApplicationSessionChallenge](t)(lenient.Challenge(ctx, nil)))
	if _, err := lenient.OpenSession(ctx, signed); err != nil {
		t.Fatalf("AllowStaleKeys: %v", err)
	}
}

func TestAudienceKeysUnavailable(t *testing.T) {
	ctx := context.Background()
	w := newRTWorld(t)
	audience := w.audience(t, false)
	w.rp.fail.Store(true)
	_, signed := w.open(t, must[api.ApplicationSessionChallenge](t)(audience.Challenge(ctx, nil)))
	_, err := audience.OpenSession(ctx, signed)
	e := wantSessionKind(t, "keys unavailable", err, ErrAppSessionKeysUnavailable)
	var noCache *NoCachedResultError
	if !errors.As(e, &noCache) {
		t.Fatalf("cause %v", e.Cause)
	}
}

func TestAudienceChecksBeforeItResolvesKeys(t *testing.T) {
	ctx := context.Background()
	w := newRTWorld(t)
	audience := w.audience(t, false)

	// A challenge that the audience never issued.
	forged := api.ApplicationSessionChallenge{Audience: rtAudience, Challenge: bytes.Repeat([]byte{7}, 32), ExpiresAt: w.clock.Now().Add(time.Minute)}
	_, signed := w.open(t, forged)
	_, err := audience.OpenSession(ctx, signed)
	wantMismatch(t, "unknown challenge", err, "challenge")

	// An open for another audience.
	other := must[*Audience](t)(NewAudience(AudienceOptions{OwnApplication: rtCaller, Keys: w.resolver, Now: w.clock.Now}))
	_, signed = w.open(t, must[api.ApplicationSessionChallenge](t)(audience.Challenge(ctx, nil)))
	_, err = other.OpenSession(ctx, signed)
	wantMismatch(t, "another audience", err, "audience")

	// An expired challenge is used up, even when refused.
	challenge := must[api.ApplicationSessionChallenge](t)(audience.Challenge(ctx, nil))
	_, signed = w.open(t, challenge)
	w.clock.advance(audience.opts.ChallengeLifetime + time.Second)
	_, err = audience.OpenSession(ctx, signed)
	wantSessionKind(t, "expired challenge", err, ErrAppSessionChallengeExpired)
	_, err = audience.OpenSession(ctx, signed)
	wantMismatch(t, "expired challenge, second use", err, "challenge")

	if n := w.rp.calls.Load(); n != 0 {
		t.Fatalf("%d RP calls for opens that fail before the key check", n)
	}

	_, err = audience.OpenSession(ctx, api.SignedApplicationSessionOpen{Open: []byte{0xff}})
	wantSessionKind(t, "bad bytes", err, ErrAppSessionDecode)
}

func TestNewAudienceRefusesMissingConfiguration(t *testing.T) {
	w := newRTWorld(t)
	if _, err := NewAudience(AudienceOptions{Keys: w.resolver}); err == nil {
		t.Fatal("no OwnApplication was accepted")
	}
	if _, err := NewAudience(AudienceOptions{OwnApplication: rtAudience}); err == nil {
		t.Fatal("no Keys was accepted")
	}
}

// -- Stores -------------------------------------------------------------------

func TestMemoryChallengeStore(t *testing.T) {
	ctx := context.Background()
	clock := &testClock{now: time.Now()}
	s := NewMemoryChallengeStore(2)
	s.now = clock.Now
	exp := clock.Now().Add(time.Minute)
	for _, c := range []string{"a", "b"} {
		if err := s.Put(ctx, []byte(c), exp); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Put(ctx, []byte("c"), exp); !errors.Is(err, ErrChallengeStoreFull) {
		t.Fatalf("full store: %v", err)
	}
	if got, ok, _ := s.Take(ctx, []byte("a")); !ok || !got.Equal(exp) {
		t.Fatal("take a")
	}
	if _, ok, _ := s.Take(ctx, []byte("a")); ok {
		t.Fatal("a challenge was taken two times")
	}
	if err := s.Put(ctx, []byte("c"), exp); err != nil {
		t.Fatal(err)
	}
	// Expired challenges make room.
	clock.advance(2 * time.Minute)
	if err := s.Put(ctx, []byte("d"), clock.Now().Add(time.Minute)); err != nil {
		t.Fatalf("expired challenges were not removed: %v", err)
	}
}

func TestMemoryChallengeStoreTakeIsAtomic(t *testing.T) {
	ctx := context.Background()
	s := NewMemoryChallengeStore(0)
	if err := s.Put(ctx, []byte("one"), time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	var found atomic.Int32
	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, ok, _ := s.Take(ctx, []byte("one")); ok {
				found.Add(1)
			}
		}()
	}
	wg.Wait()
	if found.Load() != 1 {
		t.Fatalf("%d takes found the challenge", found.Load())
	}
}

func TestMemoryReplayStore(t *testing.T) {
	ctx := context.Background()
	clock := &testClock{now: time.Now()}
	s := NewMemoryReplayStore()
	s.now = clock.Now
	exp := clock.Now().Add(time.Minute)

	var accepted atomic.Int32
	var wg sync.WaitGroup
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, _ := s.CheckAndRecord(ctx, "session-a", exp, 5); ok {
				accepted.Add(1)
			}
		}()
	}
	wg.Wait()
	if accepted.Load() != 1 {
		t.Fatalf("counter 5 accepted %d times", accepted.Load())
	}
	if ok, _ := s.CheckAndRecord(ctx, "session-b", exp, 5); !ok {
		t.Fatal("another session shares the window")
	}

	// The window of an expired session goes at the next sweep.
	clock.advance(2 * time.Minute)
	if ok, _ := s.CheckAndRecord(ctx, "session-c", clock.Now().Add(time.Minute), 1); !ok {
		t.Fatal("session-c")
	}
	s.mu.Lock()
	n := len(s.windows)
	s.mu.Unlock()
	if n != 1 {
		t.Fatalf("%d windows after the sweep, want 1", n)
	}
}

// -- Rp/verify-application-claims -----------------------------------------------

func TestVerifyApplicationClaimsChecksTheAnswer(t *testing.T) {
	ctx := context.Background()
	w := newRTWorld(t)
	claims := w.held[:2]

	var got api.RpVerifyApplicationClaimsRequest
	w.rp.answer = func(req api.RpVerifyApplicationClaimsRequest) api.RpVerifyClaimsResponse {
		got = req
		var resp api.RpVerifyClaimsResponse
		for _, c := range req.Claims {
			resp.Checks = append(resp.Checks, CheckApplicationClaim(c, req.Application, w.rp.domainKeys, time.Now()))
		}
		return resp
	}
	checks := must[[]api.ClaimCheck](t)(VerifyApplicationClaims(ctx, w.rp, rtCaller, claims))
	if !SameApplication(got.Application, rtCaller) || len(got.Claims) != 2 || len(checks) != 2 {
		t.Fatalf("request %+v", got)
	}
	if !checks[0].Verified || checks[1].Verified {
		t.Fatalf("checks %+v", checks)
	}

	w.rp.answer = func(api.RpVerifyApplicationClaimsRequest) api.RpVerifyClaimsResponse {
		return api.RpVerifyClaimsResponse{Checks: checks[:1]}
	}
	if _, err := VerifyApplicationClaims(ctx, w.rp, rtCaller, claims); err == nil {
		t.Fatal("a short answer was accepted")
	}
	w.rp.answer = func(api.RpVerifyApplicationClaimsRequest) api.RpVerifyClaimsResponse {
		return api.RpVerifyClaimsResponse{Checks: []api.ClaimCheck{checks[1], checks[0]}}
	}
	if _, err := VerifyApplicationClaims(ctx, w.rp, rtCaller, claims); err == nil {
		t.Fatal("an answer in another order was accepted")
	}
	calls := w.rp.calls.Load()
	if _, err := VerifyApplicationClaims(ctx, w.rp, api.ApplicationRef{SubjectDomain: rtHomeDomain}, claims); err == nil {
		t.Fatal("an empty application was accepted")
	}
	if w.rp.calls.Load() != calls {
		t.Fatal("an empty application reached the RP")
	}
}
