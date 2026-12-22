package regularrp

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"math"
	"strings"
	"sync"
	"testing"
	"time"

	api "github.com/catalystcommunity/linkkeys/sdks/regular-rp/go/generated"
)

// Unit tests for the pure session functions. They port the unit tests of
// crates/liblinkkeys/src/application_session.rs, with keys made here, and
// add the Go-only parts: the caller counter, the auth text decoder, and the
// stored form.

const (
	sessSkew        = 60
	sessMaxLifetime = 3_600
	sessMaxAge      = 300
	sessInstance    = "caller-instance-1"
	sessKeyID       = "caller-key-1"
)

var (
	sessNow       = time.Date(2026, 10, 6, 12, 0, 0, 0, time.UTC)
	sessChallenge = bytes.Repeat([]byte{0xc4}, 32)
	sessID        = bytes.Repeat([]byte{0x5e}, 16)
	sessCaller    = api.ApplicationRef{SubjectUserId: "018f0000-0000-7000-8000-0000000000c1", SubjectDomain: "caller.example", ApplicationId: "caller-app"}
	sessAudience  = api.ApplicationRef{SubjectUserId: "018f0000-0000-7000-8000-0000000000a1", SubjectDomain: "audience.example", ApplicationId: "audience-app"}
)

// seededKey is a fixed ML-DSA-65 key from a one-byte seed, as in the Rust
// tests.
func seededKey(seed byte) ([]byte, ApplicationSigner) {
	pub, priv := seededMlDsaKey(seed)
	return pub, ApplicationSigner{KeyID: sessKeyID, Algorithm: AlgorithmMlDsa65, PrivateKeyBytes: priv.Seed()}
}

func sessAttestation(keyID string, pub []byte) api.ApplicationKeyAttestation {
	return api.ApplicationKeyAttestation{
		SubjectUserId:        sessCaller.SubjectUserId,
		SubjectDomain:        sessCaller.SubjectDomain,
		ApplicationId:        sessCaller.ApplicationId,
		InstanceId:           sessInstance,
		KeyId:                keyID,
		KeyUsage:             KeyUsageSign,
		Algorithm:            AlgorithmMlDsa65,
		PublicKey:            pub,
		Fingerprint:          Fingerprint(pub),
		KeyCreatedAt:         time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyExpiresAt:         time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
		AttestedAt:           time.Date(2026, 10, 6, 0, 0, 0, 0, time.UTC),
		AttestationExpiresAt: time.Date(2026, 10, 7, 0, 0, 0, 0, time.UTC),
	}
}

func sessKeySet(keys ...VerifiedApplicationKey) VerifiedApplicationKeySet {
	set := VerifiedApplicationKeySet{RevokedKeyIDs: map[string]bool{}}
	for _, k := range keys {
		if k.Status.Kind == KeyStatusRevoked {
			set.RevokedKeyIDs[k.Attestation.KeyId] = true
		}
		set.Keys = append(set.Keys, k)
	}
	return set
}

func sessCallerKeys() VerifiedApplicationKeySet {
	pub, _ := seededKey(1)
	return sessKeySet(VerifiedApplicationKey{Attestation: sessAttestation(sessKeyID, pub)})
}

func sessOpen() api.ApplicationSessionOpen {
	return api.ApplicationSessionOpen{
		Caller:     sessCaller,
		InstanceId: sessInstance,
		Audience:   sessAudience,
		Challenge:  sessChallenge,
		SessionId:  sessID,
		OpenedAt:   sessNow,
		ExpiresAt:  sessNow.Add(30 * time.Minute),
	}
}

func signSessOpen(t *testing.T, open api.ApplicationSessionOpen) api.SignedApplicationSessionOpen {
	t.Helper()
	_, signer := seededKey(1)
	return must[api.SignedApplicationSessionOpen](t)(SignSessionOpen(open, signer, nil))
}

// signOpenRaw signs the CBOR of open under tag, without the caller-side
// checks.
func signOpenRaw(t *testing.T, open api.ApplicationSessionOpen, tag, keyID string, signer ApplicationSigner) api.SignedApplicationSessionOpen {
	t.Helper()
	b := must[[]byte](t)(api.EncodeApplicationSessionOpen(open))
	sig := must[[]byte](t)(signWithAlgorithm(AlgorithmMlDsa65, envelopeSignatureInput(tag, b), signer.PrivateKeyBytes))
	return api.SignedApplicationSessionOpen{Open: b, Signature: api.ApplicationKeySignature{SignedByKeyId: keyID, Signature: sig}}
}

type sessCtx struct{ SessionOpenContext }

func newSessCtx() sessCtx {
	return sessCtx{SessionOpenContext{
		OwnApplication:     sessAudience,
		IssuedChallenge:    sessChallenge,
		ChallengeExpiresAt: sessNow.Add(5 * time.Minute),
		CallerKeys:         sessCallerKeys(),
		MaxLifetimeSeconds: sessMaxLifetime,
		Now:                sessNow,
		SkewSeconds:        sessSkew,
	}}
}

func (c sessCtx) verify(signed api.SignedApplicationSessionOpen) (VerifiedApplicationSession, error) {
	return VerifySessionOpen(signed, c.SessionOpenContext)
}

func testSession(t *testing.T) VerifiedApplicationSession {
	t.Helper()
	return must[VerifiedApplicationSession](t)(newSessCtx().verify(signSessOpen(t, sessOpen())))
}

func wantSessionKind(t *testing.T, name string, err error, kind ApplicationSessionErrorKind) *ApplicationSessionError {
	t.Helper()
	var e *ApplicationSessionError
	if !errors.As(err, &e) || e.Kind != kind {
		t.Fatalf("%s: want %s, got %v", name, kind, err)
	}
	return e
}

func wantMismatch(t *testing.T, name string, err error, field string) {
	t.Helper()
	if e := wantSessionKind(t, name, err, ErrAppSessionMismatch); e.Field != field {
		t.Fatalf("%s: mismatch of %s, want %s", name, e.Field, field)
	}
}

func wantUntrustedKey(t *testing.T, name string, err error, kind ApplicationKeyErrorKind) {
	t.Helper()
	wantSessionKind(t, name, err, ErrAppSessionUntrustedKey)
	var k *ApplicationKeyError
	if !errors.As(err, &k) || k.Kind != kind {
		t.Fatalf("%s: want key error %s, got %v", name, kind, err)
	}
}

// -- Open ---------------------------------------------------------------------

func TestSessionOpenRoundTrip(t *testing.T) {
	signed := signSessOpen(t, sessOpen())
	peek := must[UnverifiedSessionCaller](t)(PeekSessionOpen(signed))
	if !SameApplication(peek.Caller, sessCaller) || peek.InstanceID != sessInstance {
		t.Fatalf("peek: %+v", peek)
	}
	s := must[VerifiedApplicationSession](t)(newSessCtx().verify(signed))
	pub, _ := seededKey(1)
	if !SameApplication(s.Caller(), sessCaller) || s.InstanceID() != sessInstance || s.KeyID() != sessKeyID ||
		!bytes.Equal(s.PublicKey(), pub) || !bytes.Equal(s.SessionID(), sessID) ||
		!s.ExpiresAt().Equal(sessNow.Add(30*time.Minute)) || !s.Accepted().ExpiresAt.Equal(s.ExpiresAt()) {
		t.Fatalf("session: %+v", s)
	}
}

func TestSessionOpenRefusals(t *testing.T) {
	_, signer := seededKey(1)

	ctx := newSessCtx()
	ctx.OwnApplication.ApplicationId = "someone-else"
	_, err := ctx.verify(signSessOpen(t, sessOpen()))
	wantMismatch(t, "wrong audience", err, "audience")

	ctx = newSessCtx()
	ctx.IssuedChallenge = bytes.Repeat([]byte{0x11}, 32)
	_, err = ctx.verify(signSessOpen(t, sessOpen()))
	wantMismatch(t, "wrong challenge", err, "challenge")
	ctx.IssuedChallenge = nil
	o := sessOpen()
	o.Challenge = nil
	_, err = ctx.verify(signSessOpen(t, o))
	wantMismatch(t, "empty challenge", err, "challenge")

	ctx = newSessCtx()
	ctx.ChallengeExpiresAt = sessNow
	_, err = ctx.verify(signSessOpen(t, sessOpen()))
	wantSessionKind(t, "expired challenge", err, ErrAppSessionChallengeExpired)

	for _, d := range []time.Duration{sessSkew + 1, -(sessSkew + 1)} {
		ctx = newSessCtx()
		ctx.Now = sessNow.Add(d * time.Second)
		_, err = ctx.verify(signSessOpen(t, sessOpen()))
		wantSessionKind(t, "opened_at out of range", err, ErrAppSessionOpenedAtOutOfRange)
	}
	for _, d := range []time.Duration{sessSkew, -sessSkew} {
		ctx = newSessCtx()
		ctx.Now = sessNow.Add(d * time.Second)
		if _, err := ctx.verify(signSessOpen(t, sessOpen())); err != nil {
			t.Fatalf("opened_at at the skew edge: %v", err)
		}
	}

	// A lifetime that is not positive.
	o = sessOpen()
	o.ExpiresAt = o.OpenedAt
	_, err = SignSessionOpen(o, signer, nil)
	wantSessionKind(t, "sign zero lifetime", err, ErrAppSessionBadLifetime)
	_, err = newSessCtx().verify(signOpenRaw(t, o, SessionOpenTag, sessKeyID, signer))
	wantSessionKind(t, "verify zero lifetime", err, ErrAppSessionBadLifetime)
	// A session that already ended at now.
	o = sessOpen()
	o.OpenedAt = sessNow.Add(-30 * time.Second)
	o.ExpiresAt = sessNow.Add(-time.Second)
	_, err = newSessCtx().verify(signOpenRaw(t, o, SessionOpenTag, sessKeyID, signer))
	wantSessionKind(t, "ended session", err, ErrAppSessionBadLifetime)

	for _, n := range []int{0, 15, 33} {
		o = sessOpen()
		o.SessionId = bytes.Repeat([]byte{1}, n)
		_, err = SignSessionOpen(o, signer, nil)
		wantSessionKind(t, "sign session id", err, ErrAppSessionBadSessionID)
		_, err = newSessCtx().verify(signOpenRaw(t, o, SessionOpenTag, sessKeyID, signer))
		wantSessionKind(t, "verify session id", err, ErrAppSessionBadSessionID)
	}
	o = sessOpen()
	o.SessionId = bytes.Repeat([]byte{1}, 32)
	if _, err := newSessCtx().verify(signSessOpen(t, o)); err != nil {
		t.Fatalf("32-byte session id: %v", err)
	}

	_, err = newSessCtx().verify(signOpenRaw(t, sessOpen(), SessionOpenTag, "caller-key-9", signer))
	wantUntrustedKey(t, "unknown key", err, ErrUnknownKey)

	// A key-agreement key.
	pub, _ := seededKey(1)
	agree := sessAttestation(sessKeyID, pub)
	agree.KeyUsage, agree.Algorithm = KeyUsageAgree, AlgorithmXWing
	ctx = newSessCtx()
	ctx.CallerKeys = sessKeySet(VerifiedApplicationKey{Attestation: agree})
	_, err = ctx.verify(signSessOpen(t, sessOpen()))
	wantUntrustedKey(t, "agree key", err, ErrUsageMismatch)

	ctx = newSessCtx()
	ctx.CallerKeys = sessKeySet(VerifiedApplicationKey{Attestation: sessAttestation(sessKeyID, pub), Status: KeyStatus{Kind: KeyStatusRevoked, RevokedAt: sessNow.Add(-time.Hour)}})
	_, err = ctx.verify(signSessOpen(t, sessOpen()))
	wantUntrustedKey(t, "revoked key", err, ErrKeyRevoked)

	ctx.CallerKeys = sessKeySet(VerifiedApplicationKey{Attestation: sessAttestation(sessKeyID, pub), Status: KeyStatus{Kind: KeyStatusAttestationExpired}})
	_, err = ctx.verify(signSessOpen(t, sessOpen()))
	wantUntrustedKey(t, "attestation expired (status)", err, ErrAttestationExpired)
	// The set was classified earlier; the attestation expired since.
	a := sessAttestation(sessKeyID, pub)
	a.AttestationExpiresAt = sessNow
	ctx.CallerKeys = sessKeySet(VerifiedApplicationKey{Attestation: a})
	_, err = ctx.verify(signSessOpen(t, sessOpen()))
	wantUntrustedKey(t, "attestation expired (now)", err, ErrAttestationExpired)
	a = sessAttestation(sessKeyID, pub)
	a.KeyExpiresAt = sessNow
	ctx.CallerKeys = sessKeySet(VerifiedApplicationKey{Attestation: a})
	_, err = ctx.verify(signSessOpen(t, sessOpen()))
	wantUntrustedKey(t, "key expired", err, ErrKeyExpired)

	// A key of another instance, application, account, or domain.
	for _, change := range []func(*api.ApplicationKeyAttestation){
		func(a *api.ApplicationKeyAttestation) { a.InstanceId = "caller-instance-2" },
		func(a *api.ApplicationKeyAttestation) { a.ApplicationId = "other-app" },
		func(a *api.ApplicationKeyAttestation) { a.SubjectUserId = "someone-else" },
		func(a *api.ApplicationKeyAttestation) { a.SubjectDomain = "other.example" },
	} {
		a := sessAttestation(sessKeyID, pub)
		change(&a)
		ctx.CallerKeys = sessKeySet(VerifiedApplicationKey{Attestation: a})
		_, err = ctx.verify(signSessOpen(t, sessOpen()))
		wantUntrustedKey(t, "key of another instance", err, ErrIdentityMismatch)
	}

	_, other := seededKey(2)
	_, err = newSessCtx().verify(signOpenRaw(t, sessOpen(), SessionOpenTag, sessKeyID, other))
	wantSessionKind(t, "other private key", err, ErrAppSessionBadSignature)
	tampered := signSessOpen(t, sessOpen())
	o = sessOpen()
	o.ExpiresAt = o.ExpiresAt.Add(time.Minute)
	tampered.Open = must[[]byte](t)(api.EncodeApplicationSessionOpen(o))
	_, err = newSessCtx().verify(tampered)
	wantSessionKind(t, "tampered open", err, ErrAppSessionBadSignature)
	for _, tag := range []string{PresentationTag, CallTag} {
		_, err = newSessCtx().verify(signOpenRaw(t, sessOpen(), tag, sessKeyID, signer))
		wantSessionKind(t, "tag "+tag, err, ErrAppSessionBadSignature)
	}

	bad := signSessOpen(t, sessOpen())
	bad.Open = []byte{0xff, 0x00}
	_, err = PeekSessionOpen(bad)
	wantSessionKind(t, "peek bad bytes", err, ErrAppSessionDecode)
}

func TestSessionLifetimeIsCapped(t *testing.T) {
	o := sessOpen()
	o.ExpiresAt = sessNow.Add(7 * 24 * time.Hour)
	s := must[VerifiedApplicationSession](t)(newSessCtx().verify(signSessOpen(t, o)))
	if want := sessNow.Add(sessMaxLifetime * time.Second); !s.ExpiresAt().Equal(want) || !s.Accepted().ExpiresAt.Equal(want) {
		t.Fatalf("expiry %s, want %s", s.ExpiresAt(), want)
	}
}

// -- Storage ------------------------------------------------------------------

func TestSessionStorage(t *testing.T) {
	s := testSession(t)
	stored := s.ToAudienceStorage()
	// The Rust stored form is a CBOR array of ten items that starts with
	// the tag text.
	if want := append([]byte{0x8a}, cborText(storedSessionTag)...); !bytes.HasPrefix(stored, want) {
		t.Fatalf("stored form starts with %x", stored[:8])
	}
	restored := must[VerifiedApplicationSession](t)(RestoreSessionFromAudienceStorage(stored))
	if !SameApplication(restored.Caller(), s.Caller()) || restored.InstanceID() != s.InstanceID() ||
		restored.KeyID() != s.KeyID() || restored.Algorithm() != AlgorithmMlDsa65 || !bytes.Equal(restored.PublicKey(), s.PublicKey()) ||
		!bytes.Equal(restored.SessionID(), s.SessionID()) || !restored.ExpiresAt().Equal(s.ExpiresAt()) ||
		restored.ReplayKey() != s.ReplayKey() {
		t.Fatalf("restored %+v, want %+v", restored, s)
	}
	if !bytes.Equal(restored.ToAudienceStorage(), stored) {
		t.Fatalf("stored form is not stable")
	}

	pk := s.PublicKey()
	storedWithAlgorithm := func(tag string, algorithm int64, publicKey, sessionID []byte, expires int64, extra ...cborItem) []byte {
		items := []cborItem{cborText(tag), cborText(sessCaller.SubjectUserId), cborText(sessCaller.SubjectDomain),
			cborText(sessCaller.ApplicationId), cborText(sessInstance), cborText(sessKeyID),
			cborInt(algorithm), cborBytesVal(publicKey), cborBytesVal(sessionID), cborInt(expires)}
		return cborTuple(append(items, extra...)...)
	}
	storedWith := func(tag string, publicKey, sessionID []byte, expires int64, extra ...cborItem) []byte {
		return storedWithAlgorithm(tag, AlgorithmMlDsa65.ToNumber(), publicKey, sessionID, expires, extra...)
	}
	exp := s.ExpiresAt().Unix()
	for name, b := range map[string][]byte{
		"junk":              []byte("junk"),
		"empty":             nil,
		"other tag":         storedWith("something-else", pk, sessID, exp),
		"short key":         storedWith(storedSessionTag, pk[:31], sessID, exp),
		"x-wing algorithm":  storedWithAlgorithm(storedSessionTag, AlgorithmXWing.ToNumber(), pk, sessID, exp),
		"unknown algorithm": storedWithAlgorithm(storedSessionTag, 99, pk, sessID, exp),
		"ed25519 length":    storedWithAlgorithm(storedSessionTag, AlgorithmEd25519.ToNumber(), pk, sessID, exp),
		"short session id":  storedWith(storedSessionTag, pk, sessID[:15], exp),
		"eleven items":      storedWith(storedSessionTag, pk, sessID, exp, cborInt(1)),
		"trailing bytes":    append(stored, 0x00),
		"expiry too large":  storedWith(storedSessionTag, pk, sessID, math.MaxInt64),
	} {
		if _, err := RestoreSessionFromAudienceStorage(b); err == nil {
			t.Errorf("%s: restored", name)
		}
	}
	// A negative expiry is a valid (expired) session.
	old := must[VerifiedApplicationSession](t)(RestoreSessionFromAudienceStorage(storedWith(storedSessionTag, pk, sessID, -1)))
	if old.ExpiresAt().Unix() != -1 {
		t.Fatalf("negative expiry: %s", old.ExpiresAt())
	}
}

func TestSessionReplayKeySeparatesCallers(t *testing.T) {
	s := testSession(t)
	other := s
	other.caller.ApplicationId = "another-app"
	if s.ReplayKey() == other.ReplayKey() {
		t.Fatal("two callers with one session id share a replay key")
	}
	other = s
	other.instanceID = "caller-instance-2"
	if s.ReplayKey() == other.ReplayKey() {
		t.Fatal("two instances with one session id share a replay key")
	}
}

// -- Calls --------------------------------------------------------------------

var sessDigest = CSILRPCRequestDigest("Billing", "charge", []byte("payload"))

func sessCall(t *testing.T, counter uint64, calledAt time.Time) api.SignedApplicationCall {
	t.Helper()
	_, signer := seededKey(1)
	return must[api.SignedApplicationCall](t)(SignCall(sessID, counter, sessDigest, calledAt, signer))
}

func callRaw(t *testing.T, c api.ApplicationCall, tag, keyID string, signer ApplicationSigner) api.SignedApplicationCall {
	t.Helper()
	b := must[[]byte](t)(api.EncodeApplicationCall(c))
	sig := must[[]byte](t)(signWithAlgorithm(AlgorithmMlDsa65, envelopeSignatureInput(tag, b), signer.PrivateKeyBytes))
	return api.SignedApplicationCall{Call: b, Signature: api.ApplicationKeySignature{SignedByKeyId: keyID, Signature: sig}}
}

func baseCall() api.ApplicationCall {
	return api.ApplicationCall{SessionId: sessID, Counter: 1, RequestDigest: sessDigest, CalledAt: sessNow}
}

func checkCall(t *testing.T, signed api.SignedApplicationCall, at time.Time) (VerifiedApplicationCall, error) {
	t.Helper()
	return VerifyCall(testSession(t), signed, sessDigest, at, sessMaxAge, sessSkew)
}

func TestCallRoundTripAndRefusals(t *testing.T) {
	call := must[VerifiedApplicationCall](t)(checkCall(t, sessCall(t, 7, sessNow.Add(500*time.Millisecond)), sessNow))
	if call.Counter != 7 || !call.CalledAt.Equal(sessNow) {
		t.Fatalf("call %+v: called_at must be whole seconds", call)
	}

	end := testSession(t).ExpiresAt()
	_, err := checkCall(t, sessCall(t, 1, end), end)
	wantSessionKind(t, "after expiry", err, ErrAppSessionExpired)

	_, signer := seededKey(1)
	c := baseCall()
	c.SessionId = bytes.Repeat([]byte{0x11}, 16)
	_, err = checkCall(t, callRaw(t, c, CallTag, sessKeyID, signer), sessNow)
	wantMismatch(t, "session id", err, "session_id")

	_, other := seededKey(2)
	_, err = checkCall(t, callRaw(t, baseCall(), CallTag, "caller-key-2", other), sessNow)
	wantMismatch(t, "another key", err, "signed_by_key_id")
	_, err = checkCall(t, callRaw(t, baseCall(), CallTag, sessKeyID, other), sessNow)
	wantSessionKind(t, "session key id, another private key", err, ErrAppSessionBadSignature)

	for _, tag := range []string{SessionOpenTag, PresentationTag} {
		_, err = checkCall(t, callRaw(t, baseCall(), tag, sessKeyID, signer), sessNow)
		wantSessionKind(t, "tag "+tag, err, ErrAppSessionBadSignature)
	}

	tampered := sessCall(t, 1, sessNow)
	c = baseCall()
	c.Counter = 2
	tampered.Call = must[[]byte](t)(api.EncodeApplicationCall(c))
	_, err = checkCall(t, tampered, sessNow)
	wantSessionKind(t, "tampered", err, ErrAppSessionBadSignature)

	_, err = VerifyCall(testSession(t), sessCall(t, 1, sessNow), CSILRPCRequestDigest("Billing", "refund", []byte("payload")), sessNow, sessMaxAge, sessSkew)
	wantMismatch(t, "digest", err, "request_digest")

	_, err = checkCall(t, sessCall(t, 1, sessNow.Add(-(sessMaxAge+sessSkew+1)*time.Second)), sessNow)
	wantSessionKind(t, "too old", err, ErrAppSessionCallExpired)
	if _, err := checkCall(t, sessCall(t, 1, sessNow.Add(-(sessMaxAge+sessSkew)*time.Second)), sessNow); err != nil {
		t.Fatalf("at the age edge: %v", err)
	}
	_, err = checkCall(t, sessCall(t, 1, sessNow.Add((sessSkew+1)*time.Second)), sessNow)
	wantSessionKind(t, "in the future", err, ErrAppSessionCallExpired)
	if _, err := checkCall(t, sessCall(t, 1, sessNow.Add(sessSkew*time.Second)), sessNow); err != nil {
		t.Fatalf("at the skew edge: %v", err)
	}

	for _, n := range []uint64{0, math.MaxInt64 + 1} {
		_, err = SignCall(sessID, n, sessDigest, sessNow, signer)
		wantSessionKind(t, "sign counter", err, ErrAppSessionBadCounter)
	}
	for _, n := range []int64{0, -1} {
		c = baseCall()
		c.Counter = n
		_, err = checkCall(t, callRaw(t, c, CallTag, sessKeyID, signer), sessNow)
		wantSessionKind(t, "verify counter", err, ErrAppSessionBadCounter)
	}

	restored := must[VerifiedApplicationSession](t)(RestoreSessionFromAudienceStorage(testSession(t).ToAudienceStorage()))
	if _, err := VerifyCall(restored, sessCall(t, 3, sessNow), sessDigest, sessNow, sessMaxAge, sessSkew); err != nil {
		t.Fatalf("restored session: %v", err)
	}
}

// -- Replay window ------------------------------------------------------------

func TestReplayWindow(t *testing.T) {
	steps := func(name string, w *ReplayWindow, want map[uint64]bool, order ...uint64) {
		t.Helper()
		for _, c := range order {
			if got := w.CheckAndRecord(c); got != want[c] {
				t.Fatalf("%s: counter %d accepted %v, want %v", name, c, got, want[c])
			}
			want[c] = false // a second time is always refused
		}
	}

	var w ReplayWindow
	if w.CheckAndRecord(0) || w != (ReplayWindow{}) {
		t.Fatal("zero was accepted or changed the window")
	}
	steps("duplicate", &w, map[uint64]bool{1: true, 2: true}, 1, 1, 2, 2, 1)

	w = ReplayWindow{}
	steps("out of order", &w, map[uint64]bool{10: true, 8: true, 9: true, 1: true}, 10, 8, 9, 1, 8)
	if w.Highest() != 10 {
		t.Fatalf("highest %d", w.Highest())
	}

	w = ReplayWindow{}
	// 100 - 63 is the oldest counter inside the window.
	steps("too old", &w, map[uint64]bool{100: true, 37: true}, 100, 37, 36, 1)

	w = ReplayWindow{}
	steps("large jump", &w, map[uint64]bool{1: true, 2: true, 1000: true, 999: true, math.MaxUint64: true, math.MaxUint64 - 63: true},
		1, 2, 1000, 2, 1000, 999, math.MaxUint64, 1000, math.MaxUint64, math.MaxUint64-63, math.MaxUint64-64)

	w = ReplayWindow{}
	for _, c := range []uint64{5, 3, 9} {
		w.CheckAndRecord(c)
	}
	restored := ReplayWindowFromParts(w.Parts())
	if restored != w {
		t.Fatalf("restored %+v, want %+v", restored, w)
	}
	if restored.CheckAndRecord(3) || !restored.CheckAndRecord(4) {
		t.Fatal("restored window lost its state")
	}
	// Bits below counter 1 are cleared.
	if h, s := ReplayWindowFromParts(2, math.MaxUint64).Parts(); h != 2 || s != 0b11 {
		t.Fatalf("parts %d %b", h, s)
	}
	if h, s := ReplayWindowFromParts(0, math.MaxUint64).Parts(); h != 0 || s != 0 {
		t.Fatalf("parts %d %b", h, s)
	}
	if h, s := ReplayWindowFromParts(64, math.MaxUint64).Parts(); h != 64 || s != math.MaxUint64 {
		t.Fatalf("parts %d %b", h, s)
	}
}

// -- Digest and auth text -----------------------------------------------------

func TestRequestDigestIsSHA256OfCBORTriple(t *testing.T) {
	// CBOR: array(3), text(7) "Billing", text(6) "charge", bytes(7) "payload".
	input := append([]byte{0x83, 0x67}, "Billing"...)
	input = append(append(input, 0x66), "charge"...)
	input = append(append(input, 0x47), "payload"...)
	want := sha256Sum(input)
	if !bytes.Equal(sessDigest, want) {
		t.Fatal("digest differs")
	}
	if bytes.Equal(CSILRPCRequestDigest("ab", "c", nil), CSILRPCRequestDigest("a", "bc", nil)) {
		t.Fatal("the digest is ambiguous")
	}
}

func TestAuthText(t *testing.T) {
	signed := sessCall(t, 4, sessNow)
	text := must[string](t)(EncodeCallAuth(signed))
	if !strings.HasPrefix(text, "lkapp1.") || !IsCallAuth(text) || strings.Contains(text, "=") {
		t.Fatalf("auth text %q", text)
	}
	got := must[api.SignedApplicationCall](t)(DecodeCallAuth(text))
	if !bytes.Equal(got.Call, signed.Call) || !bytes.Equal(got.Signature.Signature, signed.Signature.Signature) {
		t.Fatal("round trip differs")
	}

	if IsCallAuth("Bearer abc") {
		t.Fatal("IsCallAuth accepted another scheme")
	}
	body := strings.TrimPrefix(text, CallAuthPrefix)
	for _, bad := range []string{
		"Bearer abc",
		"lkapp1.!!!",
		"LKAPP1." + body,
		text + "=", // padding
		CallAuthPrefix + body[:10] + "\n" + body[10:], // the Go decoder skips a newline
		CallAuthPrefix + body[:10] + "\r" + body[10:],
		"lkapp1.AB", // non-zero padding bits
	} {
		_, err := DecodeCallAuth(bad)
		wantSessionKind(t, bad, err, ErrAppSessionBadAuthText)
	}
	_, err := DecodeCallAuth("lkapp1.AAAA")
	wantSessionKind(t, "not CBOR", err, ErrAppSessionDecode)
}

// -- Caller session -----------------------------------------------------------

func newTestCallerSession(t *testing.T) *CallerSession {
	t.Helper()
	_, signer := seededKey(1)
	challenge := api.ApplicationSessionChallenge{Audience: sessAudience, Challenge: sessChallenge, ExpiresAt: sessNow.Add(5 * time.Minute)}
	s, signed, err := OpenCallerSession(challenge, sessAudience, sessCaller, sessInstance, signer, 30*time.Minute, nil, sessNow.Add(250*time.Millisecond))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	open := must[api.ApplicationSessionOpen](t)(api.DecodeApplicationSessionOpen(signed.Open))
	if !open.OpenedAt.Equal(sessNow) || !open.ExpiresAt.Equal(sessNow.Add(30*time.Minute)) || len(open.SessionId) != MaxSessionIDBytes {
		t.Fatalf("open %+v", open)
	}
	if _, err := newSessCtx().verify(signed); err != nil {
		t.Fatalf("the audience refused the open: %v", err)
	}
	return s
}

func TestCallerSessionOpenRefusals(t *testing.T) {
	_, signer := seededKey(1)
	challenge := api.ApplicationSessionChallenge{Audience: sessAudience, Challenge: sessChallenge, ExpiresAt: sessNow.Add(5 * time.Minute)}
	other := sessAudience
	other.ApplicationId = "relay"
	_, _, err := OpenCallerSession(challenge, other, sessCaller, sessInstance, signer, time.Hour, nil, sessNow)
	wantMismatch(t, "audience from another party", err, "audience")
	_, _, err = OpenCallerSession(challenge, sessAudience, sessCaller, sessInstance, signer, time.Hour, nil, challenge.ExpiresAt)
	wantSessionKind(t, "expired challenge", err, ErrAppSessionChallengeExpired)
	_, _, err = OpenCallerSession(challenge, sessAudience, sessCaller, sessInstance, signer, 500*time.Millisecond, nil, sessNow)
	wantSessionKind(t, "lifetime under one second", err, ErrAppSessionBadLifetime)
}

func TestCallerSessionAcceptAndExpiry(t *testing.T) {
	s := newTestCallerSession(t)
	if err := s.Accept(api.ApplicationSessionAccepted{ExpiresAt: sessNow.Add(31 * time.Minute)}); err == nil {
		t.Fatal("a later expiry was accepted")
	}
	if err := s.Accept(api.ApplicationSessionAccepted{ExpiresAt: sessNow.Add(10 * time.Minute)}); err != nil {
		t.Fatalf("accept: %v", err)
	}
	if !s.ExpiresAt().Equal(sessNow.Add(10 * time.Minute)) {
		t.Fatalf("expiry %s", s.ExpiresAt())
	}
	_, err := s.AuthText("Billing", "charge", nil, sessNow.Add(10*time.Minute))
	wantSessionKind(t, "after expiry", err, ErrAppSessionExpired)
}

func TestCallerSessionCounterIsUniqueUnderConcurrency(t *testing.T) {
	s := newTestCallerSession(t)
	const workers, perWorker = 16, 50
	counters := make(chan int64, workers*perWorker)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range perWorker {
				text, err := s.AuthText("Billing", "charge", []byte("payload"), sessNow)
				if err != nil {
					t.Error(err)
					return
				}
				signed, err := DecodeCallAuth(text)
				if err != nil {
					t.Error(err)
					return
				}
				call, err := api.DecodeApplicationCall(signed.Call)
				if err != nil {
					t.Error(err)
					return
				}
				counters <- call.Counter
			}
		}()
	}
	wg.Wait()
	close(counters)
	seen := make(map[int64]bool)
	for c := range counters {
		if seen[c] {
			t.Fatalf("counter %d used two times", c)
		}
		seen[c] = true
	}
	for c := int64(1); c <= workers*perWorker; c++ {
		if !seen[c] {
			t.Fatalf("counter %d not used; counters must start at 1 with no gap", c)
		}
	}
}

func TestCallerSessionCounterDoesNotWrap(t *testing.T) {
	s := newTestCallerSession(t)
	s.counter.Store(math.MaxInt64 - 1)
	signed := must[api.SignedApplicationCall](t)(s.SignRequest(sessDigest, sessNow))
	if call := must[api.ApplicationCall](t)(api.DecodeApplicationCall(signed.Call)); call.Counter != math.MaxInt64 {
		t.Fatalf("counter %d", call.Counter)
	}
	for range 2 {
		_, err := s.SignRequest(sessDigest, sessNow)
		wantSessionKind(t, "exhausted", err, ErrAppSessionBadCounter)
	}
}
func sha256Sum(b []byte) []byte {
	sum := sha256.Sum256(b)
	return sum[:]
}
