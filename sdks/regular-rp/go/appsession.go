package regularrp

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"math"
	"strings"
	"time"

	api "github.com/catalystcommunity/linkkeys/sdks/regular-rp/go/generated"
)

// Application sessions: one application (the caller) proves to a second
// application (the audience) that it is itself, then signs each request.
// This file ports the pure logic of
// crates/liblinkkeys/src/application_session.rs. It must agree with that file
// exactly (verified against sdks/regular-rp/conformance/application_session.json
// in appsession_conformance_test.go).
//
//  1. The audience gives the caller an api.ApplicationSessionChallenge.
//  2. The caller signs an api.ApplicationSessionOpen with an application
//     signing key of its instance (SignSessionOpen).
//  3. The audience reads the caller and instance without trust
//     (PeekSessionOpen), resolves the attested keys of that instance, and
//     verifies the open (VerifySessionOpen).
//  4. The caller signs each request (SignCall). The audience verifies each
//     call against the session (VerifyCall) and accepts each counter one
//     time (ReplayWindow).
//
// A valid session proves the ORIGIN of a call only. It gives no authority.
// The audience decides what the caller can do, in its own policy.
//
// The application claims in an api.SignedApplicationSessionOpen are not
// signed by the caller and are not checked here. Check them with
// VerifyApplicationClaims (through the RP) or CheckApplicationClaim, with
// VerifiedApplicationSession.Caller as the expected application.
//
// The functions in this file take `now`. The stateful helpers for each side
// are in appsession_caller.go and appsession_audience.go.

// The `-v1alpha` suffix is an EPOCH marker, not a version counter.
const (
	// SessionOpenTag is the tag of the caller's signature over a session
	// open.
	SessionOpenTag = "linkkeys-application-session-open-v1alpha"
	// CallTag is the tag of the caller's signature over one call.
	CallTag = "linkkeys-application-call-v1alpha"
	// CallAuthPrefix starts the `auth` text of a CSIL-RPC envelope that
	// carries a signed call.
	CallAuthPrefix = "lkapp1."
)

const (
	// MinSessionIDBytes is the smallest session id.
	MinSessionIDBytes = 16
	// MaxSessionIDBytes is the largest session id.
	MaxSessionIDBytes = 32
	// ReplayWindowSize is the width of a ReplayWindow, in counters.
	ReplayWindowSize = 64
)

// storedSessionTag is the tag of the stored form of a verified session. It is
// the same as STORED_SESSION_TAG in the Rust reference, so the two stored
// forms are the same bytes.
const storedSessionTag = "linkkeys-application-session-stored-v1alpha"

func sessionErr(kind ApplicationSessionErrorKind, detail string) *ApplicationSessionError {
	return &ApplicationSessionError{Kind: kind, Detail: detail}
}

func sessionMismatch(field string) *ApplicationSessionError {
	return &ApplicationSessionError{Kind: ErrAppSessionMismatch, Field: field}
}

func sessionIDOK(id []byte) bool {
	return len(id) >= MinSessionIDBytes && len(id) <= MaxSessionIDBytes
}

// wholeSeconds is `liblinkkeys::timestamp::whole_seconds`: t in UTC, rounded
// down to a whole second.
func wholeSeconds(t time.Time) time.Time {
	return t.UTC().Truncate(time.Second)
}

// ---------------------------------------------------------------------------
// Signature inputs
// ---------------------------------------------------------------------------

// SessionOpenSignatureInput gives the bytes that a caller signature over a
// session open covers: CBOR([SessionOpenTag, openBytes]).
func SessionOpenSignatureInput(openBytes []byte) []byte {
	return envelopeSignatureInput(SessionOpenTag, openBytes)
}

// CallSignatureInput gives the bytes that a caller signature over one call
// covers: CBOR([CallTag, callBytes]).
func CallSignatureInput(callBytes []byte) []byte {
	return envelopeSignatureInput(CallTag, callBytes)
}

func signSession(signer ApplicationSigner, message []byte) (api.ApplicationKeySignature, error) {
	sig, err := signWithAlgorithm(signer.Algorithm, message, signer.PrivateKeyBytes)
	if err != nil {
		return api.ApplicationKeySignature{}, &ApplicationSessionError{Kind: ErrAppSessionCrypto, Cause: err}
	}
	return api.ApplicationKeySignature{SignedByKeyId: signer.KeyID, Signature: sig}, nil
}

// ---------------------------------------------------------------------------
// Caller side
// ---------------------------------------------------------------------------

// SignSessionOpen signs a session open with one application signing key of
// the caller instance, and attaches the application claims that the caller
// gives to the audience. Mirrors
// `liblinkkeys::application_session::sign_session_open`. It refuses a session
// id that is not 16 to 32 bytes, and an ExpiresAt that is not after
// OpenedAt. Use whole-second times (OpenCallerSession does this for you).
func SignSessionOpen(open api.ApplicationSessionOpen, signer ApplicationSigner, claims []api.ApplicationClaim) (api.SignedApplicationSessionOpen, error) {
	if !sessionIDOK(open.SessionId) {
		return api.SignedApplicationSessionOpen{}, sessionErr(ErrAppSessionBadSessionID, "")
	}
	if !open.ExpiresAt.After(open.OpenedAt) {
		return api.SignedApplicationSessionOpen{}, sessionErr(ErrAppSessionBadLifetime, "")
	}
	bytes, err := api.EncodeApplicationSessionOpen(open)
	if err != nil {
		return api.SignedApplicationSessionOpen{}, &ApplicationSessionError{Kind: ErrAppSessionEncode, Cause: err}
	}
	sig, err := signSession(signer, SessionOpenSignatureInput(bytes))
	if err != nil {
		return api.SignedApplicationSessionOpen{}, err
	}
	return api.SignedApplicationSessionOpen{Open: bytes, Signature: sig, Claims: claims}, nil
}

// SignCall signs one call in a session. calledAt is rounded down to whole
// seconds. Mirrors `liblinkkeys::application_session::sign_call`. It refuses
// a counter of 0, and a counter larger than the largest CBOR int that the
// wire type holds (math.MaxInt64).
func SignCall(sessionID []byte, counter uint64, requestDigest []byte, calledAt time.Time, signer ApplicationSigner) (api.SignedApplicationCall, error) {
	if counter == 0 || counter > math.MaxInt64 {
		return api.SignedApplicationCall{}, sessionErr(ErrAppSessionBadCounter, "")
	}
	bytes, err := api.EncodeApplicationCall(api.ApplicationCall{
		SessionId:     sessionID,
		Counter:       int64(counter),
		RequestDigest: requestDigest,
		CalledAt:      wholeSeconds(calledAt),
	})
	if err != nil {
		return api.SignedApplicationCall{}, &ApplicationSessionError{Kind: ErrAppSessionEncode, Cause: err}
	}
	sig, err := signSession(signer, CallSignatureInput(bytes))
	if err != nil {
		return api.SignedApplicationCall{}, err
	}
	return api.SignedApplicationCall{Call: bytes, Signature: sig}, nil
}

// ---------------------------------------------------------------------------
// Audience side: open
// ---------------------------------------------------------------------------

// UnverifiedSessionCaller is who a session open says the caller is. It is
// NOT VERIFIED: use it only to find the keys to verify with.
type UnverifiedSessionCaller struct {
	Caller     api.ApplicationRef
	InstanceID string
}

// InstanceRef gives the instance whose keys the audience must resolve.
func (c UnverifiedSessionCaller) InstanceRef() InstanceRef {
	return InstanceRef{
		SubjectUserID: c.Caller.SubjectUserId,
		SubjectDomain: c.Caller.SubjectDomain,
		ApplicationID: c.Caller.ApplicationId,
		InstanceID:    c.InstanceID,
	}
}

func decodeOpen(signed api.SignedApplicationSessionOpen) (api.ApplicationSessionOpen, error) {
	open, err := api.DecodeApplicationSessionOpen(signed.Open)
	if err != nil {
		return api.ApplicationSessionOpen{}, &ApplicationSessionError{Kind: ErrAppSessionDecode, Cause: err}
	}
	return open, nil
}

// PeekSessionOpen decodes a session open WITHOUT verifying it, so the
// audience can resolve the attested keys of the caller instance. Never trust
// the result before VerifySessionOpen.
func PeekSessionOpen(signed api.SignedApplicationSessionOpen) (UnverifiedSessionCaller, error) {
	open, err := decodeOpen(signed)
	if err != nil {
		return UnverifiedSessionCaller{}, err
	}
	return UnverifiedSessionCaller{Caller: open.Caller, InstanceID: open.InstanceId}, nil
}

// SessionOpenContext is what the audience supplies to VerifySessionOpen.
// Nothing here comes from the caller's message.
type SessionOpenContext struct {
	// OwnApplication is the audience's own application, from its
	// configuration.
	OwnApplication api.ApplicationRef
	// IssuedChallenge is the challenge that the audience issued for this
	// open.
	IssuedChallenge []byte
	// ChallengeExpiresAt is when that challenge expires.
	ChallengeExpiresAt time.Time
	// CallerKeys is the verified key set of the caller instance that
	// PeekSessionOpen names (VerifyApplicationKeySet, or
	// CachedResolver.Resolve).
	CallerKeys VerifiedApplicationKeySet
	// MaxLifetimeSeconds is the longest session that the audience accepts.
	MaxLifetimeSeconds int64
	Now                time.Time
	SkewSeconds        int64
}

// VerifiedApplicationSession is a session open that passed VerifySessionOpen,
// or a session restored from the audience's own storage. Only those two
// functions make one.
type VerifiedApplicationSession struct {
	caller     api.ApplicationRef
	instanceID string
	keyID      string
	algorithm  api.KeyAlgorithm
	publicKey  []byte
	sessionID  []byte
	expiresAt  time.Time
}

// Caller is the application that opened the session. Use it as the expected
// application when you check the session's application claims.
func (s VerifiedApplicationSession) Caller() api.ApplicationRef { return s.caller }

// InstanceID is the caller instance that opened the session.
func (s VerifiedApplicationSession) InstanceID() string { return s.instanceID }

// KeyID is the application key that signed the open. Each call must be
// signed by this key.
func (s VerifiedApplicationSession) KeyID() string { return s.keyID }

// Algorithm is the algorithm of KeyID: ML-DSA-65, or Ed25519 for a key from
// before the post-quantum migration (accepted only until the classical
// sunset).
func (s VerifiedApplicationSession) Algorithm() api.KeyAlgorithm { return s.algorithm }

// PublicKey is the public key of KeyID.
func (s VerifiedApplicationSession) PublicKey() []byte { return append([]byte(nil), s.publicKey...) }

// SessionID is the session id that the caller chose.
func (s VerifiedApplicationSession) SessionID() []byte { return append([]byte(nil), s.sessionID...) }

// ExpiresAt is the session expiry: the caller's expires_at, capped by the
// audience's largest lifetime, in whole seconds.
func (s VerifiedApplicationSession) ExpiresAt() time.Time { return s.expiresAt }

// Accepted is the audience's answer to the open.
func (s VerifiedApplicationSession) Accepted() api.ApplicationSessionAccepted {
	return api.ApplicationSessionAccepted{ExpiresAt: s.expiresAt}
}

// replayKeyTag separates the replay key digest from every other digest.
const replayKeyTag = "linkkeys-application-session-replay-key-v1alpha"

// ReplayKey is the key of this session's replay window in a ReplayStore. It
// binds the caller, the instance, and the session id, so one caller cannot
// use the replay window of another caller by choosing the same session id.
// It is a hex SHA-256 digest, safe to use as a database key.
func (s VerifiedApplicationSession) ReplayKey() string {
	sum := sha256.Sum256(cborTuple(
		cborText(replayKeyTag),
		cborText(s.caller.SubjectUserId),
		cborText(s.caller.SubjectDomain),
		cborText(s.caller.ApplicationId),
		cborText(s.instanceID),
		cborBytesVal(s.sessionID),
	))
	return hex.EncodeToString(sum[:])
}

// ToAudienceStorage gives the stored form of this session, so the audience
// can keep it between requests. Restore it with
// RestoreSessionFromAudienceStorage. The bytes are the same as the bytes of
// the Rust `to_audience_storage`.
//
// The bytes are not secret and not signed. Anyone who can change them can
// make a session for any caller. Keep them only in storage that only this
// audience writes, for example its own database. Do not give them to a
// client (for example in a cookie) unless the audience first encrypts and
// authenticates them with its own key.
func (s VerifiedApplicationSession) ToAudienceStorage() []byte {
	return cborTuple(
		cborText(storedSessionTag),
		cborText(s.caller.SubjectUserId),
		cborText(s.caller.SubjectDomain),
		cborText(s.caller.ApplicationId),
		cborText(s.instanceID),
		cborText(s.keyID),
		cborInt(s.algorithm.ToNumber()),
		cborBytesVal(s.publicKey),
		cborBytesVal(s.sessionID),
		cborInt(s.expiresAt.Unix()),
	)
}

// The Unix seconds range that the Rust `time` crate accepts (years -9999 to
// 9999). A stored expiry outside it does not restore, as in Rust.
var (
	minStoredUnix = time.Date(-9999, 1, 1, 0, 0, 0, 0, time.UTC).Unix()
	maxStoredUnix = time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC).Unix()
)

// RestoreSessionFromAudienceStorage restores a session from
// ToAudienceStorage bytes.
//
// TRUST RULE: restore only bytes that this audience wrote to storage that
// only this audience writes. This function cannot tell the audience's bytes
// from forged bytes. It checks only the form. The session can be expired;
// VerifyCall refuses an expired session.
func RestoreSessionFromAudienceStorage(stored []byte) (VerifiedApplicationSession, error) {
	bad := func(detail string) (VerifiedApplicationSession, error) {
		return VerifiedApplicationSession{}, sessionErr(ErrAppSessionDecode, detail)
	}
	count, rest, err := cborReadArray(stored)
	if err != nil {
		return bad(err.Error())
	}
	if count != 10 {
		return bad("not a stored application session")
	}
	var text [6]string
	for i := range text {
		if text[i], rest, err = cborReadText(rest); err != nil {
			return bad(err.Error())
		}
	}
	algorithmNumber, rest, err := cborReadInt(rest)
	if err != nil {
		return bad(err.Error())
	}
	publicKey, rest, err := cborReadBytes(rest)
	if err != nil {
		return bad(err.Error())
	}
	sessionID, rest, err := cborReadBytes(rest)
	if err != nil {
		return bad(err.Error())
	}
	expires, rest, err := cborReadInt(rest)
	if err != nil {
		return bad(err.Error())
	}
	if len(rest) != 0 {
		return bad("trailing bytes after a stored application session")
	}
	if text[0] != storedSessionTag {
		return bad("not a stored application session")
	}
	algorithm, err := api.KeyAlgorithmFromNumber(algorithmNumber)
	if err != nil || !isSigningAlgorithm(algorithm) {
		return bad("stored key algorithm cannot sign")
	}
	if len(publicKey) != PublicKeyLen(algorithm) {
		return bad("stored public key has the wrong length")
	}
	if !sessionIDOK(sessionID) {
		return VerifiedApplicationSession{}, sessionErr(ErrAppSessionBadSessionID, "")
	}
	if expires < minStoredUnix || expires > maxStoredUnix {
		return bad("stored expiry is out of range")
	}
	return VerifiedApplicationSession{
		caller:     api.ApplicationRef{SubjectUserId: text[1], SubjectDomain: text[2], ApplicationId: text[3]},
		instanceID: text[4],
		keyID:      text[5],
		algorithm:  algorithm,
		publicKey:  publicKey,
		sessionID:  sessionID,
		expiresAt:  time.Unix(expires, 0).UTC(),
	}, nil
}

// cborReadInt reads one CBOR integer (major type 0 or 1) that fits in an
// int64.
func cborReadInt(b []byte) (int64, []byte, error) {
	major, n, rest, err := cborReadHead(b)
	if err != nil {
		return 0, nil, err
	}
	switch {
	case major == 0 && n <= math.MaxInt64:
		return int64(n), rest, nil
	case major == 1 && n <= math.MaxInt64:
		return -1 - int64(n), rest, nil
	}
	return 0, nil, errors.New("cbor: expected an integer that fits in 64 signed bits")
}

// callerSigningKey gives the attested signing key of the caller instance
// that signed, when it is usable at now.
func callerSigningKey(keys VerifiedApplicationKeySet, open api.ApplicationSessionOpen, keyID string, now time.Time) (api.ApplicationKeyAttestation, error) {
	untrusted := func(cause error) (api.ApplicationKeyAttestation, error) {
		return api.ApplicationKeyAttestation{}, &ApplicationSessionError{Kind: ErrAppSessionUntrustedKey, Cause: cause}
	}
	attestation, err := keys.SigningKeyForUse(keyID)
	if err != nil {
		return untrusted(err)
	}
	// The key set must be the set of the instance that the open names. A key
	// of another application or instance never signs for this caller.
	if attestation.SubjectUserId != open.Caller.SubjectUserId ||
		attestation.SubjectDomain != open.Caller.SubjectDomain ||
		attestation.ApplicationId != open.Caller.ApplicationId ||
		attestation.InstanceId != open.InstanceId {
		return untrusted(&ApplicationKeyError{Kind: ErrIdentityMismatch, Field: "caller instance"})
	}
	// The set was classified when it was built. Check again at now.
	if !attestation.KeyExpiresAt.After(now) {
		return untrusted(&ApplicationKeyError{Kind: ErrKeyExpired, Detail: keyID})
	}
	if !attestation.AttestationExpiresAt.After(now) {
		return untrusted(&ApplicationKeyError{Kind: ErrAttestationExpired})
	}
	return attestation, nil
}

// VerifySessionOpen is the audience's check of a session open. Mirrors
// `liblinkkeys::application_session::verify_session_open`. These checks run
// in this order. The first failure refuses the open:
//
//  1. audience equals the audience's own application.
//  2. challenge equals the issued challenge, and that challenge has not
//     expired at now.
//  3. opened_at is within SkewSeconds of now.
//  4. expires_at is after opened_at. The session expiry is the earlier of
//     expires_at and opened_at + MaxLifetimeSeconds, and is after now.
//  5. session_id is 16 to 32 bytes.
//  6. The signing key is a usable signing key of the caller instance
//     in CallerKeys: attested for that application and instance, not
//     revoked, and neither the key nor its attestation expired at now.
//  7. The signature verifies under SessionOpenTag.
//
// The audience accepts each challenge one time. That is the audience's job:
// it must remove the challenge when it calls this function, whatever the
// result. Audience.OpenSession does this.
func VerifySessionOpen(signed api.SignedApplicationSessionOpen, ctx SessionOpenContext) (VerifiedApplicationSession, error) {
	open, err := decodeOpen(signed)
	if err != nil {
		return VerifiedApplicationSession{}, err
	}
	// 1
	if !SameApplication(open.Audience, ctx.OwnApplication) {
		return VerifiedApplicationSession{}, sessionMismatch("audience")
	}
	// 2
	if len(ctx.IssuedChallenge) == 0 || subtle.ConstantTimeCompare(open.Challenge, ctx.IssuedChallenge) != 1 {
		return VerifiedApplicationSession{}, sessionMismatch("challenge")
	}
	if !ctx.Now.Before(ctx.ChallengeExpiresAt) {
		return VerifiedApplicationSession{}, sessionErr(ErrAppSessionChallengeExpired, "")
	}
	// 3
	skew := skewDuration(ctx.SkewSeconds)
	if open.OpenedAt.After(ctx.Now.Add(skew)) || open.OpenedAt.Before(ctx.Now.Add(-skew)) {
		return VerifiedApplicationSession{}, sessionErr(ErrAppSessionOpenedAtOutOfRange, "")
	}
	// 4
	if !open.ExpiresAt.After(open.OpenedAt) {
		return VerifiedApplicationSession{}, sessionErr(ErrAppSessionBadLifetime, "")
	}
	expiresAt := open.ExpiresAt
	if limit := addSeconds(open.OpenedAt, max(ctx.MaxLifetimeSeconds, 0)); limit.Before(expiresAt) {
		expiresAt = limit
	}
	expiresAt = wholeSeconds(expiresAt)
	if !expiresAt.After(ctx.Now) {
		return VerifiedApplicationSession{}, sessionErr(ErrAppSessionBadLifetime, "")
	}
	// 5
	if !sessionIDOK(open.SessionId) {
		return VerifiedApplicationSession{}, sessionErr(ErrAppSessionBadSessionID, "")
	}
	// 6
	key, err := callerSigningKey(ctx.CallerKeys, open, signed.Signature.SignedByKeyId, ctx.Now)
	if err != nil {
		return VerifiedApplicationSession{}, err
	}
	// 7
	if resolveAndVerify(key.Algorithm, SessionOpenSignatureInput(signed.Open), signed.Signature.Signature, key.PublicKey) != nil {
		return VerifiedApplicationSession{}, sessionErr(ErrAppSessionBadSignature, "")
	}
	return VerifiedApplicationSession{
		caller:     open.Caller,
		instanceID: open.InstanceId,
		keyID:      key.KeyId,
		algorithm:  key.Algorithm,
		publicKey:  append([]byte(nil), key.PublicKey...),
		sessionID:  open.SessionId,
		expiresAt:  expiresAt,
	}, nil
}

// ---------------------------------------------------------------------------
// Audience side: calls
// ---------------------------------------------------------------------------

// VerifiedApplicationCall is a call that passed VerifyCall.
type VerifiedApplicationCall struct {
	// Counter is the call counter. Give it to the session's replay window
	// before the audience acts on the call.
	Counter  uint64
	CalledAt time.Time
}

// VerifyCall is the audience's check of one call in a session. Mirrors
// `liblinkkeys::application_session::verify_call`. These checks run in this
// order: the session has not expired at now; the call's session id equals
// the session id; the signing key id equals the session key id; the
// signature verifies under CallTag with the session public key; the request
// digest equals expectedRequestDigest; called_at is not more than
// skewSeconds in the future and not older than maxAgeSeconds (plus the
// skew); the counter is 1 or more.
//
// This function does not check replay. Give the counter to the session's
// ReplayWindow and refuse the call if the window refuses it.
// Audience.VerifyCall does this.
func VerifyCall(session VerifiedApplicationSession, signed api.SignedApplicationCall, expectedRequestDigest []byte, now time.Time, maxAgeSeconds, skewSeconds int64) (VerifiedApplicationCall, error) {
	if !now.Before(session.expiresAt) {
		return VerifiedApplicationCall{}, sessionErr(ErrAppSessionExpired, "")
	}
	call, err := api.DecodeApplicationCall(signed.Call)
	if err != nil {
		return VerifiedApplicationCall{}, &ApplicationSessionError{Kind: ErrAppSessionDecode, Cause: err}
	}
	if subtle.ConstantTimeCompare(call.SessionId, session.sessionID) != 1 {
		return VerifiedApplicationCall{}, sessionMismatch("session_id")
	}
	if signed.Signature.SignedByKeyId != session.keyID {
		return VerifiedApplicationCall{}, sessionMismatch("signed_by_key_id")
	}
	if resolveAndVerify(session.algorithm, CallSignatureInput(signed.Call), signed.Signature.Signature, session.publicKey) != nil {
		return VerifiedApplicationCall{}, sessionErr(ErrAppSessionBadSignature, "")
	}
	// ConstantTimeCompare is 1 for two empty slices, as is the Rust ct_eq.
	if subtle.ConstantTimeCompare(call.RequestDigest, expectedRequestDigest) != 1 {
		return VerifiedApplicationCall{}, sessionMismatch("request_digest")
	}
	skew := skewDuration(skewSeconds)
	if call.CalledAt.After(now.Add(skew)) || addSeconds(call.CalledAt, maxAgeSeconds).Add(skew).Before(now) {
		return VerifiedApplicationCall{}, sessionErr(ErrAppSessionCallExpired, "")
	}
	if call.Counter < 1 {
		return VerifiedApplicationCall{}, sessionErr(ErrAppSessionBadCounter, "")
	}
	return VerifiedApplicationCall{Counter: uint64(call.Counter), CalledAt: call.CalledAt}, nil
}

// ---------------------------------------------------------------------------
// Replay window
// ---------------------------------------------------------------------------

// ReplayWindow is a sliding anti-replay window over call counters, 64
// counters wide (the IPsec form). Mirrors
// `liblinkkeys::application_session::ReplayWindow`.
//
// Requests can arrive out of order, so the window accepts a counter below the
// highest one when it is inside the window and not seen before. It refuses a
// counter that it saw before and a counter older than the window. It never
// accepts counter 0.
//
// The audience keeps one window for each session. Store it with Parts and
// load it with ReplayWindowFromParts. The zero value is an empty window. A
// ReplayWindow is not safe for concurrent use: a ReplayStore serializes
// access to it.
type ReplayWindow struct {
	highest uint64
	// Bit i is set when counter highest-i was accepted.
	seen uint64
}

// CheckAndRecord accepts counter one time. It returns false for a counter
// that this window saw before, a counter older than the window, and 0. It
// records the counter only when it returns true.
func (w *ReplayWindow) CheckAndRecord(counter uint64) bool {
	if counter == 0 {
		return false
	}
	if counter > w.highest {
		shift := counter - w.highest
		if shift >= ReplayWindowSize {
			w.seen = 1
		} else {
			w.seen = w.seen<<shift | 1
		}
		w.highest = counter
		return true
	}
	offset := w.highest - counter
	if offset >= ReplayWindowSize {
		return false
	}
	bit := uint64(1) << offset
	if w.seen&bit != 0 {
		return false
	}
	w.seen |= bit
	return true
}

// Highest is the highest counter accepted, or 0.
func (w ReplayWindow) Highest() uint64 { return w.highest }

// Parts is the stored form: the highest counter and the bitmap. The same two
// values as the Rust `to_parts`.
func (w ReplayWindow) Parts() (highest, seen uint64) { return w.highest, w.seen }

// ReplayWindowFromParts loads a window from Parts. Restore only values that
// this audience stored: a changed value can let a replay through.
func ReplayWindowFromParts(highest, seen uint64) ReplayWindow {
	// Bits for counters below 1 have no meaning. Clear them.
	if highest < ReplayWindowSize {
		seen &= uint64(1)<<highest - 1
	}
	return ReplayWindow{highest: highest, seen: seen}
}

// ---------------------------------------------------------------------------
// Request digest and auth text
// ---------------------------------------------------------------------------

// CSILRPCRequestDigest is the request digest of a CSIL-RPC request: SHA-256
// of the deterministic CBOR encoding of [service, op, payload], with payload
// as a byte string. Mirrors
// `liblinkkeys::application_session::csil_rpc_request_digest`.
func CSILRPCRequestDigest(service, op string, payload []byte) []byte {
	sum := sha256.Sum256(cborTuple(cborText(service), cborText(op), cborBytesVal(payload)))
	return sum[:]
}

// IsCallAuth reports whether text uses the `lkapp1.` auth scheme. It does
// not decode the text.
func IsCallAuth(text string) bool {
	return strings.HasPrefix(text, CallAuthPrefix)
}

// callAuthEncoding is base64url without padding. Strict refuses non-zero
// padding bits, as the Rust base64ct decoder does.
var callAuthEncoding = base64.RawURLEncoding.Strict()

// EncodeCallAuth gives the `auth` text of a CSIL-RPC envelope for a signed
// call: `lkapp1.` and then the base64url (no padding) of its CBOR.
func EncodeCallAuth(signed api.SignedApplicationCall) (string, error) {
	bytes, err := api.EncodeSignedApplicationCall(signed)
	if err != nil {
		return "", &ApplicationSessionError{Kind: ErrAppSessionEncode, Cause: err}
	}
	return CallAuthPrefix + callAuthEncoding.EncodeToString(bytes), nil
}

// DecodeCallAuth decodes an `lkapp1.` auth text. It does not verify the
// call.
func DecodeCallAuth(text string) (api.SignedApplicationCall, error) {
	encoded, ok := strings.CutPrefix(text, CallAuthPrefix)
	// The Go decoder skips CR and LF. The Rust decoder refuses them, so
	// refuse them here too.
	if !ok || strings.ContainsAny(encoded, "\r\n") {
		return api.SignedApplicationCall{}, sessionErr(ErrAppSessionBadAuthText, "")
	}
	bytes, err := callAuthEncoding.DecodeString(encoded)
	if err != nil {
		return api.SignedApplicationCall{}, sessionErr(ErrAppSessionBadAuthText, "")
	}
	signed, err := api.DecodeSignedApplicationCall(bytes)
	if err != nil {
		return api.SignedApplicationCall{}, &ApplicationSessionError{Kind: ErrAppSessionDecode, Cause: err}
	}
	return signed, nil
}
