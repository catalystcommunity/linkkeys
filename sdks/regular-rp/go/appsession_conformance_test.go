package regularrp

import (
	"bytes"
	"crypto/sha256"
	"testing"
	"time"

	api "github.com/catalystcommunity/linkkeys/sdks/regular-rp/go/generated"
)

// Replays sdks/regular-rp/conformance/application_session.json and
// application_claims.json against this package. Each test mirrors
// crates/liblinkkeys/tests/application_session_conformance.rs (consumer
// zero): it builds every input from the JSON alone, and every positive AND
// negative case must match expected_valid.

// ---------------------------------------------------------------------------
// application_claims.json
// ---------------------------------------------------------------------------

type signerVec struct {
	KeyID         string `json:"key_id"`
	PrivateKeyHex string `json:"private_key_hex"`
	PublicKeyHex  string `json:"public_key_hex"`
	Fingerprint   string `json:"fingerprint"`
}

func (v signerVec) toSigner(t *testing.T) ApplicationSigner {
	t.Helper()
	return ApplicationSigner{KeyID: v.KeyID, Algorithm: AlgorithmMlDsa65, PrivateKeyBytes: mustHex(t, v.PrivateKeyHex)}
}

type domainKeySetVec struct {
	Domain string         `json:"domain"`
	Keys   []domainKeyVec `json:"keys"`
}

func domainKeySets(t *testing.T, vs []domainKeySetVec) []DomainKeySet {
	t.Helper()
	out := make([]DomainKeySet, len(vs))
	for i, v := range vs {
		out[i] = DomainKeySet{Domain: v.Domain, Keys: domainKeys(t, v.Keys)}
	}
	return out
}

type domainCheckVec struct {
	Domain string `json:"domain"`
	Status string `json:"status"`
}

type appClaimVerifyCaseVec struct {
	Name                string            `json:"name"`
	ExpectedValid       bool              `json:"expected_valid"`
	ClaimCborHex        string            `json:"claim_cbor_hex"`
	DomainKeys          []domainKeySetVec `json:"domain_keys"`
	ExpectedApplication appRefVec         `json:"expected_application"`
	Now                 string            `json:"now"`
	ExpectedCheck       struct {
		ClaimStatus    string           `json:"claim_status"`
		SigningDomains []domainCheckVec `json:"signing_domains"`
		Verified       bool             `json:"verified"`
	} `json:"expected_check"`
}

type userClaimCaseVec struct {
	Name          string `json:"name"`
	ExpectedValid bool   `json:"expected_valid"`
	ClaimCborHex  string `json:"claim_cbor_hex"`
	SubjectDomain string `json:"subject_domain"`
}

type claimsRequestCaseVec struct {
	Name          string         `json:"name"`
	ExpectedValid bool           `json:"expected_valid"`
	Now           string         `json:"now"`
	SignedCborHex string         `json:"signed_cbor_hex"`
	InstanceKeys  []appKeyRefVec `json:"instance_keys"`
}

type selectionCaseVec struct {
	Name                    string   `json:"name"`
	Required                []string `json:"required"`
	Optional                []string `json:"optional"`
	HeldTypes               []string `json:"held_types"`
	AllowedTypes            []string `json:"allowed_types"`
	ExpectedGivenTypes      []string `json:"expected_given_types"`
	ExpectedMissingRequired []string `json:"expected_missing_required"`
}

type appClaimsVectorFile struct {
	Application appRefVec         `json:"application"`
	DomainKeys  []domainKeySetVec `json:"domain_keys"`
	HomeKey     signerVec         `json:"home_key"`
	Tags        struct {
		ApplicationClaim         string `json:"application_claim"`
		ApplicationClaimsRequest string `json:"application_claims_request"`
	} `json:"tags"`
	Signing struct {
		Inputs struct {
			AttestedAt    string `json:"attested_at"`
			ClaimID       string `json:"claim_id"`
			ClaimType     string `json:"claim_type"`
			ClaimValueHex string `json:"claim_value_hex"`
			ExpiresAt     string `json:"expires_at"`
			SigningDomain string `json:"signing_domain"`
		} `json:"inputs"`
		ClaimCborHex            string `json:"claim_cbor_hex"`
		PayloadCborHex          string `json:"payload_cbor_hex"`
		SignatureHex            string `json:"signature_hex"`
		UserClaimPayloadCborHex string `json:"user_claim_payload_cbor_hex"`
	} `json:"signing"`
	Verify struct {
		Cases         []appClaimVerifyCaseVec `json:"cases"`
		NegativeCases []appClaimVerifyCaseVec `json:"negative_cases"`
	} `json:"verify"`
	UserClaimCrossCheck struct {
		Cases         []userClaimCaseVec `json:"cases"`
		NegativeCases []userClaimCaseVec `json:"negative_cases"`
	} `json:"user_claim_cross_check"`
	ClaimsRequest struct {
		Inputs struct {
			Application appRefVec `json:"application"`
			InstanceID  string    `json:"instance_id"`
			NonceHex    string    `json:"nonce_hex"`
			RequestedAt string    `json:"requested_at"`
		} `json:"inputs"`
		InstanceKeys          []appKeyRefVec         `json:"instance_keys"`
		RequestCborHex        string                 `json:"request_cbor_hex"`
		SignatureInputCborHex string                 `json:"signature_input_cbor_hex"`
		SignedCborHex         string                 `json:"signed_cbor_hex"`
		Signer                signerVec              `json:"signer"`
		SkewSeconds           int64                  `json:"skew_seconds"`
		Cases                 []claimsRequestCaseVec `json:"cases"`
		NegativeCases         []claimsRequestCaseVec `json:"negative_cases"`
	} `json:"claims_request"`
	Selection struct {
		Cases []selectionCaseVec `json:"cases"`
	} `json:"selection"`
}

func loadAppClaims(t *testing.T) appClaimsVectorFile {
	t.Helper()
	var f appClaimsVectorFile
	loadVectorFile(t, conformanceDir(t), "application_claims.json", &f)
	return f
}

func TestConformanceApplicationClaimSigning(t *testing.T) {
	f := loadAppClaims(t)
	if f.Tags.ApplicationClaim != ApplicationClaimTag || f.Tags.ApplicationClaimsRequest != ApplicationClaimsRequestTag {
		t.Fatalf("tags differ: %+v", f.Tags)
	}
	in := f.Signing.Inputs
	app := f.Application.toRef()
	value := mustHex(t, in.ClaimValueHex)
	attested, expires := mustTime(t, in.AttestedAt), mustTime(t, in.ExpiresAt)

	payload := must[[]byte](t)(ApplicationClaimSignPayload(in.ClaimID, in.ClaimType, value, app, in.SigningDomain, expires, attested))
	if !bytes.Equal(payload, mustHex(t, f.Signing.PayloadCborHex)) {
		t.Fatalf("application claim payload differs")
	}
	// The same claim as a user claim has other bytes.
	userPayload := must[[]byte](t)(claimSignPayload(in.ClaimID, in.ClaimType, value, app.SubjectUserId, app.SubjectDomain, in.SigningDomain, &expires, attested))
	if !bytes.Equal(userPayload, mustHex(t, f.Signing.UserClaimPayloadCborHex)) {
		t.Fatalf("user claim payload differs")
	}
	if bytes.Equal(payload, userPayload) {
		t.Fatalf("an application claim payload equals a user claim payload")
	}
	sig := signDeterministic(t, mustHex(t, f.HomeKey.PrivateKeyHex), payload)
	if !bytes.Equal(sig, mustHex(t, f.Signing.SignatureHex)) {
		t.Fatalf("signature differs")
	}
	claim := api.ApplicationClaim{
		ClaimId:     in.ClaimID,
		Application: app,
		ClaimType:   in.ClaimType,
		ClaimValue:  value,
		Signatures:  []api.ClaimSignature{{Domain: in.SigningDomain, SignedByKeyId: f.HomeKey.KeyID, Signature: sig}},
		AttestedAt:  attested,
		ExpiresAt:   expires,
	}
	if !bytes.Equal(must[[]byte](t)(api.EncodeApplicationClaim(claim)), mustHex(t, f.Signing.ClaimCborHex)) {
		t.Fatalf("claim CBOR differs")
	}
	// A fractional time was never signed.
	if _, err := ApplicationClaimSignPayload(in.ClaimID, in.ClaimType, value, app, in.SigningDomain, expires, attested.Add(time.Millisecond)); err == nil {
		t.Fatalf("fractional attested_at was accepted")
	}
}

func TestConformanceApplicationClaimVerification(t *testing.T) {
	f := loadAppClaims(t)
	run := func(t *testing.T, c appClaimVerifyCaseVec) {
		claim := must[api.ApplicationClaim](t)(api.DecodeApplicationClaim(mustHex(t, c.ClaimCborHex)))
		keySets := f.DomainKeys
		if c.DomainKeys != nil {
			keySets = c.DomainKeys
		}
		keys := domainKeySets(t, keySets)
		expected := c.ExpectedApplication.toRef()
		now := mustTime(t, c.Now)

		verified, err := VerifyApplicationClaim(claim, expected, keys, now)
		checkExpected(t, c.Name, c.ExpectedValid, err)
		if err == nil && !SameApplication(verified.Application, expected) {
			t.Errorf("%s: verified application differs", c.Name)
		}

		check := CheckApplicationClaim(claim, expected, keys, now)
		if got := statusText(check.ClaimStatus); got != c.ExpectedCheck.ClaimStatus {
			t.Errorf("%s: claim_status %s, want %s", c.Name, got, c.ExpectedCheck.ClaimStatus)
		}
		if len(check.SigningDomains) != len(c.ExpectedCheck.SigningDomains) {
			t.Fatalf("%s: %d signing domains, want %d", c.Name, len(check.SigningDomains), len(c.ExpectedCheck.SigningDomains))
		}
		for i, want := range c.ExpectedCheck.SigningDomains {
			got := check.SigningDomains[i]
			if got.Domain != want.Domain || statusText(got.Status) != want.Status {
				t.Errorf("%s: domain %d is %s/%s, want %s/%s", c.Name, i, got.Domain, statusText(got.Status), want.Domain, want.Status)
			}
		}
		if check.Verified != c.ExpectedCheck.Verified || check.Verified != (err == nil) {
			t.Errorf("%s: verified %v, want %v (VerifyApplicationClaim err: %v)", c.Name, check.Verified, c.ExpectedCheck.Verified, err)
		}
	}
	for _, c := range f.Verify.Cases {
		t.Run(c.Name, func(t *testing.T) { run(t, c) })
	}
	for _, c := range f.Verify.NegativeCases {
		t.Run(c.Name, func(t *testing.T) { run(t, c) })
	}
}

// verifyUserClaimSignatures is `liblinkkeys::claims::verify_claim_signatures`
// for the cross-check vectors: the per-domain quorum of a USER claim.
func verifyUserClaimSignatures(claim api.Claim, subjectDomain string, keys []DomainKeySet) error {
	if _, err := claimSignPayload(claim.ClaimId, claim.ClaimType, claim.ClaimValue, claim.UserId, subjectDomain, subjectDomain, claim.ExpiresAt, claim.AttestedAt); err != nil {
		return &ClaimSignatureError{Kind: ClaimSigBadTimestamp}
	}
	return verifySignatureQuorum(claim.Signatures, keys, claim.AttestedAt, func(domain string) []byte {
		payload, _ := claimSignPayload(claim.ClaimId, claim.ClaimType, claim.ClaimValue, claim.UserId, subjectDomain, domain, claim.ExpiresAt, claim.AttestedAt)
		return payload
	})
}

func TestConformanceApplicationClaimIsNotAUserClaim(t *testing.T) {
	f := loadAppClaims(t)
	keys := domainKeySets(t, f.DomainKeys)
	run := func(t *testing.T, c userClaimCaseVec) {
		claim := must[api.Claim](t)(api.DecodeClaim(mustHex(t, c.ClaimCborHex)))
		checkExpected(t, c.Name, c.ExpectedValid, verifyUserClaimSignatures(claim, c.SubjectDomain, keys))
	}
	for _, c := range f.UserClaimCrossCheck.Cases {
		t.Run(c.Name, func(t *testing.T) { run(t, c) })
	}
	for _, c := range f.UserClaimCrossCheck.NegativeCases {
		t.Run(c.Name, func(t *testing.T) { run(t, c) })
	}
}

func TestConformanceApplicationClaimsRequest(t *testing.T) {
	f := loadAppClaims(t)
	r := f.ClaimsRequest
	request := api.ApplicationClaimsRequest{
		Application: r.Inputs.Application.toRef(),
		InstanceId:  r.Inputs.InstanceID,
		RequestedAt: mustTime(t, r.Inputs.RequestedAt),
		Nonce:       mustHex(t, r.Inputs.NonceHex),
	}
	signed := must[api.SignedApplicationClaimsRequest](t)(SignApplicationClaimsRequest(request, r.Signer.toSigner(t)))
	if !bytes.Equal(signed.Request, mustHex(t, r.RequestCborHex)) {
		t.Fatalf("request CBOR differs")
	}
	if !bytes.Equal(ApplicationClaimsRequestSignatureInput(signed.Request), mustHex(t, r.SignatureInputCborHex)) {
		t.Fatalf("signature input differs")
	}
	hedged := signed
	hedged.Signature.Signature = append([]byte(nil), signed.Signature.Signature...)
	assertHedgedSignature(t, "signed claims request", &signed.Signature.Signature,
		ApplicationClaimsRequestSignatureInput(signed.Request), mustHex(t, r.Signer.PrivateKeyHex),
		func() ([]byte, error) { return api.EncodeSignedApplicationClaimsRequest(signed) }, mustHex(t, r.SignedCborHex))
	signed = hedged
	peek := must[api.ApplicationClaimsRequest](t)(PeekApplicationClaimsRequest(signed))
	if !SameApplication(peek.Application, request.Application) || peek.InstanceId != request.InstanceId ||
		!peek.RequestedAt.Equal(request.RequestedAt) || !bytes.Equal(peek.Nonce, request.Nonce) {
		t.Fatalf("peek differs: %+v", peek)
	}

	run := func(t *testing.T, c claimsRequestCaseVec) {
		signed := must[api.SignedApplicationClaimsRequest](t)(api.DecodeSignedApplicationClaimsRequest(mustHex(t, c.SignedCborHex)))
		keys := r.InstanceKeys
		if c.InstanceKeys != nil {
			keys = c.InstanceKeys
		}
		got, err := VerifyApplicationClaimsRequest(signed, appKeyRefs(t, keys), mustTime(t, c.Now), r.SkewSeconds)
		if err == nil && (!SameApplication(got.Application, request.Application) || !bytes.Equal(got.Nonce, request.Nonce)) {
			t.Errorf("%s: verified request differs", c.Name)
		}
		checkExpected(t, c.Name, c.ExpectedValid, err)
	}
	for _, c := range r.Cases {
		t.Run(c.Name, func(t *testing.T) { run(t, c) })
	}
	for _, c := range r.NegativeCases {
		t.Run(c.Name, func(t *testing.T) { run(t, c) })
	}
}

func TestConformanceApplicationClaimSelection(t *testing.T) {
	f := loadAppClaims(t)
	for _, c := range f.Selection.Cases {
		t.Run(c.Name, func(t *testing.T) {
			var held []api.ApplicationClaim
			for _, claimType := range c.HeldTypes {
				held = append(held, api.ApplicationClaim{ClaimId: "held-" + claimType, Application: f.Application.toRef(), ClaimType: claimType})
			}
			sel := SelectClaimsForRequest(api.ApplicationClaimRequest{Required: c.Required, Optional: c.Optional}, held, c.AllowedTypes)
			var given []string
			for _, claim := range sel.Claims {
				given = append(given, claim.ClaimType)
			}
			if !equalStrings(given, c.ExpectedGivenTypes) {
				t.Errorf("given %v, want %v", given, c.ExpectedGivenTypes)
			}
			if !equalStrings(sel.MissingRequired, c.ExpectedMissingRequired) {
				t.Errorf("missing %v, want %v", sel.MissingRequired, c.ExpectedMissingRequired)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// application_session.json
// ---------------------------------------------------------------------------

type sessionOpenCaseVec struct {
	Name               string     `json:"name"`
	ExpectedValid      bool       `json:"expected_valid"`
	SignedCborHex      string     `json:"signed_cbor_hex"`
	Now                *string    `json:"now"`
	OwnApplication     *appRefVec `json:"own_application"`
	IssuedChallengeHex *string    `json:"issued_challenge_hex"`
	ChallengeExpiresAt *string    `json:"challenge_expires_at"`
	ExpectedSession    *struct {
		ExpiresAt    string `json:"expires_at"`
		KeyID        string `json:"key_id"`
		SessionIDHex string `json:"session_id_hex"`
	} `json:"expected_session"`
}

type callCaseVec struct {
	Name                     string  `json:"name"`
	ExpectedValid            bool    `json:"expected_valid"`
	Now                      string  `json:"now"`
	SignedCborHex            string  `json:"signed_cbor_hex"`
	ExpectedRequestDigestHex string  `json:"expected_request_digest_hex"`
	ExpectedCounter          *uint64 `json:"expected_counter"`
}

type appSessionVectorFile struct {
	Audience           appRefVec `json:"audience"`
	Caller             appRefVec `json:"caller"`
	CallerInstanceID   string    `json:"caller_instance_id"`
	AuthPrefix         string    `json:"auth_prefix"`
	ChallengeExpiresAt string    `json:"challenge_expires_at"`
	IssuedChallengeHex string    `json:"issued_challenge_hex"`
	MaxCallAgeSeconds  int64     `json:"max_call_age_seconds"`
	MaxLifetimeSeconds int64     `json:"max_lifetime_seconds"`
	MinSessionIDBytes  int       `json:"min_session_id_bytes"`
	MaxSessionIDBytes  int       `json:"max_session_id_bytes"`
	Now                string    `json:"now"`
	SkewSeconds        int64     `json:"skew_seconds"`
	Tags               struct {
		SessionOpen string `json:"session_open"`
		Call        string `json:"call"`
	} `json:"tags"`
	CallerSigner signerVec `json:"caller_signer"`
	CallerKeySet struct {
		AttestationsCborHex []string       `json:"attestations_cbor_hex"`
		HomeDomainKeys      []domainKeyVec `json:"home_domain_keys"`
		RevocationsCborHex  []string       `json:"revocations_cbor_hex"`
	} `json:"caller_key_set"`
	SessionOpen struct {
		Inputs struct {
			SessionIDHex string `json:"session_id_hex"`
			OpenedAt     string `json:"opened_at"`
			ExpiresAt    string `json:"expires_at"`
		} `json:"inputs"`
		OpenCborHex           string               `json:"open_cbor_hex"`
		SignatureInputCborHex string               `json:"signature_input_cbor_hex"`
		SignedCborHex         string               `json:"signed_cbor_hex"`
		Cases                 []sessionOpenCaseVec `json:"cases"`
		NegativeCases         []sessionOpenCaseVec `json:"negative_cases"`
	} `json:"session_open"`
	Call struct {
		Inputs struct {
			CalledAt         string `json:"called_at"`
			Counter          uint64 `json:"counter"`
			RequestDigestHex string `json:"request_digest_hex"`
		} `json:"inputs"`
		CallCborHex           string        `json:"call_cbor_hex"`
		SignatureInputCborHex string        `json:"signature_input_cbor_hex"`
		SignedCborHex         string        `json:"signed_cbor_hex"`
		Cases                 []callCaseVec `json:"cases"`
		NegativeCases         []callCaseVec `json:"negative_cases"`
	} `json:"call"`
	RequestDigest struct {
		Service            string `json:"service"`
		Op                 string `json:"op"`
		PayloadHex         string `json:"payload_hex"`
		DigestHex          string `json:"digest_hex"`
		DigestInputCborHex string `json:"digest_input_cbor_hex"`
	} `json:"request_digest"`
	AuthText struct {
		SignedCallCborHex string   `json:"signed_call_cbor_hex"`
		Text              string   `json:"text"`
		InvalidTexts      []string `json:"invalid_texts"`
	} `json:"auth_text"`
	ReplayWindow struct {
		Size  uint64 `json:"size"`
		Cases []struct {
			Name  string `json:"name"`
			Steps []struct {
				Counter          uint64 `json:"counter"`
				ExpectedAccepted bool   `json:"expected_accepted"`
			} `json:"steps"`
		} `json:"cases"`
	} `json:"replay_window"`
}

func loadAppSession(t *testing.T) appSessionVectorFile {
	t.Helper()
	var f appSessionVectorFile
	loadVectorFile(t, conformanceDir(t), "application_session.json", &f)
	return f
}

func (f appSessionVectorFile) callerInstance() InstanceRef {
	return InstanceRef{
		SubjectUserID: f.Caller.SubjectUserID,
		SubjectDomain: f.Caller.SubjectDomain,
		ApplicationID: f.Caller.ApplicationID,
		InstanceID:    f.CallerInstanceID,
	}
}

// callerKeySet builds the caller instance key set with
// VerifyApplicationKeySet at now, as the Rust consumer zero does.
func (f appSessionVectorFile) callerKeySet(t *testing.T, now time.Time) VerifiedApplicationKeySet {
	t.Helper()
	var attestations []api.SignedApplicationKeyAttestation
	for _, h := range f.CallerKeySet.AttestationsCborHex {
		attestations = append(attestations, must[api.SignedApplicationKeyAttestation](t)(api.DecodeSignedApplicationKeyAttestation(mustHex(t, h))))
	}
	var revocations []api.ApplicationKeyRevocation
	for _, h := range f.CallerKeySet.RevocationsCborHex {
		revocations = append(revocations, must[api.ApplicationKeyRevocation](t)(api.DecodeApplicationKeyRevocation(mustHex(t, h))))
	}
	set := VerifyApplicationKeySet(attestations, revocations, domainKeys(t, f.CallerKeySet.HomeDomainKeys), f.callerInstance(), now, f.SkewSeconds)
	if len(set.Rejected) != 0 {
		t.Fatalf("caller key set rejected records: %+v", set.Rejected)
	}
	return set
}

func (f appSessionVectorFile) verifyOpen(t *testing.T, c sessionOpenCaseVec) (VerifiedApplicationSession, error) {
	t.Helper()
	signed := must[api.SignedApplicationSessionOpen](t)(api.DecodeSignedApplicationSessionOpen(mustHex(t, c.SignedCborHex)))
	now := mustTime(t, f.Now)
	if c.Now != nil {
		now = mustTime(t, *c.Now)
	}
	own := f.Audience.toRef()
	if c.OwnApplication != nil {
		own = c.OwnApplication.toRef()
	}
	challenge := mustHex(t, f.IssuedChallengeHex)
	if c.IssuedChallengeHex != nil {
		challenge = mustHex(t, *c.IssuedChallengeHex)
	}
	challengeExpires := mustTime(t, f.ChallengeExpiresAt)
	if c.ChallengeExpiresAt != nil {
		challengeExpires = mustTime(t, *c.ChallengeExpiresAt)
	}
	// The audience reads the caller before it resolves keys.
	peek := must[UnverifiedSessionCaller](t)(PeekSessionOpen(signed))
	if peek.InstanceRef() != f.callerInstance() {
		t.Fatalf("%s: peek gives %+v", c.Name, peek)
	}
	return VerifySessionOpen(signed, SessionOpenContext{
		OwnApplication:     own,
		IssuedChallenge:    challenge,
		ChallengeExpiresAt: challengeExpires,
		CallerKeys:         f.callerKeySet(t, now),
		MaxLifetimeSeconds: f.MaxLifetimeSeconds,
		Now:                now,
		SkewSeconds:        f.SkewSeconds,
	})
}

func TestConformanceSessionConstants(t *testing.T) {
	f := loadAppSession(t)
	if f.Tags.SessionOpen != SessionOpenTag || f.Tags.Call != CallTag || f.AuthPrefix != CallAuthPrefix {
		t.Fatalf("tags differ")
	}
	if f.MinSessionIDBytes != MinSessionIDBytes || f.MaxSessionIDBytes != MaxSessionIDBytes || f.ReplayWindow.Size != ReplayWindowSize {
		t.Fatalf("bounds differ")
	}
}

func TestConformanceSessionOpenSigning(t *testing.T) {
	f := loadAppSession(t)
	o := f.SessionOpen
	open := api.ApplicationSessionOpen{
		Caller:     f.Caller.toRef(),
		InstanceId: f.CallerInstanceID,
		Audience:   f.Audience.toRef(),
		Challenge:  mustHex(t, f.IssuedChallengeHex),
		SessionId:  mustHex(t, o.Inputs.SessionIDHex),
		OpenedAt:   mustTime(t, o.Inputs.OpenedAt),
		ExpiresAt:  mustTime(t, o.Inputs.ExpiresAt),
	}
	signed := must[api.SignedApplicationSessionOpen](t)(SignSessionOpen(open, f.CallerSigner.toSigner(t), nil))
	if !bytes.Equal(signed.Open, mustHex(t, o.OpenCborHex)) {
		t.Fatalf("open CBOR differs")
	}
	if !bytes.Equal(SessionOpenSignatureInput(signed.Open), mustHex(t, o.SignatureInputCborHex)) {
		t.Fatalf("signature input differs")
	}
	assertHedgedSignature(t, "signed open", &signed.Signature.Signature,
		SessionOpenSignatureInput(signed.Open), mustHex(t, f.CallerSigner.PrivateKeyHex),
		func() ([]byte, error) { return api.EncodeSignedApplicationSessionOpen(signed) }, mustHex(t, o.SignedCborHex))
}

func TestConformanceSessionOpenVerification(t *testing.T) {
	f := loadAppSession(t)
	run := func(t *testing.T, c sessionOpenCaseVec) {
		session, err := f.verifyOpen(t, c)
		if err == nil && c.ExpectedSession != nil {
			want := c.ExpectedSession
			if session.KeyID() != want.KeyID || !bytes.Equal(session.SessionID(), mustHex(t, want.SessionIDHex)) ||
				!session.ExpiresAt().Equal(mustTime(t, want.ExpiresAt)) {
				t.Errorf("%s: session %s %x %s, want %+v", c.Name, session.KeyID(), session.SessionID(), session.ExpiresAt(), *want)
			}
			if !SameApplication(session.Caller(), f.Caller.toRef()) || session.InstanceID() != f.CallerInstanceID {
				t.Errorf("%s: session caller differs", c.Name)
			}
		}
		checkExpected(t, c.Name, c.ExpectedValid, err)
	}
	for _, c := range f.SessionOpen.Cases {
		t.Run(c.Name, func(t *testing.T) { run(t, c) })
	}
	for _, c := range f.SessionOpen.NegativeCases {
		t.Run(c.Name, func(t *testing.T) { run(t, c) })
	}
}

func (f appSessionVectorFile) validSession(t *testing.T) VerifiedApplicationSession {
	t.Helper()
	for _, c := range f.SessionOpen.Cases {
		if c.Name == "valid" {
			return must[VerifiedApplicationSession](t)(f.verifyOpen(t, c))
		}
	}
	t.Fatalf("no valid session_open case")
	return VerifiedApplicationSession{}
}

func TestConformanceCallSigning(t *testing.T) {
	f := loadAppSession(t)
	c := f.Call
	signed := must[api.SignedApplicationCall](t)(SignCall(
		mustHex(t, f.SessionOpen.Inputs.SessionIDHex),
		c.Inputs.Counter,
		mustHex(t, c.Inputs.RequestDigestHex),
		mustTime(t, c.Inputs.CalledAt),
		f.CallerSigner.toSigner(t),
	))
	if !bytes.Equal(signed.Call, mustHex(t, c.CallCborHex)) {
		t.Fatalf("call CBOR differs")
	}
	if !bytes.Equal(CallSignatureInput(signed.Call), mustHex(t, c.SignatureInputCborHex)) {
		t.Fatalf("signature input differs")
	}
	assertHedgedSignature(t, "signed call", &signed.Signature.Signature,
		CallSignatureInput(signed.Call), mustHex(t, f.CallerSigner.PrivateKeyHex),
		func() ([]byte, error) { return api.EncodeSignedApplicationCall(signed) }, mustHex(t, c.SignedCborHex))
}

func TestConformanceCallVerification(t *testing.T) {
	f := loadAppSession(t)
	session := f.validSession(t)
	run := func(t *testing.T, c callCaseVec) {
		signed := must[api.SignedApplicationCall](t)(api.DecodeSignedApplicationCall(mustHex(t, c.SignedCborHex)))
		call, err := VerifyCall(session, signed, mustHex(t, c.ExpectedRequestDigestHex), mustTime(t, c.Now), f.MaxCallAgeSeconds, f.SkewSeconds)
		if err == nil && c.ExpectedCounter != nil && call.Counter != *c.ExpectedCounter {
			t.Errorf("%s: counter %d, want %d", c.Name, call.Counter, *c.ExpectedCounter)
		}
		checkExpected(t, c.Name, c.ExpectedValid, err)
	}
	for _, c := range f.Call.Cases {
		t.Run(c.Name, func(t *testing.T) { run(t, c) })
	}
	for _, c := range f.Call.NegativeCases {
		t.Run(c.Name, func(t *testing.T) { run(t, c) })
	}
}

func TestConformanceRequestDigest(t *testing.T) {
	f := loadAppSession(t)
	d := f.RequestDigest
	digest := CSILRPCRequestDigest(d.Service, d.Op, mustHex(t, d.PayloadHex))
	if !bytes.Equal(digest, mustHex(t, d.DigestHex)) {
		t.Fatalf("digest differs")
	}
	sum := sha256.Sum256(mustHex(t, d.DigestInputCborHex))
	if !bytes.Equal(sum[:], digest) {
		t.Fatalf("digest is not SHA-256 of the digest input")
	}
}

func TestConformanceAuthText(t *testing.T) {
	f := loadAppSession(t)
	a := f.AuthText
	signed := must[api.SignedApplicationCall](t)(api.DecodeSignedApplicationCall(mustHex(t, a.SignedCallCborHex)))
	if got := must[string](t)(EncodeCallAuth(signed)); got != a.Text {
		t.Fatalf("auth text %q, want %q", got, a.Text)
	}
	if !IsCallAuth(a.Text) {
		t.Fatalf("IsCallAuth refused the auth text")
	}
	decoded := must[api.SignedApplicationCall](t)(DecodeCallAuth(a.Text))
	if !bytes.Equal(decoded.Call, signed.Call) || decoded.Signature.SignedByKeyId != signed.Signature.SignedByKeyId ||
		!bytes.Equal(decoded.Signature.Signature, signed.Signature.Signature) {
		t.Fatalf("decoded auth text differs")
	}
	for _, bad := range a.InvalidTexts {
		if _, err := DecodeCallAuth(bad); err == nil {
			t.Errorf("%q decoded", bad)
		}
	}
}

func TestConformanceReplayWindow(t *testing.T) {
	f := loadAppSession(t)
	for _, c := range f.ReplayWindow.Cases {
		t.Run(c.Name, func(t *testing.T) {
			var w ReplayWindow
			for _, step := range c.Steps {
				if got := w.CheckAndRecord(step.Counter); got != step.ExpectedAccepted {
					t.Errorf("counter %d: accepted %v, want %v", step.Counter, got, step.ExpectedAccepted)
				}
			}
		})
	}
}
