package regularrp

import (
	"errors"
	"sort"
	"time"

	api "github.com/catalystcommunity/linkkeys/sdks/regular-rp/go/generated"
)

// Application claims: signed statements about an application, not about a
// person. This file ports the pure logic of
// crates/liblinkkeys/src/application_claims.rs. It must agree with that file
// exactly (verified against sdks/regular-rp/conformance/application_claims.json
// in appsession_conformance_test.go).
//
// The subject of a claim is an api.ApplicationRef. The home domain of the
// application signs each claim under ApplicationClaimTag. The tag and the
// application id are in the signed bytes. Thus a user claim cannot verify as
// an application claim, and an application claim cannot verify as a user
// claim.
//
// An application claim always has an expiry. The home domain is not in the
// path from the application to an audience, so it cannot take a claim back.
// A short life is the only limit.
//
// The RP wrapper (Rp/verify-application-claims) is in claimcheck.go.

// The `-v1alpha` suffix is an EPOCH marker, not a version counter.
const (
	// ApplicationClaimTag is the tag of the home domain's signature over an
	// application claim.
	ApplicationClaimTag = "linkkeys-application-claim-v1alpha"
	// ApplicationClaimsRequestTag is the tag of an instance's signature over
	// a request for its own claims.
	ApplicationClaimsRequestTag = "linkkeys-application-claims-request-v1alpha"
)

const (
	// MinClaimsRequestNonceBytes is the smallest nonce in a claims request.
	MinClaimsRequestNonceBytes = 16
	// MaxClaimsRequestNonceBytes is the largest nonce in a claims request.
	MaxClaimsRequestNonceBytes = 64
)

// DomainKeySet is one signing domain and its public keys, with the
// domain-key revocations already applied. Mirrors
// `liblinkkeys::claims::DomainKeySet`.
type DomainKeySet struct {
	Domain string
	Keys   []api.DomainPublicKey
}

func appClaimErr(kind ApplicationClaimErrorKind, detail string) *ApplicationClaimError {
	return &ApplicationClaimError{Kind: kind, Detail: detail}
}

// ---------------------------------------------------------------------------
// Signed payload
// ---------------------------------------------------------------------------

// ApplicationClaimSignPayload gives the bytes that one home-domain signature
// over an application claim covers. Mirrors
// `liblinkkeys::application_claims::application_claim_sign_payload`: the CBOR
// array [tag, claim_id, claim_type, claim_value (bytes),
// "subject_user_id@subject_domain", application_id, signing_domain,
// expires_at, attested_at]. The two times are whole Unix seconds. A time with
// a fraction of a second was never signed, so it is an error.
func ApplicationClaimSignPayload(claimID, claimType string, claimValue []byte, application api.ApplicationRef, signingDomain string, expiresAt, attestedAt time.Time) ([]byte, error) {
	expires, err := cborSignedTime(expiresAt)
	if err != nil {
		return nil, appClaimErr(ErrAppClaimBadTimestamp, "")
	}
	attested, err := cborSignedTime(attestedAt)
	if err != nil {
		return nil, appClaimErr(ErrAppClaimBadTimestamp, "")
	}
	return cborTuple(
		cborText(ApplicationClaimTag),
		cborText(claimID),
		cborText(claimType),
		cborBytesVal(claimValue),
		cborText(application.SubjectUserId+"@"+application.SubjectDomain),
		cborText(application.ApplicationId),
		cborText(signingDomain),
		expires,
		attested,
	), nil
}

func claimTimesSignable(claim api.ApplicationClaim) bool {
	return claim.ExpiresAt.Nanosecond() == 0 && claim.AttestedAt.Nanosecond() == 0
}

// MaxApplicationClaimLifetime is the longest life (expires_at minus
// attested_at) of an application claim that a verifier accepts. Mirrors
// `MAX_APPLICATION_CLAIM_LIFETIME_SECONDS`. A home domain cannot take a claim
// back from an audience, and the key rule looks at attested_at. Without this
// limit, a person with a stolen domain key could make claims that stay valid
// after the key is revoked, with no end.
const MaxApplicationClaimLifetime = 30 * 24 * time.Hour

// claimLifetimeOK reports whether expires_at is after attested_at by not more
// than MaxApplicationClaimLifetime. It compares Unix seconds, so a time far in
// the future cannot overflow a time.Duration.
func claimLifetimeOK(claim api.ApplicationClaim) bool {
	life := claim.ExpiresAt.Unix() - claim.AttestedAt.Unix()
	return life >= 1 && life <= int64(MaxApplicationClaimLifetime/time.Second)
}

// ---------------------------------------------------------------------------
// The per-domain signature quorum
// ---------------------------------------------------------------------------

// signingDomainsOf gives the distinct signing domains, in ascending order.
func signingDomainsOf(signatures []api.ClaimSignature) []string {
	seen := make(map[string]bool, len(signatures))
	var out []string
	for _, s := range signatures {
		if !seen[s.Domain] {
			seen[s.Domain] = true
			out = append(out, s.Domain)
		}
	}
	sort.Strings(out)
	return out
}

// verifySignatureQuorum mirrors `liblinkkeys::claims::verify_signature_quorum`
// for stored material (attested_at given): EACH distinct signing domain must
// have one signature by a key of that domain that was valid at attestedAt,
// over payloadFor(domain). The domains are checked in ascending order. The
// error is a *ClaimSignatureError.
func verifySignatureQuorum(signatures []api.ClaimSignature, domainKeys []DomainKeySet, attestedAt time.Time, payloadFor func(domain string) []byte) error {
	if len(signatures) == 0 {
		return &ClaimSignatureError{Kind: ClaimSigUnsigned}
	}
	for _, domain := range signingDomainsOf(signatures) {
		var set *DomainKeySet
		for i := range domainKeys {
			if domainKeys[i].Domain == domain {
				set = &domainKeys[i]
				break
			}
		}
		if set == nil {
			return &ClaimSignatureError{Kind: ClaimSigDomainKeysUnavailable, Subject: domain}
		}
		payload := payloadFor(domain)
		var lastErr error = &ClaimSignatureError{Kind: ClaimSigDomainUnverified, Subject: domain}
		satisfied := false
		for _, sig := range signatures {
			if sig.Domain != domain {
				continue
			}
			if err := verifyOneClaimSignature(sig, payload, set.Keys, attestedAt); err != nil {
				lastErr = err
				continue
			}
			satisfied = true
			break
		}
		if !satisfied {
			return lastErr
		}
	}
	return nil
}

// verifyApplicationClaimSignatures applies the per-domain rule to an
// application claim. The caller checked that the two times are whole
// seconds.
func verifyApplicationClaimSignatures(claim api.ApplicationClaim, signatures []api.ClaimSignature, domainKeys []DomainKeySet) error {
	return verifySignatureQuorum(signatures, domainKeys, claim.AttestedAt, func(domain string) []byte {
		// The times are whole seconds, so this cannot fail.
		payload, _ := ApplicationClaimSignPayload(claim.ClaimId, claim.ClaimType, claim.ClaimValue, claim.Application, domain, claim.ExpiresAt, claim.AttestedAt)
		return payload
	})
}

// applicationMismatch gives the first field in which two references are
// different, or "".
func applicationMismatch(claim, expected api.ApplicationRef) string {
	switch {
	case claim.SubjectUserId != expected.SubjectUserId:
		return "subject_user_id"
	case claim.SubjectDomain != expected.SubjectDomain:
		return "subject_domain"
	case claim.ApplicationId != expected.ApplicationId:
		return "application_id"
	}
	return ""
}

// ---------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------

// VerifiedApplicationClaim is an application claim that passed
// VerifyApplicationClaim.
type VerifiedApplicationClaim struct {
	ClaimID     string
	Application api.ApplicationRef
	ClaimType   string
	ClaimValue  []byte
	// SigningDomains are the domains that signed, in ascending order. The
	// home domain is one of them.
	SigningDomains []string
	AttestedAt     time.Time
	ExpiresAt      time.Time
}

// VerifyApplicationClaim verifies an application claim for
// expectedApplication. Mirrors
// `liblinkkeys::application_claims::verify_application_claim`.
//
// expectedApplication comes from a verified session
// (VerifiedApplicationSession.Caller) or from your configuration, never from
// the claim. domainKeys holds the keys of each signing domain, with
// revocations applied. These rules must pass, in this order:
//
//  1. The claim's application equals expectedApplication (all three fields).
//  2. The signed times are whole seconds, and expires_at is after
//     attested_at by not more than MaxApplicationClaimLifetime.
//  3. The claim has one or more signatures.
//  4. Each signing domain has a signature by a key that was valid at
//     attested_at.
//  5. The home domain of the application is one of the signing domains.
//  6. now is not after expires_at.
//
// An application that has no domain keys can use VerifyApplicationClaims (the
// RP does the work) instead.
func VerifyApplicationClaim(claim api.ApplicationClaim, expectedApplication api.ApplicationRef, domainKeys []DomainKeySet, now time.Time) (VerifiedApplicationClaim, error) {
	if field := applicationMismatch(claim.Application, expectedApplication); field != "" {
		return VerifiedApplicationClaim{}, &ApplicationClaimError{Kind: ErrAppClaimWrongApplication, Field: field}
	}
	if !claimTimesSignable(claim) {
		return VerifiedApplicationClaim{}, appClaimErr(ErrAppClaimBadTimestamp, "")
	}
	if !claimLifetimeOK(claim) {
		return VerifiedApplicationClaim{}, appClaimErr(ErrAppClaimBadLifetime, "")
	}
	if len(claim.Signatures) == 0 {
		return VerifiedApplicationClaim{}, appClaimErr(ErrAppClaimUnsigned, "")
	}
	if err := verifyApplicationClaimSignatures(claim, claim.Signatures, domainKeys); err != nil {
		return VerifiedApplicationClaim{}, &ApplicationClaimError{Kind: ErrAppClaimSignature, Cause: err}
	}
	domains := signingDomainsOf(claim.Signatures)
	if !containsString(domains, claim.Application.SubjectDomain) {
		return VerifiedApplicationClaim{}, appClaimErr(ErrAppClaimHomeDomainNotSigner, "")
	}
	if now.After(claim.ExpiresAt) {
		return VerifiedApplicationClaim{}, appClaimErr(ErrAppClaimExpired, "")
	}
	return VerifiedApplicationClaim{
		ClaimID:        claim.ClaimId,
		Application:    claim.Application,
		ClaimType:      claim.ClaimType,
		ClaimValue:     claim.ClaimValue,
		SigningDomains: domains,
		AttestedAt:     claim.AttestedAt,
		ExpiresAt:      claim.ExpiresAt,
	}, nil
}

func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// claimCheckStatusOf maps a per-domain error to its ClaimCheckStatus. The
// same mapping as `liblinkkeys::claims::check_status`.
func claimCheckStatusOf(err error) api.ClaimCheckStatus {
	var sigErr *ClaimSignatureError
	if !errors.As(err, &sigErr) {
		return api.ClaimCheckStatusBadSignature
	}
	switch sigErr.Kind {
	case ClaimSigBadTimestamp:
		return api.ClaimCheckStatusBadTimestamp
	case ClaimSigUnsigned:
		return api.ClaimCheckStatusUnsigned
	case ClaimSigDomainKeysUnavailable:
		return api.ClaimCheckStatusKeysUnavailable
	case ClaimSigKeyNotFound, ClaimSigKeyRevoked, ClaimSigKeyExpired:
		return api.ClaimCheckStatusKeyNotValid
	default:
		return api.ClaimCheckStatusBadSignature
	}
}

// CheckApplicationClaim checks one application claim and gives a result for
// each signing domain: the same ClaimCheck that Rp/verify-application-claims
// gives. Mirrors `liblinkkeys::application_claims::check_application_claim`.
//
//   - A claim about a different application gets claim_status
//     wrong_subject.
//   - SigningDomains has one entry for each distinct signing domain, in
//     ascending order. Each domain is checked with only its own signatures.
//   - Verified is true exactly when VerifyApplicationClaim accepts the claim
//     at now. When the home domain did not sign, no entry is added for it,
//     and Verified is false, although claim_status and each entry can be
//     valid.
func CheckApplicationClaim(claim api.ApplicationClaim, expectedApplication api.ApplicationRef, domainKeys []DomainKeySet, now time.Time) api.ClaimCheck {
	signable := claimTimesSignable(claim) && claimLifetimeOK(claim)
	var status api.ClaimCheckStatus
	switch {
	case applicationMismatch(claim.Application, expectedApplication) != "":
		status = api.ClaimCheckStatusWrongSubject
	case !signable:
		status = api.ClaimCheckStatusBadTimestamp
	case len(claim.Signatures) == 0:
		status = api.ClaimCheckStatusUnsigned
	case now.After(claim.ExpiresAt):
		status = api.ClaimCheckStatusExpired
	default:
		status = api.ClaimCheckStatusValid
	}

	domains := signingDomainsOf(claim.Signatures)
	checks := make([]api.DomainSignatureCheck, 0, len(domains))
	allValid := true
	for _, domain := range domains {
		domainStatus := api.ClaimCheckStatusBadTimestamp
		if signable {
			var only []api.ClaimSignature
			for _, s := range claim.Signatures {
				if s.Domain == domain {
					only = append(only, s)
				}
			}
			domainStatus = api.ClaimCheckStatusValid
			if err := verifyApplicationClaimSignatures(claim, only, domainKeys); err != nil {
				domainStatus = claimCheckStatusOf(err)
			}
		}
		allValid = allValid && domainStatus == api.ClaimCheckStatusValid
		checks = append(checks, api.DomainSignatureCheck{Domain: domain, Status: domainStatus})
	}

	homeSigned := containsString(domains, claim.Application.SubjectDomain)
	return api.ClaimCheck{
		ClaimId:        claim.ClaimId,
		ClaimType:      claim.ClaimType,
		ClaimStatus:    status,
		SigningDomains: checks,
		Verified:       status == api.ClaimCheckStatusValid && homeSigned && allValid,
	}
}

// ---------------------------------------------------------------------------
// Claims request: an instance asks its home domain for its own claims
// ---------------------------------------------------------------------------

// ApplicationClaimsRequestSignatureInput gives the bytes that an instance
// signature over a claims request covers:
// CBOR([ApplicationClaimsRequestTag, requestBytes]).
func ApplicationClaimsRequestSignatureInput(requestBytes []byte) []byte {
	return envelopeSignatureInput(ApplicationClaimsRequestTag, requestBytes)
}

// isValidIdentifier mirrors `liblinkkeys::application_keys::is_valid_identifier`:
// 1 to 128 of `A-Z a-z 0-9 - _ .`.
func isValidIdentifier(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
			return false
		}
	}
	return true
}

func checkClaimsRequestShape(request api.ApplicationClaimsRequest) error {
	app := request.Application
	switch {
	case app.SubjectUserId == "" || app.SubjectDomain == "":
		return &ApplicationClaimError{Kind: ErrAppClaimBadRequest, Field: "application"}
	case !isValidIdentifier(app.ApplicationId):
		return &ApplicationClaimError{Kind: ErrAppClaimBadRequest, Field: "application_id"}
	case !isValidIdentifier(request.InstanceId):
		return &ApplicationClaimError{Kind: ErrAppClaimBadRequest, Field: "instance_id"}
	case len(request.Nonce) < MinClaimsRequestNonceBytes || len(request.Nonce) > MaxClaimsRequestNonceBytes:
		return &ApplicationClaimError{Kind: ErrAppClaimBadRequest, Field: "nonce"}
	}
	return nil
}

// SignApplicationClaimsRequest encodes and signs a request for the
// instance's own claims, with one application signing key of the instance.
// Send the result to the home domain with the generated
// api.ApplicationClaimsClient (ApplicationClaims/get-claims). The op takes no
// API key: the signed request is the authentication. Use a new random nonce
// of 16 to 64 bytes for each request, and a whole-second RequestedAt.
func SignApplicationClaimsRequest(request api.ApplicationClaimsRequest, signer ApplicationSigner) (api.SignedApplicationClaimsRequest, error) {
	if err := checkClaimsRequestShape(request); err != nil {
		return api.SignedApplicationClaimsRequest{}, err
	}
	bytes, err := api.EncodeApplicationClaimsRequest(request)
	if err != nil {
		return api.SignedApplicationClaimsRequest{}, &ApplicationClaimError{Kind: ErrAppClaimEncode, Cause: err}
	}
	sig, err := signWithAlgorithm(signer.Algorithm, ApplicationClaimsRequestSignatureInput(bytes), signer.PrivateKeyBytes)
	if err != nil {
		return api.SignedApplicationClaimsRequest{}, &ApplicationClaimError{Kind: ErrAppClaimCrypto, Cause: err}
	}
	return api.SignedApplicationClaimsRequest{
		Request:   bytes,
		Signature: api.ApplicationKeySignature{SignedByKeyId: signer.KeyID, Signature: sig},
	}, nil
}

// PeekApplicationClaimsRequest decodes a claims request WITHOUT verifying it.
// Never trust the result before VerifyApplicationClaimsRequest.
func PeekApplicationClaimsRequest(signed api.SignedApplicationClaimsRequest) (api.ApplicationClaimsRequest, error) {
	request, err := api.DecodeApplicationClaimsRequest(signed.Request)
	if err != nil {
		return api.ApplicationClaimsRequest{}, &ApplicationClaimError{Kind: ErrAppClaimDecode, Cause: err}
	}
	return request, nil
}

// VerifyApplicationClaimsRequest is the home domain's check of a claims
// request. Mirrors
// `liblinkkeys::application_claims::verify_application_claims_request`. An
// application does not need it. It is here for the conformance test and for
// a home domain written in Go.
//
// instanceKeys are the keys of the instance that the request names, from the
// home domain's own records. The rules: the request has a valid shape;
// requested_at is within skewSeconds of now; the signing key is an Ed25519
// signing key of the instance that is valid at now; the signature verifies.
// The caller still owns the single-use nonce check.
func VerifyApplicationClaimsRequest(signed api.SignedApplicationClaimsRequest, instanceKeys []ApplicationKeyRef, now time.Time, skewSeconds int64) (api.ApplicationClaimsRequest, error) {
	request, err := PeekApplicationClaimsRequest(signed)
	if err != nil {
		return api.ApplicationClaimsRequest{}, err
	}
	if err := checkClaimsRequestShape(request); err != nil {
		return api.ApplicationClaimsRequest{}, err
	}
	skew := skewDuration(skewSeconds)
	if request.RequestedAt.After(now.Add(skew)) || request.RequestedAt.Before(now.Add(-skew)) {
		return api.ApplicationClaimsRequest{}, appClaimErr(ErrAppClaimRequestExpired, "")
	}
	keyID := signed.Signature.SignedByKeyId
	key := findAppKey(instanceKeys, keyID)
	if key == nil {
		return api.ApplicationClaimsRequest{}, appClaimErr(ErrAppClaimUntrustedKey, keyID+": unknown key")
	}
	if key.KeyUsage != KeyUsageSign || key.Algorithm != AlgorithmEd25519 {
		return api.ApplicationClaimsRequest{}, appClaimErr(ErrAppClaimUntrustedKey, keyID+": not an Ed25519 signing key")
	}
	if !key.IsValidSigningKey(now) {
		return api.ApplicationClaimsRequest{}, appClaimErr(ErrAppClaimUntrustedKey, keyID+": revoked or expired")
	}
	if resolveAndVerify(key.Algorithm, ApplicationClaimsRequestSignatureInput(signed.Request), signed.Signature.Signature, key.PublicKey) != nil {
		return api.ApplicationClaimsRequest{}, appClaimErr(ErrAppClaimBadSignature, "")
	}
	return request, nil
}

// ---------------------------------------------------------------------------
// Selection: the claims a caller gives to an audience
// ---------------------------------------------------------------------------

// ClaimSelection is the result of SelectClaimsForRequest.
type ClaimSelection struct {
	// Claims are the claims to give: their type is requested, allowed, and
	// held.
	Claims []api.ApplicationClaim
	// MissingRequired are the required types that the caller will not give,
	// in request order.
	MissingRequired []string
}

// SelectClaimsForRequest selects the held claims that a caller gives to an
// audience. Mirrors
// `liblinkkeys::application_claims::select_claims_for_request`.
//
// A claim is given when its type is in request (required or optional), is in
// allowedTypes (the caller's own choice for this audience), and the caller
// holds it. Types are taken in request order, required first, each one time.
// This function does not verify a claim.
func SelectClaimsForRequest(request api.ApplicationClaimRequest, held []api.ApplicationClaim, allowedTypes []string) ClaimSelection {
	var out ClaimSelection
	seen := make(map[string]bool)
	take := func(claimType string, required bool) {
		if seen[claimType] {
			return
		}
		seen[claimType] = true
		before := len(out.Claims)
		if containsString(allowedTypes, claimType) {
			for _, c := range held {
				if c.ClaimType == claimType {
					out.Claims = append(out.Claims, c)
				}
			}
		}
		if required && len(out.Claims) == before {
			out.MissingRequired = append(out.MissingRequired, claimType)
		}
	}
	for _, t := range request.Required {
		take(t, true)
	}
	for _, t := range request.Optional {
		take(t, false)
	}
	return out
}
