// LINKKEYS-TRUST-CRITICAL: a change to this file needs a trust approval. See docs/trust-change-control.md.
//! Application claims: signed statements about an application, not about a
//! person.
//!
//! The subject is an [`ApplicationRef`]: the account UUID, its home domain,
//! and the application id. The home domain signs each claim under
//! [`APPLICATION_CLAIM_TAG`]. The tag and the application id are in the signed
//! bytes, so a user claim cannot verify as an application claim, and an
//! application claim cannot verify as a user claim.
//!
//! An application claim always has `expires_at`. The home domain is not in
//! the path from the application to an audience, so it cannot take a claim
//! back. A short life is the only limit.
//!
//! This module also has the key-signed request that an application instance
//! sends to its home domain to get its own claims
//! ([`APPLICATION_CLAIMS_REQUEST_TAG`]), and the pure selection of the claims
//! that a caller gives to an audience.
//!
//! This module has no I/O and no clock. Each temporal function takes `now`.

use crate::application_keys::{ApplicationKeyRef, ApplicationSigner, KEY_USAGE_SIGN};
use crate::claim_policy::{ValidationError, ValueType};
use crate::claims::{signed_times, verify_signature_quorum, ClaimError, ClaimSigner, DomainKeySet};
use crate::crypto::{self, CryptoError};
use crate::generated::types::{
    ApplicationClaim, ApplicationClaimRequest, ApplicationClaimTypePolicy,
    ApplicationClaimsRequest, ApplicationKeySignature, ApplicationRef, ClaimCheck,
    ClaimCheckStatus, ClaimSignature, DomainSignatureCheck, KeyAlgorithm,
    SignedApplicationClaimsRequest,
};
use crate::local_rp::envelope_signature_input;
use crate::timestamp::SignedTime;
use std::collections::BTreeSet;
use std::fmt;
use time::{Duration, OffsetDateTime};

// ---------------------------------------------------------------------------
// Tags and bounds
// ---------------------------------------------------------------------------

/// Domain-separation tag for the home domain's signature over an application
/// claim. The `-v1alpha` suffix is the pre-alpha protocol epoch, the same as
/// [`crate::claims::CLAIM_PAYLOAD_TAG`].
pub const APPLICATION_CLAIM_TAG: &str = "linkkeys-application-claim-v1alpha";

/// Domain-separation tag for an instance's signature over a request for its
/// own claims.
pub const APPLICATION_CLAIMS_REQUEST_TAG: &str = "linkkeys-application-claims-request-v1alpha";

/// Smallest nonce in a claims request, in bytes.
pub const MIN_REQUEST_NONCE_BYTES: usize = 16;
/// The longest life (`expires_at` minus `attested_at`) of an application
/// claim that a verifier accepts: 30 days. A home domain cannot take a claim
/// back from an audience, and the key rule looks at `attested_at`. Without
/// this limit, a person with a stolen domain key could make claims that stay
/// valid after the key is revoked, with no end.
pub const MAX_APPLICATION_CLAIM_LIFETIME_SECONDS: i64 = 30 * 86_400;
/// Largest nonce in a claims request, in bytes.
pub const MAX_REQUEST_NONCE_BYTES: usize = 64;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub enum ApplicationClaimError {
    /// The claim is about a different application. The text names the field
    /// that is different.
    WrongApplication(&'static str),
    /// A signed time has a fraction of a second.
    BadTimestamp,
    /// `expires_at` is not after `attested_at`, or it is more than
    /// [`MAX_APPLICATION_CLAIM_LIFETIME_SECONDS`] after it.
    BadLifetime,
    /// The claim has no signatures.
    Unsigned,
    /// The home domain of the application did not sign the claim.
    HomeDomainNotSigner,
    /// A signing domain failed the per-domain signature rule.
    Signature(ClaimError),
    /// The claim is past its `expires_at`.
    Expired,
    /// The value is longer than the claim type permits.
    ValueTooLarge {
        len: usize,
        max: usize,
    },
    /// The value does not have the form of the claim type.
    BadValue(ValidationError),
    /// The policy is for a different claim type.
    WrongClaimType,
    /// An embedded CBOR payload did not decode.
    Decode(String),
    /// A value has no CBOR wire form.
    Encode(String),
    /// A field of a claims request is empty or out of range.
    BadRequest(&'static str),
    /// `requested_at` is not within the clock skew of `now`.
    RequestExpired,
    /// The signing key is not a usable signing key of the instance.
    UntrustedKey(String),
    /// The request signature did not verify.
    BadSignature,
    Crypto(String),
}

impl fmt::Display for ApplicationClaimError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        use ApplicationClaimError::*;
        match self {
            WrongApplication(field) => {
                write!(f, "application claim is about a different {field}")
            }
            BadTimestamp => write!(f, "application claim has a timestamp that cannot be signed"),
            BadLifetime => write!(
                f,
                "application claim life is not from 1 second to {MAX_APPLICATION_CLAIM_LIFETIME_SECONDS} seconds"
            ),
            Unsigned => write!(f, "application claim has no signatures"),
            HomeDomainNotSigner => {
                write!(
                    f,
                    "the home domain of the application did not sign the claim"
                )
            }
            Signature(e) => write!(f, "application claim signature: {e}"),
            Expired => write!(f, "application claim has expired"),
            ValueTooLarge { len, max } => {
                write!(
                    f,
                    "claim value is {len} bytes; the claim type permits {max}"
                )
            }
            BadValue(e) => write!(f, "claim value does not have the form of its type: {e:?}"),
            WrongClaimType => write!(f, "the policy is for a different claim type"),
            Decode(e) => write!(f, "application claims payload did not decode: {e}"),
            Encode(e) => write!(f, "application claims payload did not encode: {e}"),
            BadRequest(field) => write!(f, "application claims request: {field} is not valid"),
            RequestExpired => write!(f, "application claims request is outside its time window"),
            UntrustedKey(e) => write!(f, "untrusted application key: {e}"),
            BadSignature => write!(f, "application claims request signature did not verify"),
            Crypto(e) => write!(f, "crypto error: {e}"),
        }
    }
}

impl std::error::Error for ApplicationClaimError {}

impl From<CryptoError> for ApplicationClaimError {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e.to_string())
    }
}

impl From<crate::generated::CsilCborError> for ApplicationClaimError {
    fn from(e: crate::generated::CsilCborError) -> Self {
        Self::Encode(e.to_string())
    }
}

// ---------------------------------------------------------------------------
// Signed payload
// ---------------------------------------------------------------------------

/// The bytes that one home-domain signature over an application claim covers.
///
/// A deterministic CBOR array, the same construction as
/// [`crate::claims::claim_sign_payload`]:
/// `[tag, claim_id, claim_type, claim_value (bytes),
///   "subject_user_id@subject_domain", application_id, signing_domain,
///   expires_at, attested_at]`. The two times are whole Unix seconds.
///
/// `pub` so conformance vectors and other SDKs can compute the exact bytes.
#[allow(clippy::too_many_arguments)]
pub fn application_claim_sign_payload(
    claim_id: &str,
    claim_type: &str,
    claim_value: &[u8],
    application: &ApplicationRef,
    signing_domain: &str,
    expires_at: SignedTime,
    attested_at: SignedTime,
) -> Vec<u8> {
    // A uuid and a DNS name never contain '@', so the separator is not
    // ambiguous.
    let subject = format!(
        "{}@{}",
        application.subject_user_id, application.subject_domain
    );
    let payload = (
        APPLICATION_CLAIM_TAG,
        claim_id,
        claim_type,
        serde_bytes::Bytes::new(claim_value),
        subject.as_str(),
        application.application_id.as_str(),
        signing_domain,
        expires_at,
        attested_at,
    );
    let mut out = Vec::new();
    ciborium::ser::into_writer(&payload, &mut out)
        .expect("CBOR serialization of application claim payload cannot fail");
    out
}

/// The signed forms of the two claim times. Also refuses a claim whose life
/// is not from 1 second to [`MAX_APPLICATION_CLAIM_LIFETIME_SECONDS`].
fn claim_signed_times(
    claim: &ApplicationClaim,
) -> Result<(SignedTime, SignedTime), ApplicationClaimError> {
    let (expires_at, attested_at) = signed_times(Some(&claim.expires_at), &claim.attested_at)
        .map_err(|_| ApplicationClaimError::BadTimestamp)?;
    // `signed_times` maps `Some` to `Some`.
    let expires_at = expires_at.ok_or(ApplicationClaimError::BadTimestamp)?;
    let lifetime = (claim.expires_at - claim.attested_at).whole_seconds();
    if !(1..=MAX_APPLICATION_CLAIM_LIFETIME_SECONDS).contains(&lifetime) {
        return Err(ApplicationClaimError::BadLifetime);
    }
    Ok((expires_at, attested_at))
}

// ---------------------------------------------------------------------------
// Signing
// ---------------------------------------------------------------------------

/// What an application claim states, before the home domain signs it.
pub struct ApplicationClaimSpec<'a> {
    pub claim_id: &'a str,
    pub application: &'a ApplicationRef,
    pub claim_type: &'a str,
    pub claim_value: &'a [u8],
    /// When the home domain signs. Whole seconds.
    pub attested_at: OffsetDateTime,
    /// The verifier refuses the claim after this time. Whole seconds, and
    /// after `attested_at`.
    pub expires_at: OffsetDateTime,
}

/// Sign an application claim. Each signer adds one signature, with its own
/// domain in the signed bytes.
///
/// A verifier refuses the claim unless the application's home domain
/// (`application.subject_domain`) is one of the signing domains. This
/// function does not refuse other signer sets, so a caller can make a claim
/// that a second domain also signs.
pub fn sign_application_claim(
    spec: &ApplicationClaimSpec<'_>,
    signers: &[ClaimSigner<'_>],
) -> Result<ApplicationClaim, ApplicationClaimError> {
    let (expires_at, attested_at) = signed_times(Some(&spec.expires_at), &spec.attested_at)
        .map_err(|_| ApplicationClaimError::BadTimestamp)?;
    let expires_at = expires_at.ok_or(ApplicationClaimError::BadTimestamp)?;
    if spec.expires_at <= spec.attested_at {
        return Err(ApplicationClaimError::BadLifetime);
    }
    let mut signatures = Vec::with_capacity(signers.len());
    for signer in signers {
        let payload = application_claim_sign_payload(
            spec.claim_id,
            spec.claim_type,
            spec.claim_value,
            spec.application,
            signer.domain,
            expires_at,
            attested_at,
        );
        signatures.push(ClaimSignature {
            domain: signer.domain.to_string(),
            signed_by_key_id: signer.key_id.to_string(),
            signature: crypto::sign_with_algorithm(
                signer.algorithm,
                &payload,
                signer.private_key_bytes,
            )?,
        });
    }
    Ok(ApplicationClaim {
        claim_id: spec.claim_id.to_string(),
        application: spec.application.clone(),
        claim_type: spec.claim_type.to_string(),
        claim_value: spec.claim_value.to_vec(),
        signatures,
        attested_at: spec.attested_at,
        expires_at: spec.expires_at,
    })
}

// ---------------------------------------------------------------------------
// Verification
// ---------------------------------------------------------------------------

/// The first field in which two application references are different.
fn application_mismatch(claim: &ApplicationRef, expected: &ApplicationRef) -> Option<&'static str> {
    if claim.subject_user_id != expected.subject_user_id {
        Some("subject_user_id")
    } else if claim.subject_domain != expected.subject_domain {
        Some("subject_domain")
    } else if claim.application_id != expected.application_id {
        Some("application_id")
    } else {
        None
    }
}

/// The distinct signing domains of a claim, in ascending order.
fn signing_domains(claim: &ApplicationClaim) -> BTreeSet<&str> {
    claim.signatures.iter().map(|s| s.domain.as_str()).collect()
}

/// The per-domain signature rule of [`crate::claims::verify_claim_signatures`]
/// for an application claim: each signing domain must have one signature by
/// a key of that domain that was valid at `attested_at`.
fn verify_application_claim_signatures(
    claim: &ApplicationClaim,
    signatures: &[ClaimSignature],
    domain_keys: &[DomainKeySet],
    expires_at: SignedTime,
    attested_at: SignedTime,
) -> Result<(), ClaimError> {
    verify_signature_quorum(
        signatures,
        domain_keys,
        Some(&claim.attested_at),
        |signing_domain| {
            application_claim_sign_payload(
                &claim.claim_id,
                &claim.claim_type,
                &claim.claim_value,
                &claim.application,
                signing_domain,
                expires_at,
                attested_at,
            )
        },
    )
}

/// An application claim that passed [`verify_application_claim`]. Only that
/// function makes one.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedApplicationClaim {
    claim_id: String,
    application: ApplicationRef,
    claim_type: String,
    claim_value: Vec<u8>,
    signing_domains: Vec<String>,
    attested_at: OffsetDateTime,
    expires_at: OffsetDateTime,
}

impl VerifiedApplicationClaim {
    pub fn claim_id(&self) -> &str {
        &self.claim_id
    }
    /// The application the claim is about. It is the expected application.
    pub fn application(&self) -> &ApplicationRef {
        &self.application
    }
    pub fn claim_type(&self) -> &str {
        &self.claim_type
    }
    pub fn claim_value(&self) -> &[u8] {
        &self.claim_value
    }
    /// Each domain that signed, in ascending order. The home domain is one
    /// of them.
    pub fn signing_domains(&self) -> &[String] {
        &self.signing_domains
    }
    pub fn attested_at(&self) -> OffsetDateTime {
        self.attested_at
    }
    pub fn expires_at(&self) -> OffsetDateTime {
        self.expires_at
    }
}

/// Verify an application claim for `expected_application`.
///
/// `expected_application` comes from a verified session or from the
/// verifier's configuration, never from the claim. `domain_keys` holds the
/// keys of each signing domain, with revocations applied. This function does
/// no I/O.
///
/// Each rule must pass, in this order:
/// 1. The claim's `application` equals `expected_application` (all three
///    fields).
/// 2. The signed times are whole seconds, and `expires_at` is after
///    `attested_at` by not more than
///    [`MAX_APPLICATION_CLAIM_LIFETIME_SECONDS`].
/// 3. The claim has one or more signatures.
/// 4. Each signing domain has a signature by a key that was valid at
///    `attested_at` (the rule of [`crate::claims::verify_claim_signatures`]).
/// 5. The home domain of the application is one of the signing domains.
/// 6. `now` is not after `expires_at`.
pub fn verify_application_claim(
    claim: &ApplicationClaim,
    expected_application: &ApplicationRef,
    domain_keys: &[DomainKeySet],
    now: OffsetDateTime,
) -> Result<VerifiedApplicationClaim, ApplicationClaimError> {
    if let Some(field) = application_mismatch(&claim.application, expected_application) {
        return Err(ApplicationClaimError::WrongApplication(field));
    }
    let (expires_at, attested_at) = claim_signed_times(claim)?;
    if claim.signatures.is_empty() {
        return Err(ApplicationClaimError::Unsigned);
    }
    verify_application_claim_signatures(
        claim,
        &claim.signatures,
        domain_keys,
        expires_at,
        attested_at,
    )
    .map_err(ApplicationClaimError::Signature)?;
    let domains = signing_domains(claim);
    if !domains.contains(claim.application.subject_domain.as_str()) {
        return Err(ApplicationClaimError::HomeDomainNotSigner);
    }
    if now > claim.expires_at {
        return Err(ApplicationClaimError::Expired);
    }
    Ok(VerifiedApplicationClaim {
        claim_id: claim.claim_id.clone(),
        application: claim.application.clone(),
        claim_type: claim.claim_type.clone(),
        claim_value: claim.claim_value.clone(),
        signing_domains: domains.into_iter().map(String::from).collect(),
        attested_at: claim.attested_at,
        expires_at: claim.expires_at,
    })
}

/// The `ClaimCheckStatus` for a per-domain [`ClaimError`]. The same mapping
/// as the user-claim check.
fn check_status(error: &ClaimError) -> ClaimCheckStatus {
    match error {
        ClaimError::BadTimestamp => ClaimCheckStatus::BadTimestamp,
        ClaimError::Unsigned => ClaimCheckStatus::Unsigned,
        ClaimError::Revoked => ClaimCheckStatus::Revoked,
        ClaimError::Expired => ClaimCheckStatus::Expired,
        ClaimError::DomainKeysUnavailable(_) => ClaimCheckStatus::KeysUnavailable,
        ClaimError::KeyNotFound(_) | ClaimError::KeyRevoked(_) | ClaimError::KeyExpired(_) => {
            ClaimCheckStatus::KeyNotValid
        }
        ClaimError::SignatureInvalid
        | ClaimError::UnsupportedAlgorithm(_)
        | ClaimError::DomainUnverified(_)
        | ClaimError::Crypto(_) => ClaimCheckStatus::BadSignature,
    }
}

/// Check one application claim, with a result for each signing domain (the
/// `ClaimCheck` result of `Rp/verify-claims`).
///
/// - A claim about a different application gets `claim_status`
///   `wrong_subject`.
/// - A claim with a time that is not whole seconds, or with a life that
///   [`verify_application_claim`] refuses, gets `bad_timestamp`.
/// - `signing_domains` has one entry for each distinct signing domain, in
///   ascending order, checked with only its own signatures.
/// - `verified` is true exactly when [`verify_application_claim`] accepts the
///   claim at `now`. That includes the home-domain rule: when the home domain
///   did not sign, no entry is added for it, and `verified` is false although
///   `claim_status` and each entry can be `valid`.
pub fn check_application_claim(
    claim: &ApplicationClaim,
    expected_application: &ApplicationRef,
    domain_keys: &[DomainKeySet],
    now: OffsetDateTime,
) -> ClaimCheck {
    let times = claim_signed_times(claim);
    let claim_status = if application_mismatch(&claim.application, expected_application).is_some() {
        ClaimCheckStatus::WrongSubject
    } else if times.is_err() {
        ClaimCheckStatus::BadTimestamp
    } else if claim.signatures.is_empty() {
        ClaimCheckStatus::Unsigned
    } else if now > claim.expires_at {
        ClaimCheckStatus::Expired
    } else {
        ClaimCheckStatus::Valid
    };

    let domains = signing_domains(claim);
    let signing_domain_checks: Vec<DomainSignatureCheck> = domains
        .iter()
        .map(|domain| {
            let only_domain: Vec<ClaimSignature> = claim
                .signatures
                .iter()
                .filter(|s| s.domain == *domain)
                .cloned()
                .collect();
            let status = match &times {
                Err(_) => ClaimCheckStatus::BadTimestamp,
                Ok((expires_at, attested_at)) => match verify_application_claim_signatures(
                    claim,
                    &only_domain,
                    domain_keys,
                    *expires_at,
                    *attested_at,
                ) {
                    Ok(()) => ClaimCheckStatus::Valid,
                    Err(e) => check_status(&e),
                },
            };
            DomainSignatureCheck {
                domain: (*domain).to_string(),
                status,
            }
        })
        .collect();

    let home_signed = domains.contains(claim.application.subject_domain.as_str());
    let verified = claim_status == ClaimCheckStatus::Valid
        && home_signed
        && signing_domain_checks
            .iter()
            .all(|d| d.status == ClaimCheckStatus::Valid);
    ClaimCheck {
        claim_id: claim.claim_id.clone(),
        claim_type: claim.claim_type.clone(),
        claim_status,
        signing_domains: signing_domain_checks,
        verified,
    }
}

// ---------------------------------------------------------------------------
// Value validation
// ---------------------------------------------------------------------------

/// Check a value against its application claim type: the claim type of the
/// policy, the largest size, and the value type (the same rules as for user
/// claim types). A negative `max_bytes` permits no value.
pub fn validate_application_claim_value(
    policy: &ApplicationClaimTypePolicy,
    claim_type: &str,
    value: &[u8],
) -> Result<(), ApplicationClaimError> {
    if policy.claim_type != claim_type {
        return Err(ApplicationClaimError::WrongClaimType);
    }
    let max = usize::try_from(policy.max_bytes).unwrap_or(0);
    if value.len() > max {
        return Err(ApplicationClaimError::ValueTooLarge {
            len: value.len(),
            max,
        });
    }
    ValueType::validate(&policy.value_type, value).map_err(ApplicationClaimError::BadValue)
}

// ---------------------------------------------------------------------------
// Claims request: an instance asks its home domain for its own claims
// ---------------------------------------------------------------------------

/// The bytes that an instance signature over a claims request covers:
/// `CBOR([APPLICATION_CLAIMS_REQUEST_TAG, request_bytes])`.
pub fn application_claims_request_signature_input(request_bytes: &[u8]) -> Vec<u8> {
    envelope_signature_input(APPLICATION_CLAIMS_REQUEST_TAG, request_bytes)
}

/// Encode and sign a claims request with one application signing key of the
/// instance.
pub fn sign_application_claims_request(
    request: &ApplicationClaimsRequest,
    signer: &ApplicationSigner<'_>,
) -> Result<SignedApplicationClaimsRequest, ApplicationClaimError> {
    check_request_shape(request)?;
    let bytes = crate::generated::encode_application_claims_request(request)?;
    let signature = crypto::sign_with_algorithm(
        signer.algorithm,
        &application_claims_request_signature_input(&bytes),
        signer.private_key_bytes,
    )?;
    Ok(SignedApplicationClaimsRequest {
        request: bytes,
        signature: ApplicationKeySignature {
            signed_by_key_id: signer.key_id.to_string(),
            signature,
        },
    })
}

/// Decode a claims request WITHOUT verifying it, so the home domain can find
/// the application and instance whose keys it must load. Never trust the
/// result before [`verify_application_claims_request`].
pub fn peek_application_claims_request(
    signed: &SignedApplicationClaimsRequest,
) -> Result<ApplicationClaimsRequest, ApplicationClaimError> {
    crate::generated::decode_application_claims_request(&signed.request)
        .map_err(|e| ApplicationClaimError::Decode(e.to_string()))
}

fn check_request_shape(request: &ApplicationClaimsRequest) -> Result<(), ApplicationClaimError> {
    let app = &request.application;
    if app.subject_user_id.is_empty() || app.subject_domain.is_empty() {
        return Err(ApplicationClaimError::BadRequest("application"));
    }
    if !crate::application_keys::is_valid_identifier(&app.application_id) {
        return Err(ApplicationClaimError::BadRequest("application_id"));
    }
    if !crate::application_keys::is_valid_identifier(&request.instance_id) {
        return Err(ApplicationClaimError::BadRequest("instance_id"));
    }
    if !(MIN_REQUEST_NONCE_BYTES..=MAX_REQUEST_NONCE_BYTES).contains(&request.nonce.len()) {
        return Err(ApplicationClaimError::BadRequest("nonce"));
    }
    Ok(())
}

/// A claims request that passed [`verify_application_claims_request`]. Only
/// that function makes one.
#[derive(Debug, Clone, PartialEq)]
pub struct VerifiedApplicationClaimsRequest {
    application: ApplicationRef,
    instance_id: String,
    nonce: Vec<u8>,
    key_id: String,
    requested_at: OffsetDateTime,
}

impl VerifiedApplicationClaimsRequest {
    /// The application that asks for its claims.
    pub fn application(&self) -> &ApplicationRef {
        &self.application
    }
    pub fn instance_id(&self) -> &str {
        &self.instance_id
    }
    /// The request nonce. The home domain accepts each nonce one time; that
    /// tracking is the job of the caller.
    pub fn nonce(&self) -> &[u8] {
        &self.nonce
    }
    /// The application key that signed.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }
    pub fn requested_at(&self) -> OffsetDateTime {
        self.requested_at
    }
}

/// The home domain verifies a claims request.
///
/// `instance_keys` are the keys of the instance that
/// [`peek_application_claims_request`] names, for the application it names,
/// from the home domain's own records, each with its `revoked_at`. The
/// caller must load them for exactly that application and instance, and must
/// confirm that the application's home domain is its own domain.
///
/// The rules: the request has a valid shape; `requested_at` is within
/// `skew_seconds` of `now`; the signing key is an Ed25519 signing key of the
/// instance that is valid at `now`; the signature verifies. The caller still
/// owns the single-use nonce check.
pub fn verify_application_claims_request(
    signed: &SignedApplicationClaimsRequest,
    instance_keys: &[ApplicationKeyRef],
    now: OffsetDateTime,
    skew_seconds: i64,
) -> Result<VerifiedApplicationClaimsRequest, ApplicationClaimError> {
    let request = peek_application_claims_request(signed)?;
    check_request_shape(&request)?;
    let skew = Duration::seconds(skew_seconds);
    if request.requested_at > now + skew || request.requested_at < now - skew {
        return Err(ApplicationClaimError::RequestExpired);
    }
    let key_id = &signed.signature.signed_by_key_id;
    let key = instance_keys
        .iter()
        .find(|k| &k.key_id == key_id)
        .ok_or_else(|| ApplicationClaimError::UntrustedKey(format!("{key_id}: unknown key")))?;
    if key.key_usage != KEY_USAGE_SIGN || key.algorithm != KeyAlgorithm::Ed25519 {
        return Err(ApplicationClaimError::UntrustedKey(format!(
            "{key_id}: not an Ed25519 signing key"
        )));
    }
    if !key.is_valid_signing_key(now) {
        return Err(ApplicationClaimError::UntrustedKey(format!(
            "{key_id}: revoked or expired"
        )));
    }
    crypto::resolve_and_verify(
        &key.algorithm,
        &application_claims_request_signature_input(&signed.request),
        &signed.signature.signature,
        &key.public_key,
    )
    .map_err(|_| ApplicationClaimError::BadSignature)?;
    Ok(VerifiedApplicationClaimsRequest {
        application: request.application,
        instance_id: request.instance_id,
        nonce: request.nonce,
        key_id: key.key_id.clone(),
        requested_at: request.requested_at,
    })
}

// ---------------------------------------------------------------------------
// Selection: the claims a caller gives to an audience
// ---------------------------------------------------------------------------

/// The result of [`select_claims_for_request`].
#[derive(Debug, Clone, PartialEq)]
pub struct ClaimSelection {
    /// The claims to give: their type is requested, allowed, and held.
    pub claims: Vec<ApplicationClaim>,
    /// Each required type that the caller will not give, in request order.
    pub missing_required: Vec<String>,
}

/// Select the held claims that a caller gives to an audience.
///
/// A claim is given when its type is in `request` (required or optional),
/// is in `allowed_types` (the caller's own choice for this audience), and
/// the caller holds it. Types are taken in request order, required first,
/// each one time. This function does not verify a claim.
pub fn select_claims_for_request(
    request: &ApplicationClaimRequest,
    held: &[ApplicationClaim],
    allowed_types: &[String],
) -> ClaimSelection {
    let mut seen = BTreeSet::new();
    let mut claims = Vec::new();
    let mut missing_required = Vec::new();
    let requested = request
        .required
        .iter()
        .map(|t| (t, true))
        .chain(request.optional.iter().map(|t| (t, false)));
    for (claim_type, required) in requested {
        if !seen.insert(claim_type.as_str()) {
            continue;
        }
        let allowed = allowed_types.iter().any(|a| a == claim_type);
        let before = claims.len();
        if allowed {
            claims.extend(held.iter().filter(|c| &c.claim_type == claim_type).cloned());
        }
        if required && claims.len() == before {
            missing_required.push(claim_type.clone());
        }
    }
    ClaimSelection {
        claims,
        missing_required,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::claims::{sign_claim, ClaimSpec};
    use crate::crypto::{fingerprint, SigningAlgorithm};
    use crate::generated::types::{
        ApplicationClaimSetter, Claim, ClaimValueType, DomainPublicKey, KeyUsage,
    };

    const HOME: &str = "home.example";
    const OTHER: &str = "other.example";

    fn at(s: &str) -> OffsetDateTime {
        crate::timestamp::parse_rfc3339(s).unwrap()
    }

    fn attested() -> OffsetDateTime {
        at("2026-10-06T12:00:00Z")
    }

    fn expires() -> OffsetDateTime {
        at("2026-10-06T13:00:00Z")
    }

    fn now() -> OffsetDateTime {
        at("2026-10-06T12:30:00Z")
    }

    /// A fixed Ed25519 key pair: (public, private).
    fn keypair(seed: u8) -> (Vec<u8>, Vec<u8>) {
        let sk = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]);
        (
            sk.verifying_key().as_bytes().to_vec(),
            sk.to_bytes().to_vec(),
        )
    }

    fn app() -> ApplicationRef {
        ApplicationRef {
            subject_user_id: "018f0000-0000-7000-8000-000000000001".into(),
            subject_domain: HOME.into(),
            application_id: "billing".into(),
        }
    }

    fn domain_key(key_id: &str, pk: &[u8]) -> DomainPublicKey {
        DomainPublicKey {
            key_id: key_id.into(),
            public_key: pk.to_vec(),
            fingerprint: fingerprint(pk),
            algorithm: KeyAlgorithm::Ed25519,
            key_usage: KeyUsage::Sign,
            signed_by_key_id: None,
            key_signature: None,
            created_at: at("2026-01-01T00:00:00Z"),
            expires_at: at("2027-01-01T00:00:00Z"),
            revoked_at: None,
        }
    }

    fn keyset(domain: &str, keys: Vec<DomainPublicKey>) -> DomainKeySet {
        DomainKeySet {
            domain: domain.into(),
            keys,
        }
    }

    fn signer<'a>(domain: &'a str, key_id: &'a str, sk: &'a [u8]) -> ClaimSigner<'a> {
        ClaimSigner {
            domain,
            key_id,
            algorithm: SigningAlgorithm::Ed25519,
            private_key_bytes: sk,
        }
    }

    fn spec(application: &ApplicationRef) -> ApplicationClaimSpec<'_> {
        ApplicationClaimSpec {
            claim_id: "claim-1",
            application,
            claim_type: "tier",
            claim_value: b"gold",
            attested_at: attested(),
            expires_at: expires(),
        }
    }

    /// A claim that the home domain signs with key `home-1` (seed 1).
    fn home_claim() -> (ApplicationClaim, Vec<DomainKeySet>) {
        let (pk, sk) = keypair(1);
        let claim = sign_application_claim(&spec(&app()), &[signer(HOME, "home-1", &sk)]).unwrap();
        (claim, vec![keyset(HOME, vec![domain_key("home-1", &pk)])])
    }

    fn verify(
        claim: &ApplicationClaim,
        keys: &[DomainKeySet],
    ) -> Result<VerifiedApplicationClaim, ApplicationClaimError> {
        verify_application_claim(claim, &app(), keys, now())
    }

    #[test]
    fn sign_and_verify_roundtrip() {
        let (claim, keys) = home_claim();
        let verified = verify(&claim, &keys).unwrap();
        assert_eq!(verified.claim_id(), "claim-1");
        assert_eq!(verified.application(), &app());
        assert_eq!(verified.claim_type(), "tier");
        assert_eq!(verified.claim_value(), b"gold");
        assert_eq!(verified.signing_domains(), &[HOME.to_string()]);
        assert_eq!(verified.attested_at(), attested());
        assert_eq!(verified.expires_at(), expires());
        let check = check_application_claim(&claim, &app(), &keys, now());
        assert!(check.verified);
        assert_eq!(check.claim_status, ClaimCheckStatus::Valid);
    }

    #[test]
    fn wrong_application_is_refused_for_each_field() {
        let (claim, keys) = home_claim();
        type Change = fn(&mut ApplicationRef);
        let fields: [(&str, Change); 3] = [
            ("subject_user_id", |a| {
                a.subject_user_id = "someone-else".into()
            }),
            ("subject_domain", |a| a.subject_domain = OTHER.into()),
            ("application_id", |a| a.application_id = "other-app".into()),
        ];
        for (field, change) in fields {
            let mut expected = app();
            change(&mut expected);
            match verify_application_claim(&claim, &expected, &keys, now()) {
                Err(ApplicationClaimError::WrongApplication(f)) => assert_eq!(f, field),
                other => panic!("{field}: expected WrongApplication, got {other:?}"),
            }
            let check = check_application_claim(&claim, &expected, &keys, now());
            assert_eq!(check.claim_status, ClaimCheckStatus::WrongSubject);
            assert!(!check.verified);
        }
    }

    #[test]
    fn relabelled_application_in_claim_fails_signature() {
        // The application id is in the signed bytes: a claim moved to another
        // application of the same account does not verify.
        let (mut claim, keys) = home_claim();
        claim.application.application_id = "other-app".into();
        let mut expected = app();
        expected.application_id = "other-app".into();
        assert!(matches!(
            verify_application_claim(&claim, &expected, &keys, now()),
            Err(ApplicationClaimError::Signature(
                ClaimError::SignatureInvalid
            ))
        ));
    }

    fn user_claim_spec(app: &ApplicationRef) -> ClaimSpec<'_> {
        ClaimSpec {
            claim_id: "claim-1",
            claim_type: "tier",
            claim_value: b"gold",
            user_id: &app.subject_user_id,
            subject_domain: &app.subject_domain,
            expires_at: Some(expires()),
            attested_at: attested(),
        }
    }

    #[test]
    fn user_claim_signature_does_not_verify_as_application_claim() {
        let (pk, sk) = keypair(1);
        let keys = vec![keyset(HOME, vec![domain_key("home-1", &pk)])];
        let a = app();
        let user_payload = crate::claims::claim_sign_payload(
            "claim-1",
            "tier",
            b"gold",
            &a.subject_user_id,
            HOME,
            HOME,
            Some(SignedTime::new(&expires()).unwrap()),
            SignedTime::new(&attested()).unwrap(),
        );
        let app_payload = application_claim_sign_payload(
            "claim-1",
            "tier",
            b"gold",
            &a,
            HOME,
            SignedTime::new(&expires()).unwrap(),
            SignedTime::new(&attested()).unwrap(),
        );
        assert_ne!(user_payload, app_payload);

        let user_claim = sign_claim(&user_claim_spec(&a), &[signer(HOME, "home-1", &sk)]).unwrap();
        // The user claim is good as a user claim.
        assert!(crate::claims::verify_claim_signatures(&user_claim, HOME, &keys).is_ok());
        let forged = ApplicationClaim {
            claim_id: user_claim.claim_id.clone(),
            application: a.clone(),
            claim_type: user_claim.claim_type.clone(),
            claim_value: user_claim.claim_value.clone(),
            signatures: user_claim.signatures.clone(),
            attested_at: user_claim.attested_at,
            expires_at: expires(),
        };
        assert!(matches!(
            verify(&forged, &keys),
            Err(ApplicationClaimError::Signature(
                ClaimError::SignatureInvalid
            ))
        ));
    }

    #[test]
    fn application_claim_signature_does_not_verify_as_user_claim() {
        let (claim, keys) = home_claim();
        let a = app();
        let forged = Claim {
            claim_id: claim.claim_id.clone(),
            user_id: a.subject_user_id.clone(),
            claim_type: claim.claim_type.clone(),
            claim_value: claim.claim_value.clone(),
            signatures: claim.signatures.clone(),
            attested_at: claim.attested_at,
            created_at: claim.attested_at,
            expires_at: Some(claim.expires_at),
            revoked_at: None,
        };
        assert!(matches!(
            crate::claims::verify_claim_signatures(&forged, HOME, &keys),
            Err(ClaimError::SignatureInvalid)
        ));
    }

    #[test]
    fn home_domain_must_sign() {
        let (pk, sk) = keypair(2);
        let claim =
            sign_application_claim(&spec(&app()), &[signer(OTHER, "other-1", &sk)]).unwrap();
        let keys = vec![keyset(OTHER, vec![domain_key("other-1", &pk)])];
        assert!(matches!(
            verify(&claim, &keys),
            Err(ApplicationClaimError::HomeDomainNotSigner)
        ));
        let check = check_application_claim(&claim, &app(), &keys, now());
        assert_eq!(check.claim_status, ClaimCheckStatus::Valid);
        assert_eq!(check.signing_domains.len(), 1);
        assert_eq!(check.signing_domains[0].domain, OTHER);
        assert_eq!(check.signing_domains[0].status, ClaimCheckStatus::Valid);
        assert!(!check.verified);
    }

    #[test]
    fn home_and_second_domain_both_must_verify() {
        let (pk_home, sk_home) = keypair(1);
        let (pk_other, sk_other) = keypair(2);
        let claim = sign_application_claim(
            &spec(&app()),
            &[
                signer(HOME, "home-1", &sk_home),
                signer(OTHER, "other-1", &sk_other),
            ],
        )
        .unwrap();
        let both = vec![
            keyset(HOME, vec![domain_key("home-1", &pk_home)]),
            keyset(OTHER, vec![domain_key("other-1", &pk_other)]),
        ];
        assert_eq!(verify(&claim, &both).unwrap().signing_domains().len(), 2);
        let only_home = vec![keyset(HOME, vec![domain_key("home-1", &pk_home)])];
        assert!(matches!(
            verify(&claim, &only_home),
            Err(ApplicationClaimError::Signature(
                ClaimError::DomainKeysUnavailable(_)
            ))
        ));
        let check = check_application_claim(&claim, &app(), &only_home, now());
        assert_eq!(check.signing_domains[0].status, ClaimCheckStatus::Valid);
        assert_eq!(
            check.signing_domains[1].status,
            ClaimCheckStatus::KeysUnavailable
        );
        assert!(!check.verified);
    }

    #[test]
    fn expired_claim_is_refused() {
        let (claim, keys) = home_claim();
        let later = expires() + Duration::seconds(1);
        assert!(matches!(
            verify_application_claim(&claim, &app(), &keys, later),
            Err(ApplicationClaimError::Expired)
        ));
        let check = check_application_claim(&claim, &app(), &keys, later);
        assert_eq!(check.claim_status, ClaimCheckStatus::Expired);
        assert!(!check.verified);
        // At the expiry instant the claim is still good.
        assert!(verify_application_claim(&claim, &app(), &keys, expires()).is_ok());
    }

    #[test]
    fn fractional_timestamp_is_refused() {
        let (_, sk) = keypair(1);
        let a = app();
        let mut s = spec(&a);
        s.attested_at = attested() + Duration::milliseconds(5);
        assert!(matches!(
            sign_application_claim(&s, &[signer(HOME, "home-1", &sk)]),
            Err(ApplicationClaimError::BadTimestamp)
        ));

        let (mut claim, keys) = home_claim();
        claim.expires_at += Duration::milliseconds(5);
        assert!(matches!(
            verify(&claim, &keys),
            Err(ApplicationClaimError::BadTimestamp)
        ));
        let check = check_application_claim(&claim, &app(), &keys, now());
        assert_eq!(check.claim_status, ClaimCheckStatus::BadTimestamp);
        assert!(!check.verified);
    }

    #[test]
    fn lifetime_must_be_positive_at_signing() {
        let (_, sk) = keypair(1);
        let a = app();
        let mut s = spec(&a);
        s.expires_at = s.attested_at;
        assert!(matches!(
            sign_application_claim(&s, &[signer(HOME, "home-1", &sk)]),
            Err(ApplicationClaimError::BadLifetime)
        ));
    }

    #[test]
    fn unsigned_claim_is_refused() {
        let claim = sign_application_claim(&spec(&app()), &[]).unwrap();
        assert!(matches!(
            verify(&claim, &[]),
            Err(ApplicationClaimError::Unsigned)
        ));
        let check = check_application_claim(&claim, &app(), &[], now());
        assert_eq!(check.claim_status, ClaimCheckStatus::Unsigned);
        assert!(check.signing_domains.is_empty());
        assert!(!check.verified);
    }

    #[test]
    fn signer_key_revoked_before_attestation_is_refused() {
        let (claim, mut keys) = home_claim();
        keys[0].keys[0].revoked_at = Some(at("2026-10-06T11:00:00Z"));
        assert!(matches!(
            verify(&claim, &keys),
            Err(ApplicationClaimError::Signature(ClaimError::KeyRevoked(_)))
        ));
        let check = check_application_claim(&claim, &app(), &keys, now());
        assert_eq!(
            check.signing_domains[0].status,
            ClaimCheckStatus::KeyNotValid
        );
        assert!(!check.verified);
    }

    #[test]
    fn signer_key_revoked_after_attestation_still_verifies() {
        let (claim, mut keys) = home_claim();
        keys[0].keys[0].revoked_at = Some(at("2026-10-06T12:10:00Z"));
        assert!(verify(&claim, &keys).is_ok());
    }

    #[test]
    fn signer_key_expired_before_attestation_is_refused() {
        let (claim, mut keys) = home_claim();
        keys[0].keys[0].expires_at = at("2026-10-06T11:00:00Z");
        assert!(matches!(
            verify(&claim, &keys),
            Err(ApplicationClaimError::Signature(ClaimError::KeyExpired(_)))
        ));
    }

    #[test]
    fn tampered_value_is_refused() {
        let (mut claim, keys) = home_claim();
        claim.claim_value = b"platinum".to_vec();
        assert!(matches!(
            verify(&claim, &keys),
            Err(ApplicationClaimError::Signature(
                ClaimError::SignatureInvalid
            ))
        ));
        let check = check_application_claim(&claim, &app(), &keys, now());
        assert_eq!(
            check.signing_domains[0].status,
            ClaimCheckStatus::BadSignature
        );
        assert!(!check.verified);
    }

    #[test]
    fn tampered_expiry_is_refused() {
        let (mut claim, keys) = home_claim();
        claim.expires_at = expires() + Duration::days(1);
        assert!(matches!(
            verify(&claim, &keys),
            Err(ApplicationClaimError::Signature(
                ClaimError::SignatureInvalid
            ))
        ));
    }

    /// A correctly signed claim with a life of more than the limit is
    /// refused, so a stolen domain key cannot make a claim with no end.
    #[test]
    fn a_life_longer_than_the_limit_is_refused() {
        let (mut claim, keys) = home_claim();
        claim.expires_at =
            claim.attested_at + Duration::seconds(MAX_APPLICATION_CLAIM_LIFETIME_SECONDS + 1);
        assert!(matches!(
            verify(&claim, &keys),
            Err(ApplicationClaimError::BadLifetime)
        ));
        let check = check_application_claim(&claim, &app(), &keys, now());
        assert_eq!(check.claim_status, ClaimCheckStatus::BadTimestamp);
        assert!(!check.verified);

        claim.expires_at = claim.attested_at;
        assert!(matches!(
            verify(&claim, &keys),
            Err(ApplicationClaimError::BadLifetime)
        ));
    }

    #[test]
    fn unknown_signer_key_is_refused() {
        let (claim, _) = home_claim();
        let (pk, _) = keypair(9);
        let keys = vec![keyset(HOME, vec![domain_key("home-2", &pk)])];
        assert!(matches!(
            verify(&claim, &keys),
            Err(ApplicationClaimError::Signature(ClaimError::KeyNotFound(_)))
        ));
    }

    fn policy(value_type: ClaimValueType, max_bytes: i64) -> ApplicationClaimTypePolicy {
        ApplicationClaimTypePolicy {
            claim_type: "tier".into(),
            label: "Tier".into(),
            description: String::new(),
            value_type,
            max_bytes,
            set_by: ApplicationClaimSetter::Administrator,
        }
    }

    #[test]
    fn value_validation() {
        assert!(validate_application_claim_value(
            &policy(ClaimValueType::Text, 8),
            "tier",
            b"gold"
        )
        .is_ok());
        assert!(matches!(
            validate_application_claim_value(&policy(ClaimValueType::Text, 3), "tier", b"gold"),
            Err(ApplicationClaimError::ValueTooLarge { len: 4, max: 3 })
        ));
        assert!(matches!(
            validate_application_claim_value(&policy(ClaimValueType::Text, -1), "tier", b"g"),
            Err(ApplicationClaimError::ValueTooLarge { .. })
        ));
        assert!(matches!(
            validate_application_claim_value(&policy(ClaimValueType::Int, 8), "tier", b"gold"),
            Err(ApplicationClaimError::BadValue(ValidationError::BadFormat))
        ));
        assert!(matches!(
            validate_application_claim_value(&policy(ClaimValueType::Text, 8), "tier", &[0xff]),
            Err(ApplicationClaimError::BadValue(ValidationError::NotUtf8))
        ));
        assert!(matches!(
            validate_application_claim_value(&policy(ClaimValueType::Text, 8), "other", b"gold"),
            Err(ApplicationClaimError::WrongClaimType)
        ));
        assert!(validate_application_claim_value(
            &policy(ClaimValueType::Opaque, 8),
            "tier",
            &[0xff]
        )
        .is_ok());
    }

    // -- Claims request ----------------------------------------------------

    fn instance_key(key_id: &str, pk: &[u8]) -> ApplicationKeyRef {
        ApplicationKeyRef {
            key_id: key_id.into(),
            key_usage: KeyUsage::Sign,
            algorithm: KeyAlgorithm::Ed25519,
            public_key: pk.to_vec(),
            fingerprint: fingerprint(pk),
            created_at: at("2026-01-01T00:00:00Z"),
            expires_at: at("2027-01-01T00:00:00Z"),
            revoked_at: None,
        }
    }

    fn request() -> ApplicationClaimsRequest {
        ApplicationClaimsRequest {
            application: app(),
            instance_id: "instance-1".into(),
            requested_at: now(),
            nonce: vec![7; 32],
        }
    }

    fn app_signer<'a>(key_id: &'a str, sk: &'a [u8]) -> ApplicationSigner<'a> {
        ApplicationSigner {
            key_id,
            algorithm: SigningAlgorithm::Ed25519,
            private_key_bytes: sk,
        }
    }

    fn signed_request() -> (SignedApplicationClaimsRequest, Vec<ApplicationKeyRef>) {
        let (pk, sk) = keypair(3);
        let signed =
            sign_application_claims_request(&request(), &app_signer("app-key-1", &sk)).unwrap();
        (signed, vec![instance_key("app-key-1", &pk)])
    }

    #[test]
    fn claims_request_roundtrip() {
        let (signed, keys) = signed_request();
        let peek = peek_application_claims_request(&signed).unwrap();
        assert_eq!(peek, request());
        let verified = verify_application_claims_request(&signed, &keys, now(), 60).unwrap();
        assert_eq!(verified.application(), &app());
        assert_eq!(verified.instance_id(), "instance-1");
        assert_eq!(verified.nonce(), &[7; 32]);
        assert_eq!(verified.key_id(), "app-key-1");
        assert_eq!(verified.requested_at(), now());
    }

    #[test]
    fn claims_request_time_window() {
        let (signed, keys) = signed_request();
        assert!(verify_application_claims_request(
            &signed,
            &keys,
            now() + Duration::seconds(60),
            60
        )
        .is_ok());
        assert!(matches!(
            verify_application_claims_request(&signed, &keys, now() + Duration::seconds(61), 60),
            Err(ApplicationClaimError::RequestExpired)
        ));
        assert!(matches!(
            verify_application_claims_request(&signed, &keys, now() - Duration::seconds(61), 60),
            Err(ApplicationClaimError::RequestExpired)
        ));
    }

    #[test]
    fn claims_request_key_rules() {
        let (signed, keys) = signed_request();
        let mut unknown = keys.clone();
        unknown[0].key_id = "app-key-2".into();
        assert!(matches!(
            verify_application_claims_request(&signed, &unknown, now(), 60),
            Err(ApplicationClaimError::UntrustedKey(_))
        ));
        let mut agree = keys.clone();
        agree[0].key_usage = KeyUsage::Agree;
        assert!(matches!(
            verify_application_claims_request(&signed, &agree, now(), 60),
            Err(ApplicationClaimError::UntrustedKey(_))
        ));
        let mut revoked = keys.clone();
        revoked[0].revoked_at = Some(now() - Duration::minutes(1));
        assert!(matches!(
            verify_application_claims_request(&signed, &revoked, now(), 60),
            Err(ApplicationClaimError::UntrustedKey(_))
        ));
        let mut expired = keys.clone();
        expired[0].expires_at = now() - Duration::minutes(1);
        assert!(matches!(
            verify_application_claims_request(&signed, &expired, now(), 60),
            Err(ApplicationClaimError::UntrustedKey(_))
        ));
        let (other_pk, _) = keypair(4);
        let wrong_key = vec![instance_key("app-key-1", &other_pk)];
        assert!(matches!(
            verify_application_claims_request(&signed, &wrong_key, now(), 60),
            Err(ApplicationClaimError::BadSignature)
        ));
    }

    #[test]
    fn claims_request_tamper_and_tag() {
        let (signed, keys) = signed_request();
        let mut tampered = signed.clone();
        let mut req = request();
        req.instance_id = "instance-2".into();
        tampered.request = crate::generated::encode_application_claims_request(&req).unwrap();
        assert!(matches!(
            verify_application_claims_request(&tampered, &keys, now(), 60),
            Err(ApplicationClaimError::BadSignature)
        ));

        // A signature under another tag over the same bytes does not verify.
        let (_, sk) = keypair(3);
        let mut wrong_tag = signed.clone();
        wrong_tag.signature.signature = crypto::sign_with_algorithm(
            SigningAlgorithm::Ed25519,
            &envelope_signature_input(crate::act_as::GRANT_REQUEST_TAG, &signed.request),
            &sk,
        )
        .unwrap();
        assert!(matches!(
            verify_application_claims_request(&wrong_tag, &keys, now(), 60),
            Err(ApplicationClaimError::BadSignature)
        ));
    }

    #[test]
    fn claims_request_shape() {
        let (_, sk) = keypair(3);
        let signer = app_signer("app-key-1", &sk);
        for nonce in [vec![], vec![1; 15], vec![1; 65]] {
            let mut r = request();
            r.nonce = nonce;
            assert!(matches!(
                sign_application_claims_request(&r, &signer),
                Err(ApplicationClaimError::BadRequest("nonce"))
            ));
        }
        let mut r = request();
        r.instance_id = "bad id".into();
        assert!(matches!(
            sign_application_claims_request(&r, &signer),
            Err(ApplicationClaimError::BadRequest("instance_id"))
        ));
        // The verifier refuses a bad shape even with a good signature.
        let mut r = request();
        r.nonce = vec![1; 4];
        let bytes = crate::generated::encode_application_claims_request(&r).unwrap();
        let signed = SignedApplicationClaimsRequest {
            signature: ApplicationKeySignature {
                signed_by_key_id: "app-key-1".into(),
                signature: crypto::sign_with_algorithm(
                    SigningAlgorithm::Ed25519,
                    &application_claims_request_signature_input(&bytes),
                    &sk,
                )
                .unwrap(),
            },
            request: bytes,
        };
        let (pk, _) = keypair(3);
        assert!(matches!(
            verify_application_claims_request(
                &signed,
                &[instance_key("app-key-1", &pk)],
                now(),
                60
            ),
            Err(ApplicationClaimError::BadRequest("nonce"))
        ));
    }

    // -- Selection -----------------------------------------------------------

    fn held(claim_type: &str) -> ApplicationClaim {
        ApplicationClaim {
            claim_id: format!("id-{claim_type}"),
            application: app(),
            claim_type: claim_type.into(),
            claim_value: b"v".to_vec(),
            signatures: vec![],
            attested_at: attested(),
            expires_at: expires(),
        }
    }

    fn types(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn selection_gives_requested_allowed_and_held() {
        let request = ApplicationClaimRequest {
            required: types(&["tier", "region", "secret", "tier"]),
            optional: types(&["contact", "absent", "region"]),
        };
        let held_claims = vec![
            held("contact"),
            held("tier"),
            held("secret"),
            held("unasked"),
        ];
        let allowed = types(&["tier", "contact", "unasked", "region"]);
        let selection = select_claims_for_request(&request, &held_claims, &allowed);
        let given: Vec<&str> = selection
            .claims
            .iter()
            .map(|c| c.claim_type.as_str())
            .collect();
        assert_eq!(given, vec!["tier", "contact"]);
        // "region" is allowed but not held; "secret" is held but not allowed.
        assert_eq!(selection.missing_required, types(&["region", "secret"]));
    }

    #[test]
    fn selection_with_empty_request_gives_nothing() {
        let selection = select_claims_for_request(
            &ApplicationClaimRequest {
                required: vec![],
                optional: vec![],
            },
            &[held("tier")],
            &types(&["tier"]),
        );
        assert!(selection.claims.is_empty());
        assert!(selection.missing_required.is_empty());
    }
}
