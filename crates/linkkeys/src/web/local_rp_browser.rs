//! DNS-less local RP sign-in through the browser app
//! (`dns-less-local-rp-design.md` at the repo root).
//!
//! `GET /auth/local-rp` and `POST /auth/local-rp` verify the local app's
//! signed request and hand it to the browser app (in the URL fragment for a
//! GET, in the page for a POST; see `browser_post`). The app signs the person
//! in, then
//! calls `BrowserAuthorization/inspect-local-rp` and `complete-local-rp`.
//! Every check runs again on each call; nothing from an earlier step is
//! trusted.
//!
//! Differences from the DNS-pinned flow, all deliberate (see the design doc):
//! - The local RP's descriptor carries its own keys (self-signed, SSH-host
//!   style), so there is no DNS/HTTP key fetch. Every check here is local
//!   and synchronous.
//! - Domain admission policy (`disabled` / `admin-approval-required` /
//!   `allow-by-default`) and per-fingerprint approval status gate the flow
//!   before consent is shown. An unknown fingerprint under
//!   `admin-approval-required` ends as "pending", not a redirect.
//! - The callback carries a claim-get ticket, not claims: on approval this
//!   module issues a ticket (`crate::services::local_rp::issue_ticket`),
//!   builds and domain-signs a `LocalRpCallbackPayload`, seals it with the
//!   negotiated AEAD suite, and returns it as `encrypted_token`. The browser
//!   app posts it to the callback URL in a form body.
//! - A missing or declined required claim is an error here (no redirect),
//!   unlike the DNS flow, which narrows the authorized set and lets the RP
//!   decide.
//!
//! Errors carry a stable reason code as their message (`reason::*`). The
//! browser app shows the matching catalog text (`app.error.reason.<code>`).

use base64ct::{Base64UrlUnpadded, Encoding as _};
use rand::Rng;
use rocket::response::Redirect;
use rocket::State;

use crate::conversions::get_domain_name;
use crate::db::models::{BrowserSession, LocalRp, User};
use crate::db::DbPool;

use liblinkkeys::crypto::AeadSuite;
use liblinkkeys::generated::services::ServiceError;
use liblinkkeys::generated::types::{
    BrowserLocalRpCompleteRequest, BrowserLocalRpCompleteResponse, BrowserLocalRpInspectResponse,
    ClaimRequest, LocalRpAdmission, LocalRpDescriptor, LocalRpLoginRequest, RequestedClaim,
};
use liblinkkeys::local_rp::LocalRpError;

use super::approval_renewal::{ApprovalKey, ReadApproval, Renewal, RenewalError};
use super::browser_post::{AppEntry, AppHandoffPage as HandoffPage};
use super::nonce_store;

/// Lifetime of the encrypted callback payload (Wire Precision: "callback
/// lifetime is short, default 5 minutes").
const LOCAL_RP_CALLBACK_TTL_SECONDS: i64 = 300;

/// Lifetime of an issued claim-get ticket (design doc: "Valid for a bounded
/// window, default 1 hour").
const LOCAL_RP_TICKET_TTL_SECONDS: i64 = 3600;

/// Reason codes for a refused local-app sign-in. They are part of the
/// browser contract: `/app/error?reason=<code>` and the `message` of a
/// refused `inspect-local-rp` / `complete-local-rp` call.
pub(super) mod reason {
    pub const MALFORMED: &str = "malformed";
    pub const SIGNATURE_INVALID: &str = "signature_invalid";
    pub const EXPIRED: &str = "expired";
    pub const BAD_SCHEME: &str = "bad_scheme";
    pub const NO_COMMON_SUITE: &str = "no_common_suite";
    pub const POLICY_DISABLED: &str = "policy_disabled";
    pub const REJECTED: &str = "rejected";
    pub const PENDING_CAP_REACHED: &str = "pending_cap_reached";
    pub const REQUIRED_CLAIM_MISSING: &str = "required_claim_missing";
    pub const REPLAYED: &str = "replayed";
    pub const ASSURANCE: &str = "assurance";
    pub const SESSION_ENDED: &str = "session_ended";
    pub const ACCOUNT_BLOCKED: &str = "account_blocked";
    pub const INTERNAL: &str = "internal";
}

fn refused(code: i32, reason: &str) -> ServiceError {
    ServiceError {
        code,
        message: reason.to_string(),
    }
}

// ---------------------------------------------------------------------
// Request validation
// ---------------------------------------------------------------------

/// True when `url` starts with an `http://` or `https://` scheme, exactly
/// (Wire Precision / "Callback URL Rules": every other scheme — `javascript:`,
/// `data:`, custom app schemes — is rejected outright).
fn callback_scheme_ok(url: &str) -> bool {
    match url.split_once("://") {
        Some((scheme, _)) => {
            let scheme = scheme.to_ascii_lowercase();
            scheme == "http" || scheme == "https"
        }
        None => false,
    }
}

/// The host (and port, if present) a callback URL will be sent back to, for
/// consent-screen display only (Consent UI Requirements: "the callback host
/// the browser will be sent back to"). Never used for a security decision:
/// the signed payload carries the authoritative `callback_url`.
fn extract_host(url: &str) -> Option<String> {
    let after_scheme = url.split_once("://")?.1;
    let host_with_extras = after_scheme.split(['/', '?', '#']).next()?;
    let host = host_with_extras
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(host_with_extras);
    (!host.is_empty()).then(|| host.to_string())
}

/// Decode and fully verify a `signed_request`: envelope signature, nested
/// descriptor (signature, fingerprint binding), timestamps (request and
/// descriptor, clock-skew tolerant), callback URL scheme, and AEAD suite
/// negotiability.
fn validate_signed_local_rp_request(
    signed_request: &str,
    now: time::OffsetDateTime,
) -> Result<(LocalRpLoginRequest, LocalRpDescriptor, AeadSuite), &'static str> {
    let signed =
        liblinkkeys::encoding::signed_local_rp_login_request_from_url_param(signed_request)
            .map_err(|_| reason::MALFORMED)?;

    let request = liblinkkeys::local_rp::verify_local_rp_login_request(
        &signed,
        now,
        liblinkkeys::local_rp::DEFAULT_CLOCK_SKEW_SECONDS,
    )
    .map_err(|e| match e {
        LocalRpError::Decode(_) => reason::MALFORMED,
        LocalRpError::Expired | LocalRpError::NotYetValid => reason::EXPIRED,
        _ => reason::SIGNATURE_INVALID,
    })?;

    let descriptor =
        liblinkkeys::generated::decode_local_rp_descriptor(&request.descriptor.descriptor)
            .map_err(|_| reason::MALFORMED)?;

    if !callback_scheme_ok(&request.callback_url) {
        return Err(reason::BAD_SCHEME);
    }

    let suite =
        AeadSuite::select_supported(&descriptor.supported_suites).ok_or(reason::NO_COMMON_SUITE)?;

    Ok((request, descriptor, suite))
}

/// Pre-authentication gate: policy-disabled and denied/revoked fingerprints
/// are refused before the person is asked to sign in (design doc step 8
/// happens before step 9's "user authenticates and consents").
fn precheck_local_rp_gate(pool: &DbPool, fingerprint: &str) -> Result<(), &'static str> {
    let policy = pool
        .effective_local_rp_policy()
        .map_err(|_| reason::INTERNAL)?;
    if policy == crate::db::local_rp::POLICY_DISABLED {
        return Err(reason::POLICY_DISABLED);
    }
    if let Some(rp) = pool
        .find_local_rp(fingerprint)
        .map_err(|_| reason::INTERNAL)?
    {
        if rp.status == crate::db::local_rp::STATUS_DENIED
            || rp.status == crate::db::local_rp::STATUS_REVOKED
        {
            return Err(reason::REJECTED);
        }
    }
    Ok(())
}

/// Outcome of resolving an authenticated attempt against domain policy and
/// the local RP approval registry (design doc step 8, post-authentication
/// half).
enum Admission {
    Approved(Box<LocalRp>),
    Pending,
    Refused(&'static str),
}

/// Resolve admission for an authenticated person's attempt (call only after
/// the caller has authenticated `user_id`): applies domain policy plus the
/// pending-queue guard / allow-by-default auto-approval from
/// `crate::services::local_rp`, per the design's status matrix:
/// disabled -> refuse; denied/revoked fingerprint -> refuse; approved
/// fingerprint -> continue; unknown fingerprint -> pending (admin-approval)
/// or auto-approved (allow-by-default); known-but-pending fingerprint ->
/// refresh last-seen/drift and stay pending (unless an admin has since acted).
fn resolve_local_rp_admission(
    pool: &DbPool,
    user_id: &str,
    descriptor: &LocalRpDescriptor,
) -> Admission {
    use crate::db::local_rp::{
        POLICY_ALLOW_BY_DEFAULT, POLICY_DISABLED, STATUS_APPROVED, STATUS_DENIED, STATUS_REVOKED,
    };
    use crate::services::local_rp::{PendingAttemptError, PendingAttemptOutcome};

    let terminal = |status: &str| status == STATUS_DENIED || status == STATUS_REVOKED;
    let policy = match pool.effective_local_rp_policy() {
        Ok(p) => p,
        Err(_) => return Admission::Refused(reason::INTERNAL),
    };
    if policy == POLICY_DISABLED {
        return Admission::Refused(reason::POLICY_DISABLED);
    }
    let existing = match pool.find_local_rp(&descriptor.fingerprint) {
        Ok(e) => e,
        Err(_) => return Admission::Refused(reason::INTERNAL),
    };
    let record_attempt = || {
        crate::services::local_rp::record_login_attempt(
            pool,
            user_id,
            &descriptor.fingerprint,
            &descriptor.signing_public_key,
            &descriptor.encryption_public_key,
            &descriptor.app_name,
            descriptor.local_domain_hint.as_deref(),
        )
    };

    match existing {
        Some(rp) if terminal(&rp.status) => Admission::Refused(reason::REJECTED),
        Some(rp) if rp.status == STATUS_APPROVED => Admission::Approved(Box::new(rp)),
        // Already known and pending: refresh last-seen/drift, then re-check
        // the status, because an admin may have acted between attempts.
        Some(_) => match record_attempt() {
            Ok(PendingAttemptOutcome::Refreshed { local_rp, drift }) => {
                if !drift.is_empty() {
                    log::warn!(
                        "local RP {} metadata drift on repeat attempt: {:?}",
                        descriptor.fingerprint,
                        drift.iter().map(|d| d.field).collect::<Vec<_>>()
                    );
                }
                if local_rp.status == STATUS_APPROVED {
                    Admission::Approved(Box::new(local_rp))
                } else if terminal(&local_rp.status) {
                    Admission::Refused(reason::REJECTED)
                } else {
                    Admission::Pending
                }
            }
            Ok(PendingAttemptOutcome::Created(_)) => Admission::Pending,
            Err(_) => Admission::Refused(reason::INTERNAL),
        },
        None if policy == POLICY_ALLOW_BY_DEFAULT => {
            match crate::services::local_rp::record_allow_by_default_login(
                pool,
                user_id,
                &descriptor.fingerprint,
                &descriptor.signing_public_key,
                &descriptor.encryption_public_key,
                &descriptor.app_name,
                descriptor.local_domain_hint.as_deref(),
            ) {
                Ok(rp) if rp.status == STATUS_APPROVED => Admission::Approved(Box::new(rp)),
                Ok(rp) if terminal(&rp.status) => Admission::Refused(reason::REJECTED),
                Ok(_) => Admission::Pending,
                Err(_) => Admission::Refused(reason::INTERNAL),
            }
        }
        None => match record_attempt() {
            Ok(_) => Admission::Pending,
            Err(
                PendingAttemptError::PendingCapReached
                | PendingAttemptError::PerUserPendingCapReached,
            ) => Admission::Refused(reason::PENDING_CAP_REACHED),
            Err(_) => Admission::Refused(reason::INTERNAL),
        },
    }
}

// ---------------------------------------------------------------------
// Claim request / standing grant
// ---------------------------------------------------------------------

/// Build a `ClaimRequest` from a `LocalRpLoginRequest`'s bare
/// `required_claims`/`requested_claims` lists, with each type's datatype from
/// this domain's registry (plain text for an unregistered type), so the
/// shared consent machinery (`liblinkkeys::consent`) applies unchanged.
fn build_claim_request(pool: &DbPool, requested: &[String], required: &[String]) -> ClaimRequest {
    use std::collections::BTreeSet;

    let required_set: BTreeSet<&str> = required.iter().map(String::as_str).collect();
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    let mut req_list = Vec::new();
    let mut opt_list = Vec::new();
    for ct in required.iter().chain(requested.iter()) {
        if !seen.insert(ct.as_str()) {
            continue;
        }
        let rc = RequestedClaim {
            claim_type: ct.clone(),
            datatype: pool
                .find_claim_policy(ct)
                .ok()
                .flatten()
                .and_then(|p| liblinkkeys::claim_policy::ValueType::parse(&p.value_type))
                .unwrap_or(liblinkkeys::claim_policy::ValueType::Text),
            verified_by: None,
        };
        if required_set.contains(ct.as_str()) {
            req_list.push(rc);
        } else {
            opt_list.push(rc);
        }
    }
    ClaimRequest {
        required: req_list,
        optional: opt_list,
    }
}

/// The claims a silent completion may release: a normal (not claims_update)
/// request that a standing grant, or admin policy forcing every required
/// claim, already covers, with a value for every authorized required claim.
fn silent_authorization(
    pool: &DbPool,
    user_id: &str,
    request: &LocalRpLoginRequest,
    fingerprint: &str,
    req: &ClaimRequest,
    policy: &liblinkkeys::consent::DomainPolicy,
) -> Option<LocalSilentAuthorization> {
    if request.flow_context.as_ref().is_some_and(|context| {
        context.flow == liblinkkeys::generated::types::AuthFlow::ClaimsUpdate
    }) {
        return None;
    }
    let prior = pool
        .find_active_consent_grant(user_id, fingerprint, None)
        .ok()
        .flatten();
    let admin_covers_all_required = !req.required.is_empty()
        && req
            .required
            .iter()
            .all(|claim| policy.forced_allow.contains(&claim.claim_type));
    if prior.is_none() && !admin_covers_all_required {
        return None;
    }
    // A claim the user has never been shown reopens consent once, even when
    // optional.
    if prior.as_ref().is_some_and(|grant| {
        !liblinkkeys::consent::newly_requested_claims(req, &grant.requested_types, policy)
            .is_empty()
    }) {
        return None;
    }
    let prior_claims = prior
        .as_ref()
        .map(|grant| grant.claim_types.as_slice())
        .unwrap_or(&[]);
    let authorized = liblinkkeys::consent::compute_authorized_claims(req, prior_claims, policy);
    if !super::all_required_authorized(req, &authorized)
        || super::first_authorized_required_without_value(pool, user_id, req, &authorized).is_some()
    {
        return None;
    }
    let claims = super::filter_authorized_to_active_values(pool, user_id, &authorized).ok()?;
    Some(LocalSilentAuthorization {
        grant: prior.map(|grant| {
            let read = ReadApproval::of(&grant);
            (grant.id, read)
        }),
        claims,
    })
}

/// The answer of the local-application [`silent_authorization`].
struct LocalSilentAuthorization {
    /// The id of the saved approval that the claims come from, and that
    /// approval as this read found it. `None`: admin policy alone covers the
    /// request and there is no saved approval.
    grant: Option<(String, ReadApproval)>,
    /// The claims to release.
    claims: Vec<String>,
}

/// How a local-application completion relates to the saved approval.
enum LocalApproval {
    /// A decision of the user on the consent page, or a silent completion
    /// that admin policy alone covers. A request with claims stores a new
    /// approval (a new id) with the claims of this completion.
    Store,
    /// A silent completion from the saved approval `grant_id`. That approval
    /// gets a new expiry in place, with the same id. A request with no claims
    /// keeps the stored claim lists; a request with claims records its own
    /// lists. If the approval is no longer active (revoked, expired or
    /// replaced), the completion fails: its claims came from it.
    /// `read`: the approval as the silent check read it. A renewal that
    /// records the lists of the request is a compare-and-swap on its signed
    /// grant, and fails when another sign-in narrowed its lists after the
    /// read. Admin policy can authorize a claim that `read` does not list.
    Renew {
        grant_id: String,
        read: ReadApproval,
    },
}

/// The refusal when no saved approval covers a silent completion, or the
/// one it used is gone. A storage or signing fault is logged with its step
/// (never a key or a claim value) and answered as an internal error.
fn renewal_refusal(error: RenewalError) -> ServiceError {
    match error {
        RenewalError::Lost => no_longer_covers(),
        RenewalError::Storage(cause) | RenewalError::Signing(cause) => {
            log::error!("local-rp completion: {cause}");
            refused(500, reason::INTERNAL)
        }
    }
}

fn no_longer_covers() -> ServiceError {
    ServiceError {
        code: 400,
        message: super::approval_renewal::NO_LONGER_COVERS.to_string(),
    }
}

/// The key of the saved approval of `user_id` for the local application
/// `fingerprint`: a local application has no application principal.
fn local_key<'a>(user_id: &'a str, fingerprint: &'a str) -> ApprovalKey<'a> {
    ApprovalKey {
        user_id,
        audience: fingerprint,
        application: None,
    }
}

/// The renewal of a silent completion. A request with no claims keeps the
/// stored lists; a request with claims records its own lists. A local
/// application records no offered terms.
fn local_renewal<'a>(
    authorized: &'a [String],
    requested: &'a [String],
    read: &'a ReadApproval,
) -> Renewal<'a> {
    if requested.is_empty() {
        Renewal::KeepStored
    } else {
        Renewal::FromRequest {
            authorized,
            requested,
            offered: None,
            read,
        }
    }
}

// ---------------------------------------------------------------------
// Browser contract
// ---------------------------------------------------------------------

/// Check the person and their browser session before any local-app work.
fn check_person(
    pool: &DbPool,
    user: &User,
    session: &BrowserSession,
    request: &LocalRpLoginRequest,
) -> Result<User, ServiceError> {
    let fresh = pool
        .find_user_by_id(&user.id)
        .map_err(|_| refused(403, reason::SESSION_ENDED))?;
    if !fresh.is_active || fresh.purged_at.is_some() {
        return Err(refused(403, reason::SESSION_ENDED));
    }
    if crate::services::authorization::is_protected_admin_target(pool, &fresh.id) {
        return Err(refused(403, reason::ACCOUNT_BLOCKED));
    }
    if !crate::services::browser_session::valid_digest_for_user(
        pool,
        &session.token_digest,
        &fresh.id,
    )
    .unwrap_or(false)
    {
        return Err(refused(403, reason::SESSION_ENDED));
    }
    let requirement = crate::services::auth::resolve_assurance_requirement(
        request.authentication_requirements.as_ref(),
        1,
    )
    .map_err(|_| refused(400, reason::ASSURANCE))?;
    if !crate::services::auth::evidence_satisfies(&super::session_evidence(session)?, requirement) {
        return Err(refused(403, reason::ASSURANCE));
    }
    Ok(fresh)
}

/// `BrowserAuthorization/inspect-local-rp`.
pub(super) fn inspect(
    pool: &DbPool,
    user: &User,
    session: &BrowserSession,
    signed_request: &str,
) -> Result<BrowserLocalRpInspectResponse, ServiceError> {
    let (request, descriptor, _suite) = validate_signed_local_rp_request(
        signed_request,
        liblinkkeys::timestamp::now_whole_milliseconds(),
    )
    .map_err(|r| refused(400, r))?;
    let user = check_person(pool, user, session, &request)?;
    let callback_host =
        extract_host(&request.callback_url).unwrap_or_else(|| request.callback_url.clone());
    // A local app has no domain. Checked before admission so that a blocked
    // account does not register the app.
    if let Some(denial) = crate::services::app_access::denial_for(pool, &user.id, None)? {
        return Ok(BrowserLocalRpInspectResponse {
            admission: LocalRpAdmission::Blocked,
            app_name: descriptor.app_name,
            fingerprint: descriptor.fingerprint,
            callback_host,
            first_seen_at: None,
            claims: Vec::new(),
            request_reason: None,
            already_consented: None,
            authorized_claims: None,
            access_denied: Some(denial),
        });
    }
    let rp = match resolve_local_rp_admission(pool, &user.id, &descriptor) {
        Admission::Refused(r) => return Err(refused(403, r)),
        Admission::Pending => {
            return Ok(BrowserLocalRpInspectResponse {
                admission: LocalRpAdmission::Pending,
                app_name: descriptor.app_name,
                fingerprint: descriptor.fingerprint,
                callback_host,
                first_seen_at: None,
                claims: Vec::new(),
                request_reason: None,
                already_consented: None,
                authorized_claims: None,
                access_denied: None,
            })
        }
        Admission::Approved(rp) => rp,
    };
    let req = build_claim_request(pool, &request.requested_claims, &request.required_claims);
    let policy = super::domain_policy_for(pool, &descriptor.fingerprint)
        .map_err(|_| refused(500, reason::INTERNAL))?;
    let authorized_claims = silent_authorization(
        pool,
        &user.id,
        &request,
        &descriptor.fingerprint,
        &req,
        &policy,
    )
    .map(|silent| silent.claims);
    Ok(BrowserLocalRpInspectResponse {
        admission: LocalRpAdmission::Consent,
        claims: super::consent_claims(pool, &user.id, &descriptor.fingerprint, None, &req, &policy),
        app_name: descriptor.app_name,
        fingerprint: descriptor.fingerprint,
        callback_host,
        first_seen_at: Some(rp.created_at),
        request_reason: request
            .flow_context
            .and_then(|context| context.request_reason),
        already_consented: authorized_claims.as_ref().map(|_| true),
        authorized_claims,
        access_denied: None,
    })
}

/// `BrowserAuthorization/complete-local-rp`.
pub(super) fn complete(
    pool: &DbPool,
    nonces: &nonce_store::NonceStore,
    user: &User,
    session: &BrowserSession,
    value: BrowserLocalRpCompleteRequest,
) -> Result<BrowserLocalRpCompleteResponse, ServiceError> {
    let (request, descriptor, suite) = validate_signed_local_rp_request(
        &value.signed_request,
        liblinkkeys::timestamp::now_whole_milliseconds(),
    )
    .map_err(|r| refused(400, r))?;
    let user = check_person(pool, user, session, &request)?;
    // Before any claim write. Finalize checks again before it issues.
    if let Some(denial) = crate::services::app_access::denial_for(pool, &user.id, None)? {
        return Err(crate::services::app_access::denial_error(&denial));
    }

    // The admission policy or the app's status may have changed since the
    // consent screen was shown.
    match pool.effective_local_rp_policy() {
        Ok(p) if p == crate::db::local_rp::POLICY_DISABLED => {
            return Err(refused(403, reason::POLICY_DISABLED))
        }
        Ok(_) => {}
        Err(_) => return Err(refused(500, reason::INTERNAL)),
    }
    match pool.find_local_rp(&descriptor.fingerprint) {
        Ok(Some(rp)) if rp.status == crate::db::local_rp::STATUS_APPROVED => {}
        _ => return Err(refused(403, reason::REJECTED)),
    }

    let req = build_claim_request(pool, &request.requested_claims, &request.required_claims);
    let policy = super::domain_policy_for(pool, &descriptor.fingerprint)
        .map_err(|_| refused(500, reason::INTERNAL))?;
    let (authorized, approval) = if value.use_standing_grant == Some(true) {
        if !value.claim_types_to_set.is_empty() || !value.claim_values_to_set.is_empty() {
            return Err(refused(400, reason::MALFORMED));
        }
        let silent = silent_authorization(
            pool,
            &user.id,
            &request,
            &descriptor.fingerprint,
            &req,
            &policy,
        )
        .ok_or_else(no_longer_covers)?;
        let approval = match silent.grant {
            Some((grant_id, read)) => LocalApproval::Renew { grant_id, read },
            None => LocalApproval::Store,
        };
        (silent.claims, approval)
    } else {
        let authorized = liblinkkeys::consent::compute_authorized_claims(
            &req,
            &value.authorized_claims,
            &policy,
        );
        let authorized = super::store_inline_claim_values(
            pool,
            &user.id,
            &req,
            &authorized,
            &value.claim_types_to_set,
            &value.claim_values_to_set,
        )
        .map_err(|message| ServiceError { code: 400, message })?;
        (authorized, LocalApproval::Store)
    };
    let callback = finalize_local_rp_login(
        pool,
        nonces,
        &user,
        &session.token_digest,
        &request,
        &descriptor,
        suite,
        &req,
        &authorized,
        approval,
    )?;
    Ok(BrowserLocalRpCompleteResponse {
        callback_url: callback.callback_url,
        encrypted_token: callback.encrypted_token,
    })
}

/// Complete an approved local-RP sign-in: enforce the required-claims gate
/// (a missing/declined required claim is an error, no redirect), burn the
/// request's single-use nonce, persist a standing consent grant (audience =
/// the local RP fingerprint, so a repeat sign-in can skip consent) or renew
/// the saved approval that a silent completion used (`approval`), issue a
/// claim-get ticket, build and sign the callback payload, seal it with the
/// negotiated AEAD suite, and return the callback URL and the sealed token.
#[allow(clippy::too_many_arguments)]
fn finalize_local_rp_login(
    pool: &DbPool,
    nonces: &nonce_store::NonceStore,
    user: &User,
    browser_session_digest: &str,
    request: &LocalRpLoginRequest,
    descriptor: &LocalRpDescriptor,
    suite: AeadSuite,
    req: &ClaimRequest,
    authorized_claims: &[String],
    approval: LocalApproval,
) -> Result<super::browser_post::RpCallback, ServiceError> {
    let internal = |_| refused(500, reason::INTERNAL);
    if !request
        .required_claims
        .iter()
        .all(|rc| authorized_claims.iter().any(|a| a == rc))
    {
        return Err(refused(400, reason::REQUIRED_CLAIM_MISSING));
    }
    // The session may have ended while the claim values were stored.
    if !crate::services::browser_session::valid_digest_for_user(
        pool,
        browser_session_digest,
        &user.id,
    )
    .unwrap_or(false)
    {
        return Err(refused(403, reason::SESSION_ENDED));
    }
    if let Some(denial) = crate::services::app_access::denial_for(pool, &user.id, None)? {
        return Err(crate::services::app_access::denial_error(&denial));
    }
    // The saved approval can be revoked or replaced after the silent check.
    // Check it before the nonce burns; the guarded write below is the real
    // guard.
    let requested = super::requested_types(req);
    let key = local_key(&user.id, &descriptor.fingerprint);
    if let LocalApproval::Renew { grant_id, read } = &approval {
        super::approval_renewal::check(
            pool,
            key,
            grant_id,
            local_renewal(authorized_claims, &requested, read),
            authorized_claims,
        )
        .map_err(renewal_refusal)?;
    }

    // Single-use: burn the nonce now, at ticket issuance, so an abandoned
    // consent screen does not consume the request early. Scoped to the
    // descriptor's fingerprint so two unrelated local RPs that choose
    // colliding nonce bytes cannot burn each other's sign-in.
    let nonce_key = format!(
        "local-rp:{}:{}",
        descriptor.fingerprint,
        Base64UrlUnpadded::encode_string(&request.nonce)
    );
    if !nonces.record(&nonce_key) {
        return Err(refused(400, reason::REPLAYED));
    }

    if let LocalApproval::Renew { grant_id, read } = &approval {
        super::approval_renewal::renew(
            pool,
            key,
            grant_id,
            local_renewal(authorized_claims, &requested, read),
            authorized_claims,
        )
        .map_err(renewal_refusal)?;
    } else if !requested.is_empty() {
        // Both times are signed, so whole seconds.
        let issued_at = liblinkkeys::timestamp::now_whole_seconds();
        let expires_at = issued_at + time::Duration::seconds(super::consent_ttl_seconds());
        let grant_id = uuid::Uuid::now_v7().to_string();
        let grant_bytes = super::approval_renewal::sign_grant(
            pool,
            key,
            &grant_id,
            authorized_claims,
            issued_at,
            expires_at,
        )
        .map_err(renewal_refusal)?;
        pool.upsert_consent_grant(
            &grant_id,
            &user.id,
            &get_domain_name(),
            &descriptor.fingerprint,
            None,
            authorized_claims,
            &requested,
            &grant_bytes,
            None,
            issued_at,
            expires_at,
        )
        .map_err(internal)?;
    }

    // The claim-get ticket: 32 random bytes, opaque; only the SHA-256 hex is
    // stored (Wire Precision: "Claim ticket bytes").
    let mut raw_ticket = [0u8; 32];
    rand::thread_rng().fill(&mut raw_ticket);
    let ticket_hash = liblinkkeys::crypto::fingerprint(&raw_ticket);
    let ticket_expires_at = liblinkkeys::timestamp::now_whole_milliseconds()
        + time::Duration::seconds(LOCAL_RP_TICKET_TTL_SECONDS);
    crate::services::local_rp::issue_ticket(
        pool,
        &ticket_hash,
        &descriptor.fingerprint,
        &user.id,
        &get_domain_name(),
        authorized_claims,
        ticket_expires_at,
    )
    .map_err(|_| refused(500, reason::INTERNAL))?;

    let now = liblinkkeys::timestamp::now_whole_milliseconds();
    let issued_at = now;
    let expires_at = now + time::Duration::seconds(LOCAL_RP_CALLBACK_TTL_SECONDS);
    let payload = liblinkkeys::local_rp::build_local_rp_callback_payload(
        &user.id,
        &get_domain_name(),
        raw_ticket.to_vec(),
        &descriptor.fingerprint,
        &request.callback_url,
        request.nonce.clone(),
        request.state.clone(),
        issued_at,
        expires_at,
    );

    let domain_keys = pool.list_active_domain_keys().map_err(internal)?;
    let dk = super::pick_active_signing_key(&domain_keys).ok_or(refused(500, reason::INTERNAL))?;
    let passphrase =
        std::env::var("DOMAIN_KEY_PASSPHRASE").map_err(|_| refused(500, reason::INTERNAL))?;
    let sk_bytes =
        liblinkkeys::crypto::decrypt_private_key(&dk.private_key_encrypted, passphrase.as_bytes())
            .map_err(|_| refused(500, reason::INTERNAL))?;
    let algorithm = crate::conversions::stored_signing_algorithm(&dk.algorithm)
        .ok_or(refused(500, reason::INTERNAL))?;
    let signed_payload = liblinkkeys::local_rp::sign_local_rp_callback_payload(
        &payload, &dk.id, algorithm, &sk_bytes,
    )
    .map_err(|_| refused(500, reason::INTERNAL))?;

    let encrypted = liblinkkeys::local_rp::seal_local_rp_callback(
        &signed_payload,
        &suite,
        &descriptor.encryption_algorithm,
        &descriptor.encryption_public_key,
        &descriptor.fingerprint,
        request.nonce.clone(),
        request.state.clone(),
        issued_at,
        expires_at,
    )
    .map_err(|_| refused(500, reason::INTERNAL))?;
    let encoded = liblinkkeys::encoding::local_rp_encrypted_callback_to_url_param(&encrypted)
        .map_err(|_| refused(500, reason::INTERNAL))?;

    Ok(super::browser_post::RpCallback {
        callback_url: request.callback_url.clone(),
        encrypted_token: encoded,
    })
}

// ---------------------------------------------------------------------
// Entry route
// ---------------------------------------------------------------------

/// Check a local app's entry request. `Err` is the reason code for the
/// app's error page. Never trusts the request's (unverified) callback URL.
fn local_rp_entry(
    pool: &DbPool,
    signed_request: Option<&str>,
    username: Option<&str>,
) -> Result<AppEntry, &'static str> {
    let sr = signed_request.ok_or(reason::MALFORMED)?;
    let (request, descriptor, _) =
        validate_signed_local_rp_request(sr, liblinkkeys::timestamp::now_whole_milliseconds())?;
    precheck_local_rp_gate(pool, &descriptor.fingerprint)?;
    match crate::services::auth::resolve_assurance_requirement(
        request.authentication_requirements.as_ref(),
        1,
    ) {
        Ok(requirement) if crate::services::auth::provider_can_satisfy(requirement) => {}
        _ => return Err(reason::ASSURANCE),
    }
    Ok(AppEntry::new("/app/local-rp", username, sr))
}

fn entry_error(reason: &str) -> Redirect {
    Redirect::found(format!("/app/error?reason={reason}"))
}

/// The local app's entry link. Verifies the request and the pre-sign-in
/// gate, then hands the request to the browser app in the URL fragment (never
/// sent to the server again by the browser) or sends the browser to the
/// app's error page with a reason code. Never redirects to the request's
/// (unverified) callback URL.
#[rocket::get("/auth/local-rp?<signed_request>&<username>")]
pub(super) fn auth_local_rp_get(
    pool: &State<DbPool>,
    signed_request: Option<&str>,
    username: Option<&str>,
) -> Redirect {
    match local_rp_entry(pool, signed_request, username) {
        Ok(entry) => entry.fragment_redirect(),
        Err(r) => entry_error(r),
    }
}

#[derive(rocket::FromForm)]
pub(super) struct LocalRpEntryForm {
    signed_request: Option<String>,
    username: Option<String>,
}

/// The POST form of the entry link: the same fields in a form body. The
/// signed request goes to the browser app in the page, never in a URL.
#[rocket::post("/auth/local-rp", data = "<form>")]
pub(super) async fn auth_local_rp_post(
    pool: &State<DbPool>,
    ui: &State<crate::services::ui::LoadedUiConfiguration>,
    form: rocket::form::Form<LocalRpEntryForm>,
) -> Result<Result<HandoffPage, Redirect>, rocket::http::Status> {
    match local_rp_entry(
        pool,
        form.signed_request.as_deref(),
        form.username.as_deref(),
    ) {
        Ok(entry) => entry.handoff_page(ui).await.map(Ok),
        Err(r) => Ok(Err(entry_error(r))),
    }
}
