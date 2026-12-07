//! `Device/authorize`: sign in at an application with no browser.
//!
//! This is the browser completion (`complete_browser_authorization`) with
//! three changes:
//!
//! - The identity comes from a checked device proof
//!   ([`crate::services::device::DeviceAuth`]), not a browser session.
//! - The evidence is one factor, `device`. A request for more factors is
//!   refused.
//! - There is no consent step. The account must have a saved approval for
//!   the application (`silent_authorization`), also when the request asks
//!   for no claims: the first sign-in to an application is always a browser
//!   sign-in, where the user says yes. Only that approval plus the release
//!   policy of the domain can release claims. This path never stores claim
//!   values and never adds a claim to an approval.
//! - The saved approval gets a new expiry only when the account did an
//!   interactive (browser) authentication in the renewal period
//!   (`DEVICE_APPROVAL_RENEWAL_SECONDS`). A device key alone cannot keep an
//!   approval alive without end.
//! - A refusal that the user can correct in a browser is a typed
//!   `DeviceAuthorizeRefusal`, so a client does not read message text.
//!
//! The rest is the same code as the browser path: the signed request check,
//! the app access policies, and `finalize_login_url` (nonce burn, assertion,
//! and encryption for the application).

use liblinkkeys::generated::services::ServiceError;
use liblinkkeys::generated::types::{
    DeviceAuthorizeRefusal, DeviceAuthorizeRefusalCode, DeviceAuthorizeResponse,
};

use super::{
    domain_policy_for, finalize_login_url, nonce_store, requested_types, silent_authorization,
    validate_signed_request, LoginFinalization,
};
use crate::db::DbPool;
use crate::net::Net;
use crate::services::auth::{
    evidence_satisfies, resolve_assurance_requirement, AuthenticationEvidence, METHOD_TYPE_DEVICE,
};
use crate::services::device::DeviceAuth;

fn error(code: i32, message: impl Into<String>) -> ServiceError {
    ServiceError {
        code,
        message: message.into(),
    }
}

fn refusal(code: DeviceAuthorizeRefusalCode, message: impl Into<String>) -> DeviceAuthorizeRefusal {
    DeviceAuthorizeRefusal {
        code,
        message: message.into(),
    }
}

/// True when a device sign-in at `now` can give the saved approval a new
/// expiry: the account did an interactive authentication not more than the
/// renewal period before `now`. A lookup failure answers `false`; the
/// sign-in still works, and the approval keeps its expiry.
fn in_renewal_period(pool: &DbPool, user_id: &str, now: time::OffsetDateTime) -> bool {
    let seconds = crate::services::device::config().approval_renewal_seconds;
    if seconds <= 0 {
        return false;
    }
    let period = time::Duration::seconds(seconds);
    pool.find_user_authentication_activity(user_id)
        .ok()
        .flatten()
        .and_then(|activity| activity.last_interactive_authenticated_at)
        .is_some_and(|last| now - last <= period)
}

/// Finish a sign-in at the application of `signed_request` for the account of
/// `auth`, and return the callback URL with the encrypted assertion. The
/// inner `Err` is a refusal that the user can correct in a browser.
///
/// `signed_request` is the URL-param form of the `SignedAuthRequest`, the
/// value a browser carries to `/auth/authorize`. The device proof in `auth`
/// was checked against the UTF-8 bytes of this same value.
pub(crate) async fn authorize(
    pool: &DbPool,
    net: &Net,
    nonces: &nonce_store::NonceStore,
    auth: &DeviceAuth,
    signed_request: &str,
) -> Result<Result<DeviceAuthorizeResponse, DeviceAuthorizeRefusal>, ServiceError> {
    let request = validate_signed_request(pool, net, signed_request)
        .await
        .map_err(|e| error(400, e.user_message()))?;

    // The signed request check can wait on the network of the application.
    // Read the device and the account again before any further step.
    let fresh_user = crate::services::device::still_valid(pool, auth)?;

    // Before anything else. Finalize checks again before it signs.
    if let Some(denial) =
        crate::services::app_access::denial_for(pool, &fresh_user.id, Some(&request.relying_party))?
    {
        return Err(crate::services::app_access::denial_error(&denial));
    }

    let requirement =
        resolve_assurance_requirement(request.authentication_requirements.as_ref(), 1)
            .map_err(|_| error(400, "The authentication assurance request is invalid"))?;
    let evidence = AuthenticationEvidence {
        method_types: [METHOD_TYPE_DEVICE.to_string()].into_iter().collect(),
        authenticated_at: auth.authenticated_at(),
    };
    if !evidence_satisfies(&evidence, requirement) {
        return Ok(Err(refusal(
            DeviceAuthorizeRefusalCode::MoreFactorsRequired,
            format!(
                "This application asks for {} sign-in factors. A device sign-in is one factor. \
                 Sign in to this application in a browser.",
                requirement.minimum_factor_count
            ),
        )));
    }

    let policy = domain_policy_for(pool, &request.relying_party)
        .map_err(|_| error(500, "Could not load the release policy"))?;
    let Some(authorized) = silent_authorization(pool, &policy, &fresh_user.id, &request) else {
        return Ok(Err(refusal(
            DeviceAuthorizeRefusalCode::ConsentRequired,
            "This account has no saved approval that covers this request. Sign in to this \
             application one time in a browser, then try the device again.",
        )));
    };
    let requested = request
        .requested_claims
        .as_ref()
        .map(requested_types)
        .unwrap_or_default();
    let renew_saved_approval = in_renewal_period(
        pool,
        &fresh_user.id,
        liblinkkeys::timestamp::now_whole_milliseconds(),
    );

    let redirect_url = finalize_login_url(LoginFinalization {
        pool,
        net,
        nonces,
        user: &fresh_user,
        browser_session_digest: None,
        api_actor_id: None,
        api_credential_id: None,
        request: &request,
        authorized_claims: authorized,
        requested,
        renew_saved_approval,
    })
    .await
    .map_err(|e| {
        error(
            e.http_status().code as i32,
            e.user_message(&request.relying_party),
        )
    })?;

    // A device sign-in is a successful authentication of the account, the
    // same as a browser sign-in. The activity record keeps `device` as its
    // method, and a device sign-in does not change the last interactive
    // sign-in time. `last_used_at` of the enrollment shows which device.
    if let Err(e) = pool.record_user_authentication(
        &fresh_user.id,
        auth.authenticated_at(),
        &[METHOD_TYPE_DEVICE],
    ) {
        log::warn!("device sign-in: could not record the authentication activity: {e}");
    }
    log::info!(
        "device sign-in: account {} device {} at {}",
        fresh_user.id,
        auth.device_key_id(),
        request.relying_party
    );

    Ok(Ok(DeviceAuthorizeResponse { redirect_url }))
}
