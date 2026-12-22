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
//! - The renewal period rule (`DEVICE_APPROVAL_RENEWAL_SECONDS`,
//!   [`crate::services::device::device_sign_in_standing`]): when no person
//!   signed in to the home domain for the account in the period, the device
//!   sign-in is refused with `sign_in_required`. Inside the period the saved
//!   approval gets a new expiry in place: the same id and the same approved
//!   claims. A device key alone cannot keep access without end. An
//!   application account cannot use devices at all
//!   (`account_can_use_devices`).
//! - A refusal that the user can correct in a browser is a typed
//!   `DeviceAuthorizeRefusal`, so a client does not read message text.
//!
//! Order of checks: device proof (in the dispatcher), signed request, device
//! and account again, app access policies, factor count
//! (`more_factors_required`), renewal period (`sign_in_required`), saved
//! approval (`consent_required`), then finalize. When the approval is revoked
//! or expires while finalize runs, the answer is also `consent_required`. A
//! device that is revoked or not enrolled stops at the first or third step
//! and never gets a typed refusal.
//!
//! Finalize reads the device again after the key fetch of the application,
//! so a device revoked during the fetch gets no assertion.
//!
//! The rest is the same code as the browser path: the signed request check,
//! the app access policies, and `finalize_login` (nonce burn, assertion,
//! and encryption for the application).

use liblinkkeys::generated::services::ServiceError;
use liblinkkeys::generated::types::{
    DeviceAuthorizeRefusal, DeviceAuthorizeRefusalCode, DeviceAuthorizeResponse,
};

use super::{
    domain_policy_for, finalize_login, nonce_store, requested_types, silent_authorization,
    validate_signed_request, FinalizeError, LoginFinalization, RenewedClaims, SavedApprovalUse,
};
use crate::db::DbPool;
use crate::net::Net;
use crate::services::auth::{
    evidence_satisfies, resolve_assurance_requirement, AuthenticationEvidence, METHOD_TYPE_DEVICE,
};
use crate::services::device::{sign_in_standing, DeviceAuth, DeviceSignInStanding};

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

/// The refusal when the account has no saved approval that covers the
/// request, at the start of the sign-in or at its end.
fn consent_required() -> DeviceAuthorizeRefusal {
    refusal(
        DeviceAuthorizeRefusalCode::ConsentRequired,
        "This account has no saved approval that covers this request. Sign in to this \
         application one time in a browser, then try the device again.",
    )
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

    // The renewal period rule. After the device and account checks, so a
    // revoked or unknown device learns nothing from this code. Before the
    // saved approval lookup, so a refused device learns nothing about the
    // approvals of the account.
    let standing = sign_in_standing(
        pool,
        &fresh_user,
        liblinkkeys::timestamp::now_whole_milliseconds(),
    )?;
    if standing == DeviceSignInStanding::SignInRequired {
        let home = crate::conversions::get_domain_name();
        return Ok(Err(refusal(
            DeviceAuthorizeRefusalCode::SignInRequired,
            format!(
                "No person signed in to {home} for this account in the renewal period. A \
                 device alone does not keep access. Sign in to {home} in a browser, then try \
                 the device again."
            ),
        )));
    }

    let policy = domain_policy_for(pool, &request.relying_party)
        .map_err(|_| error(500, "Could not load the release policy"))?;
    let Some(silent) = silent_authorization(pool, &policy, &fresh_user.id, &request) else {
        return Ok(Err(consent_required()));
    };
    let requested = request
        .requested_claims
        .as_ref()
        .map(requested_types)
        .unwrap_or_default();
    // A device sign-in never changes the claims of the approval. Finalize
    // renews or checks only the approval that the claims came from.
    let approval = if standing == DeviceSignInStanding::Renew {
        SavedApprovalUse::Renew {
            grant_id: silent.grant_id,
            claims: RenewedClaims::KeepStored,
        }
    } else {
        SavedApprovalUse::UseOnly {
            grant_id: silent.grant_id,
        }
    };

    let finalized = finalize_login(LoginFinalization {
        pool,
        net,
        nonces,
        user: &fresh_user,
        browser_session_digest: None,
        device: Some(auth),
        api_actor_id: None,
        api_credential_id: None,
        request: &request,
        authorized_claims: silent.claims,
        requested,
        approval,
    })
    .await;
    // A device client gets the callback over TCP, not in a browser URL, so
    // the token stays in the query of `redirect_url`.
    let redirect_url = match finalized {
        Ok(callback) => callback.query_url(),
        // The approval was revoked, expired or replaced while the sign-in
        // ran. The user corrects this in a browser, so it is the typed
        // refusal, the same as when no approval was there at the start.
        Err(FinalizeError::SavedApprovalLost) => {
            return Ok(Err(consent_required()));
        }
        // The device was revoked while the sign-in ran: the same answer as
        // a device that is not enrolled, never a typed refusal.
        Err(FinalizeError::DeviceLost(e)) => return Err(e),
        Err(e) => {
            return Err(error(
                e.http_status().code as i32,
                e.user_message(&request.relying_party),
            ))
        }
    };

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
