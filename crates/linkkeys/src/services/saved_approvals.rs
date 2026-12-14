//! Saved approvals: list and revoke the consent grants of an account.
//!
//! A saved approval is a consent grant (`consent_grants`): the standing "yes"
//! of an account for one relying party (audience), and for one application of
//! it when the grant names one. A browser sign-in without a consent page and
//! every device sign-in need one.
//!
//! The account owner and an administrator can list and revoke them. A revoke
//! sets `revoked_at` on the grant and does nothing more: the next sign-in to
//! that application (browser or device) asks the person again, sessions that
//! the application already has stay, and devices stay enrolled. The next
//! consent replaces the revoked row (`DbPool::upsert_consent_grant`).
//!
//! The list holds only grants that are not revoked and not expired. A revoke
//! is idempotent, like a device revoke: a second revoke of the same grant
//! returns the first `revoked_at`. A revoke of an expired grant that has no
//! revocation time sets one. An id of a grant of another account gets the
//! same "not found" answer as an id that does not exist.

use liblinkkeys::generated::services::ServiceError;
use liblinkkeys::generated::types::{
    ApplicationRef, ListSavedApprovalsResponse, ListUserSavedApprovalsRequest,
    RevokeSavedApprovalResponse, RevokeUserSavedApprovalRequest, SavedApproval,
};
use time::OffsetDateTime;

use crate::db::models::{ConsentGrantRow, User};
use crate::db::DbPool;

/// Longest `approval_id` accepted, in bytes. A real id is a 36-byte UUID.
const MAX_APPROVAL_ID_BYTES: usize = 256;

fn error(code: i32, message: impl Into<String>) -> ServiceError {
    ServiceError {
        code,
        message: message.into(),
    }
}

/// Log the cause, answer with a flat message.
fn internal(context: &str, cause: impl std::fmt::Display) -> ServiceError {
    log::error!("saved approvals: {context}: {cause}");
    error(500, "internal error")
}

fn summary(row: &ConsentGrantRow) -> SavedApproval {
    // The application of a grant is a principal of the audience domain, so
    // its domain is the audience.
    let application = match (&row.app_subject_user_id, &row.app_application_id) {
        (Some(subject_user_id), Some(application_id)) => Some(ApplicationRef {
            subject_user_id: subject_user_id.clone(),
            subject_domain: row.audience.clone(),
            application_id: application_id.clone(),
        }),
        _ => None,
    };
    SavedApproval {
        approval_id: row.id.clone(),
        audience: row.audience.clone(),
        application,
        claim_types: row.claim_types.clone(),
        issued_at: row.issued_at,
        expires_at: row.expires_at,
    }
}

fn list_for(
    pool: &DbPool,
    user_id: &str,
    now: OffsetDateTime,
) -> Result<ListSavedApprovalsResponse, ServiceError> {
    let rows = pool
        .list_active_consent_grants_for_user(user_id, now)
        .map_err(|e| internal("listing saved approvals", e))?;
    Ok(ListSavedApprovalsResponse {
        approvals: rows.iter().map(summary).collect(),
    })
}

/// Idempotent: a second call returns the first `revoked_at`.
fn revoke(
    pool: &DbPool,
    user_id: &str,
    approval_id: &str,
    now: OffsetDateTime,
) -> Result<RevokeSavedApprovalResponse, ServiceError> {
    if approval_id.is_empty() || approval_id.len() > MAX_APPROVAL_ID_BYTES {
        return Err(error(400, "approval_id is not valid"));
    }
    let revoked_at = pool
        .revoke_consent_grant_for_user(user_id, approval_id, now)
        .map_err(|e| internal("revoking the saved approval", e))?
        .ok_or_else(|| error(404, "No such saved approval for this account."))?;
    Ok(RevokeSavedApprovalResponse { revoked_at })
}

/// `Account/list-saved-approvals`: the saved approvals of the caller.
pub fn list_saved_approvals(
    pool: &DbPool,
    user: &User,
    now: OffsetDateTime,
) -> Result<ListSavedApprovalsResponse, ServiceError> {
    list_for(pool, &user.id, now)
}

/// `Account/revoke-saved-approval`: only a saved approval of the caller.
pub fn revoke_saved_approval(
    pool: &DbPool,
    user: &User,
    approval_id: &str,
    now: OffsetDateTime,
) -> Result<RevokeSavedApprovalResponse, ServiceError> {
    revoke(pool, &user.id, approval_id, now)
}

fn require_user(pool: &DbPool, user_id: &str) -> Result<(), ServiceError> {
    match pool.find_user_by_id(user_id) {
        Ok(_) => Ok(()),
        Err(diesel::result::Error::NotFound) => Err(error(404, "No such user.")),
        Err(e) => Err(internal("reading the account", e)),
    }
}

/// `Admin/list-user-saved-approvals`. The dispatcher checks the permission.
pub fn admin_list_user_saved_approvals(
    pool: &DbPool,
    request: ListUserSavedApprovalsRequest,
    now: OffsetDateTime,
) -> Result<ListSavedApprovalsResponse, ServiceError> {
    require_user(pool, &request.user_id)?;
    list_for(pool, &request.user_id, now)
}

/// `Admin/revoke-user-saved-approval`. The dispatcher checks the permission.
pub fn admin_revoke_user_saved_approval(
    pool: &DbPool,
    request: RevokeUserSavedApprovalRequest,
    now: OffsetDateTime,
) -> Result<RevokeSavedApprovalResponse, ServiceError> {
    require_user(pool, &request.user_id)?;
    revoke(pool, &request.user_id, &request.approval_id, now)
}
