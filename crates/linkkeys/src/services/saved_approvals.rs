//! Saved approvals: list and revoke the consent grants of an account.
//!
//! A saved approval is a consent grant (`consent_grants`): the standing "yes"
//! of an account for one relying party (audience), and for one application of
//! it when the grant names one. A silent sign-in (a browser sign-in without a
//! consent page, and every device sign-in) needs one, except a local
//! application request that admin policy alone covers.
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
//!
//! Each revoke that changes an approval writes one audit record
//! ([`AUDIT_SAVED_APPROVAL_REVOKED`]), for every path: the account, an
//! administrator, and the local command. A repeat revoke of an approval that
//! is already revoked writes no record.

use liblinkkeys::generated::services::ServiceError;
use liblinkkeys::generated::types::{
    ApplicationRef, ListSavedApprovalsResponse, ListUserSavedApprovalsRequest,
    RevokeSavedApprovalResponse, RevokeUserSavedApprovalRequest, SavedApproval,
};
use time::OffsetDateTime;

use crate::db::consent_grants::GrantRevoke;
use crate::db::models::{ConsentGrantRow, User};
use crate::db::DbPool;
use crate::services::errors::error;

/// The area name in the log line of an internal error.
const AREA: &str = "saved approvals";

fn internal(context: &str, cause: impl std::fmt::Display) -> ServiceError {
    crate::services::errors::internal(AREA, context, cause)
}

fn require_user(pool: &DbPool, user_id: &str) -> Result<(), ServiceError> {
    crate::services::errors::require_user(pool, user_id, AREA)
}

/// Longest `approval_id` accepted, in bytes. A real id is a 36-byte UUID.
const MAX_APPROVAL_ID_BYTES: usize = 256;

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

/// Who revokes a saved approval.
#[derive(Debug, Clone, Copy)]
pub enum RevokeActor<'a> {
    /// The account itself (`Account/revoke-saved-approval`), or an
    /// administrator (`Admin/revoke-user-saved-approval`): the id of the
    /// calling account.
    Account(&'a str),
    /// `linkkeys user revoke-approval-local` on the server.
    LocalCli,
}

/// Audit event of a saved-approval revoke, for every path.
pub const AUDIT_SAVED_APPROVAL_REVOKED: &str = "saved_approval.revoked";

/// Write the audit record of a revoke. Ids only. The subject is the account
/// of the approval. The detail is `approval_id=<id> audience=<relying party>
/// application_id=<id or ->`. The audience and application come from the
/// revoke transaction, so a later replacement of the row cannot blank them.
///
/// Best effort, like the other audit records: a failed write is logged and
/// does not undo the revoke.
fn audit_revoke(
    pool: &DbPool,
    actor: RevokeActor<'_>,
    user_id: &str,
    approval_id: &str,
    revoke: &GrantRevoke,
) {
    let actor = match actor {
        RevokeActor::Account(id) => id,
        RevokeActor::LocalCli => "local-cli",
    };
    let detail = format!(
        "approval_id={approval_id} audience={} application_id={}",
        revoke.audience,
        revoke.application_id.as_deref().unwrap_or("-")
    );
    if let Err(e) = pool.write_audit(
        AUDIT_SAVED_APPROVAL_REVOKED,
        Some(user_id),
        Some(actor),
        Some(&detail),
    ) {
        log::warn!("{AREA}: could not write the audit record of a revoke: {e}");
    }
}

/// Idempotent: a second call returns the first `revoked_at`. Only the call
/// that sets `revoked_at` writes the audit record.
fn revoke(
    pool: &DbPool,
    actor: RevokeActor<'_>,
    user_id: &str,
    approval_id: &str,
    now: OffsetDateTime,
) -> Result<RevokeSavedApprovalResponse, ServiceError> {
    if approval_id.is_empty() || approval_id.len() > MAX_APPROVAL_ID_BYTES {
        return Err(error(400, "approval_id is not valid"));
    }
    let revoke = pool
        .revoke_consent_grant_for_user(user_id, approval_id, now)
        .map_err(|e| internal("revoking the saved approval", e))?
        .ok_or_else(|| error(404, "No such saved approval for this account."))?;
    if revoke.revoked_now {
        audit_revoke(pool, actor, user_id, approval_id, &revoke);
    }
    Ok(RevokeSavedApprovalResponse {
        revoked_at: revoke.revoked_at,
    })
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
    revoke(
        pool,
        RevokeActor::Account(&user.id),
        &user.id,
        approval_id,
        now,
    )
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
/// `admin` is the calling administrator.
pub fn admin_revoke_user_saved_approval(
    pool: &DbPool,
    admin: &User,
    request: RevokeUserSavedApprovalRequest,
    now: OffsetDateTime,
) -> Result<RevokeSavedApprovalResponse, ServiceError> {
    require_user(pool, &request.user_id)?;
    revoke(
        pool,
        RevokeActor::Account(&admin.id),
        &request.user_id,
        &request.approval_id,
        now,
    )
}

/// `linkkeys user revoke-approval-local`: the same revoke as
/// `Admin/revoke-user-saved-approval`, by the local command.
pub fn local_revoke_user_saved_approval(
    pool: &DbPool,
    request: RevokeUserSavedApprovalRequest,
    now: OffsetDateTime,
) -> Result<RevokeSavedApprovalResponse, ServiceError> {
    require_user(pool, &request.user_id)?;
    revoke(
        pool,
        RevokeActor::LocalCli,
        &request.user_id,
        &request.approval_id,
        now,
    )
}
