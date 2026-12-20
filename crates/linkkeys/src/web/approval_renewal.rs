//! The renewal of a saved approval by a sign-in that uses it, for every path
//! (domain relying parties, devices, local applications).
//!
//! A sign-in that uses a saved approval pins the id of the approval that its
//! claims came from. It renews or checks only that approval, and fails when
//! that approval is gone. There are two renewals:
//!
//! - `KeepStored` writes only the signed grant and the times, as a
//!   compare-and-swap on the signed grant it read. It never writes the
//!   claim lists or the offered terms. When the write misses, it reads the
//!   approval once: if the approval is still active and still lists every
//!   claim this sign-in releases, another renewal extended it, and that is
//!   a success with no write.
//! - `FromRequest` writes the claim lists of the request, its offered terms,
//!   and the signature, guarded by id, account, not revoked and not expired.
//!   The last request wins.
//!
//! Either way, the approval lists every claim the sign-in releases when the
//! renewal step ends.

use crate::db::models::ConsentGrantRow;
use crate::db::DbPool;
use liblinkkeys::generated::types::ApplicationRef;

/// The refusal when a silent sign-in finds no saved approval that covers
/// its request.
pub(crate) const NO_LONGER_COVERS: &str = "The saved approval no longer covers this request";

/// The saved approval of `user_id` for `audience` and `application`.
#[derive(Debug, Clone, Copy)]
pub struct ApprovalKey<'a> {
    pub user_id: &'a str,
    pub audience: &'a str,
    pub application: Option<&'a ApplicationRef>,
}

/// Why a renewal failed. The causes name the step, never a key or a
/// claim value.
#[derive(Debug, PartialEq, Eq)]
pub enum RenewalError {
    /// The pinned approval is revoked, expired, replaced, or no longer
    /// lists a claim this sign-in releases.
    Lost,
    Storage(String),
    Signing(String),
}

/// The claim lists a renewal writes.
#[derive(Debug, Clone, Copy)]
pub enum Renewal<'a> {
    /// Keep the stored lists and offered terms. Write only the signature
    /// and the times.
    KeepStored,
    /// Write these lists and offered terms.
    FromRequest {
        authorized: &'a [String],
        requested: &'a [String],
        offered: Option<&'a [u8]>,
    },
}

impl Renewal<'_> {
    /// The claims that the stored approval must list before the write.
    /// A `FromRequest` renewal writes its own lists, so none.
    fn must_cover<'r>(&self, released: &'r [String]) -> &'r [String] {
        match self {
            Renewal::KeepStored => released,
            Renewal::FromRequest { .. } => &[],
        }
    }
}

fn covers(row: &ConsentGrantRow, released: &[String]) -> bool {
    released.iter().all(|claim| row.claim_types.contains(claim))
}

/// Sign a consent grant over `claim_types` and `grant_id`, and encode it
/// as CBOR(SignedConsentGrant).
pub(crate) fn sign_grant(
    pool: &DbPool,
    key: ApprovalKey<'_>,
    grant_id: &str,
    claim_types: &[String],
    issued_at: time::OffsetDateTime,
    expires_at: time::OffsetDateTime,
) -> Result<Vec<u8>, RenewalError> {
    let signed = super::sign_consent_grant_for_user(
        pool,
        grant_id,
        key.user_id,
        key.audience,
        key.application,
        claim_types,
        issued_at,
        expires_at,
    )
    .map_err(|status| RenewalError::Signing(format!("consent grant signing ({status})")))?;
    liblinkkeys::generated::encode_signed_consent_grant(&signed)
        .map_err(|e| RenewalError::Signing(format!("encoding consent grant: {e}")))
}

/// The approval `grant_id`, when it is still the active approval for
/// `key` and lists every claim in `must_cover`. Else `Lost`.
pub(crate) fn pinned(
    pool: &DbPool,
    key: ApprovalKey<'_>,
    grant_id: &str,
    must_cover: &[String],
) -> Result<ConsentGrantRow, RenewalError> {
    pool.find_active_consent_grant(key.user_id, key.audience, key.application)
        .map_err(|e| RenewalError::Storage(format!("consent grant read: {e}")))?
        .filter(|row| row.id == grant_id && covers(row, must_cover))
        .ok_or(RenewalError::Lost)
}

/// The check before the nonce burns: the pinned approval is active and,
/// for `KeepStored`, lists every claim in `released`.
pub(crate) fn check(
    pool: &DbPool,
    key: ApprovalKey<'_>,
    grant_id: &str,
    renewal: Renewal<'_>,
    released: &[String],
) -> Result<(), RenewalError> {
    pinned(pool, key, grant_id, renewal.must_cover(released)).map(|_| ())
}

/// Renew the pinned approval `grant_id` in place. `released`: the claims
/// the sign-in releases.
pub fn renew(
    pool: &DbPool,
    key: ApprovalKey<'_>,
    grant_id: &str,
    renewal: Renewal<'_>,
    released: &[String],
) -> Result<(), RenewalError> {
    let current = pinned(pool, key, grant_id, renewal.must_cover(released))?;
    renew_read(pool, key, &current, renewal, released)
}

/// [`renew`] with the approval row already read: `current`, the pinned
/// approval as the caller read it.
pub fn renew_read(
    pool: &DbPool,
    key: ApprovalKey<'_>,
    current: &ConsentGrantRow,
    renewal: Renewal<'_>,
    released: &[String],
) -> Result<(), RenewalError> {
    // Both times are signed, so whole seconds.
    let issued_at = liblinkkeys::timestamp::now_whole_seconds();
    let expires_at = issued_at + time::Duration::seconds(super::consent_ttl_seconds());
    match renewal {
        Renewal::KeepStored => {
            if !covers(current, released) {
                return Err(RenewalError::Lost);
            }
            let grant_bytes = sign_grant(
                pool,
                key,
                &current.id,
                &current.claim_types,
                issued_at,
                expires_at,
            )?;
            let written = pool
                .renew_consent_grant_signature(
                    &current.id,
                    key.user_id,
                    &grant_bytes,
                    issued_at,
                    expires_at,
                    &current.signed_grant,
                )
                .map_err(|e| RenewalError::Storage(format!("consent grant renewal: {e}")))?;
            if written {
                return Ok(());
            }
            // A miss: another renewal of this approval, a revocation or
            // an expiry came first. Another renewal already extended it;
            // it must still list every released claim.
            pinned(pool, key, &current.id, released).map(|_| ())
        }
        Renewal::FromRequest {
            authorized,
            requested,
            offered,
        } => {
            let grant_bytes =
                sign_grant(pool, key, &current.id, authorized, issued_at, expires_at)?;
            let written = pool
                .renew_consent_grant(
                    &current.id,
                    key.user_id,
                    authorized,
                    requested,
                    &grant_bytes,
                    offered,
                    issued_at,
                    expires_at,
                )
                .map_err(|e| RenewalError::Storage(format!("consent grant renewal: {e}")))?;
            if written {
                Ok(())
            } else {
                Err(RenewalError::Lost)
            }
        }
    }
}
