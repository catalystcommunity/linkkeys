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
//!   approval again. The approval must still be active and list every claim
//!   this sign-in releases, else the renewal fails. When its expiry is
//!   already at least the new expiry (less [`EXPIRY_TOLERANCE_SECONDS`]),
//!   another renewal extended it, and that is a success with no write. When
//!   its expiry is earlier (for example the startup re-sign wrote a new
//!   signature and kept the old expiry), the renewal tries the
//!   compare-and-swap again against the bytes it just read.
//! - `FromRequest` writes the claim lists of the request, its offered terms,
//!   and the signature, as a compare-and-swap on the signed grant that the
//!   sign-in read. So it never undoes a change that another sign-in made
//!   after that read (for example a narrowing of the lists). When the write
//!   misses, it reads the approval again. The approval must still be
//!   active, and it must not be narrowed: a claim that was in a list the
//!   sign-in read, and that the request writes to that list again, must
//!   still be in that list. Then the renewal tries the compare-and-swap
//!   again against the bytes it just read. Else the renewal fails. A claim
//!   that admin policy adds (it was not in the list that the sign-in read)
//!   does not have to be in the stored list.
//!
//! Either way, a renewal makes at most [`MAX_RENEWAL_ATTEMPTS`] writes, and
//! the approval lists every claim the sign-in releases when the renewal step
//! ends.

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

/// The saved approval as a sign-in read it, when it chose the claims to
/// release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadApproval {
    /// The stored signed grant. A `FromRequest` write is a compare-and-swap
    /// on these bytes.
    pub signed_grant: Vec<u8>,
    /// The approved claims.
    pub claim_types: Vec<String>,
    /// The requested claims.
    pub requested_types: Vec<String>,
}

impl ReadApproval {
    pub fn of(row: &ConsentGrantRow) -> Self {
        ReadApproval {
            signed_grant: row.signed_grant.clone(),
            claim_types: row.claim_types.clone(),
            requested_types: row.requested_types.clone(),
        }
    }

    /// True when `row` (the approval read again) no longer lists a claim
    /// that was in a list of this read and that the renewal writes to that
    /// list again: another sign-in narrowed the approval after this read.
    fn narrowed_in(
        &self,
        row: &ConsentGrantRow,
        authorized: &[String],
        requested: &[String],
    ) -> bool {
        fn dropped(read: &[String], written: &[String], now: &[String]) -> bool {
            read.iter()
                .any(|claim| written.contains(claim) && !now.contains(claim))
        }
        dropped(&self.claim_types, authorized, &row.claim_types)
            || dropped(&self.requested_types, requested, &row.requested_types)
    }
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
        /// The approval as the sign-in read it, when it chose the claims to
        /// release.
        read: &'a ReadApproval,
    },
}

/// A renewal that misses its compare-and-swap succeeds with no write only
/// when the stored expiry is no more than this many seconds earlier than
/// the expiry it wanted to write. Two renewals that race compute their
/// expiries a few seconds apart.
pub const EXPIRY_TOLERANCE_SECONDS: i64 = 60;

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
/// for `KeepStored`, lists every claim in `released`. For `FromRequest`, an
/// approval that changed after the sign-in read it must not be narrowed:
/// the same rule as the retry of [`renew_read`], so the common case fails
/// while the login request can still be used again.
pub fn check(
    pool: &DbPool,
    key: ApprovalKey<'_>,
    grant_id: &str,
    renewal: Renewal<'_>,
    released: &[String],
) -> Result<(), RenewalError> {
    let row = pinned(pool, key, grant_id, renewal.must_cover(released))?;
    if let Renewal::FromRequest {
        authorized,
        requested,
        read,
        ..
    } = renewal
    {
        if row.signed_grant != read.signed_grant && read.narrowed_in(&row, authorized, requested) {
            return Err(RenewalError::Lost);
        }
    }
    Ok(())
}

/// The most compare-and-swap writes of one renewal. Each miss reads the
/// pinned approval again, so a renewal that overlaps a few other renewals
/// still writes, and a renewal never loops without end.
pub const MAX_RENEWAL_ATTEMPTS: usize = 4;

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
    renew_read_hooked(pool, key, current, renewal, released, &mut || {})
}

/// [`renew_read`], with a test seam: `between_read_and_retry` runs after
/// each read that follows a miss, before the next write. A test uses it to
/// put a different write in that window. The production paths call
/// [`renew`] and [`renew_read`], which give a hook that does nothing.
#[doc(hidden)]
pub fn renew_read_with_retry_hook(
    pool: &DbPool,
    key: ApprovalKey<'_>,
    current: &ConsentGrantRow,
    renewal: Renewal<'_>,
    released: &[String],
    between_read_and_retry: &mut dyn FnMut(),
) -> Result<(), RenewalError> {
    renew_read_hooked(
        pool,
        key,
        current,
        renewal,
        released,
        between_read_and_retry,
    )
}

fn renew_read_hooked(
    pool: &DbPool,
    key: ApprovalKey<'_>,
    current: &ConsentGrantRow,
    renewal: Renewal<'_>,
    released: &[String],
    between_read_and_retry: &mut dyn FnMut(),
) -> Result<(), RenewalError> {
    // Both times are signed, so whole seconds.
    let issued_at = liblinkkeys::timestamp::now_whole_seconds();
    let expires_at = issued_at + time::Duration::seconds(super::consent_ttl_seconds());
    let storage =
        |e: diesel::result::Error| RenewalError::Storage(format!("consent grant renewal: {e}"));
    match renewal {
        Renewal::KeepStored => {
            if !covers(current, released) {
                return Err(RenewalError::Lost);
            }
            let late_enough = expires_at - time::Duration::seconds(EXPIRY_TOLERANCE_SECONDS);
            // The first try uses the row the caller read; each retry uses
            // the row read after the last miss.
            let mut row = current.clone();
            for attempt in 0..MAX_RENEWAL_ATTEMPTS {
                if attempt > 0 {
                    between_read_and_retry();
                }
                let grant_bytes =
                    sign_grant(pool, key, &row.id, &row.claim_types, issued_at, expires_at)?;
                let written = pool
                    .renew_consent_grant_signature(
                        &row.id,
                        key.user_id,
                        &grant_bytes,
                        issued_at,
                        expires_at,
                        &row.signed_grant,
                    )
                    .map_err(storage)?;
                if written {
                    return Ok(());
                }
                // A miss: another renewal, the startup re-sign, a
                // revocation, an expiry or a new decision came first. The
                // approval must still be this one and list every released
                // claim.
                row = pinned(pool, key, &current.id, released)?;
                if row.expires_at >= late_enough {
                    // Another renewal already extended it.
                    return Ok(());
                }
            }
            Err(RenewalError::Lost)
        }
        Renewal::FromRequest {
            authorized,
            requested,
            offered,
            read,
        } => {
            let grant_bytes =
                sign_grant(pool, key, &current.id, authorized, issued_at, expires_at)?;
            let write = |expected: &[u8]| {
                pool.renew_consent_grant(
                    &current.id,
                    key.user_id,
                    authorized,
                    requested,
                    &grant_bytes,
                    offered,
                    issued_at,
                    expires_at,
                    expected,
                )
                .map_err(storage)
            };
            if write(&read.signed_grant)? {
                return Ok(());
            }
            // A miss: the approval changed after the sign-in read it (for
            // example another renewal wrote a new signature). Read it again
            // and write again only when nothing narrowed it, so a narrowing
            // made in the meantime is never undone. The narrowing check and
            // the expected bytes of the write come from the same read.
            for _ in 1..MAX_RENEWAL_ATTEMPTS {
                let row = pinned(pool, key, &current.id, &[])?;
                if read.narrowed_in(&row, authorized, requested) {
                    return Err(RenewalError::Lost);
                }
                between_read_and_retry();
                if write(&row.signed_grant)? {
                    return Ok(());
                }
            }
            Err(RenewalError::Lost)
        }
    }
}
