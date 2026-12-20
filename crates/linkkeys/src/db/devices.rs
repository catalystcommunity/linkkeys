//! Storage for device enrollment: the one-time enrollment tokens and the
//! enrolled device keys (`docs/device-enrollment-and-attestation.md`).
//!
//! Pure storage. No signing, no verification, no policy. The token table holds
//! only the SHA-256 of each token. `signed_enrollment` holds the exact CBOR of
//! the `SignedDeviceEnrollment` that the domain signed, and it is served
//! without a change.

use std::collections::{HashMap, HashSet};
use time::OffsetDateTime;

use super::{DbPool, QueryResult};

/// One stored enrollment token. `token_hash` is SHA-256 of the token text.
#[derive(Debug, Clone, PartialEq)]
pub struct DeviceEnrollmentToken {
    pub id: String,
    pub user_id: String,
    pub token_hash: Vec<u8>,
    pub label: Option<String>,
    /// Set when an enrolled device made the token.
    pub created_by_device_key_id: Option<String>,
    pub created_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
    pub used_at: Option<OffsetDateTime>,
}

/// One enrolled device key.
#[derive(Debug, Clone, PartialEq)]
pub struct DeviceEnrollmentRecord {
    pub id: String,
    pub user_id: String,
    pub device_key_id: String,
    pub algorithm: String,
    pub public_key: Vec<u8>,
    pub protection: String,
    pub evidence_verified: bool,
    pub label: Option<String>,
    /// CBOR of the `SignedDeviceEnrollment`, exactly as signed.
    pub signed_enrollment: Vec<u8>,
    pub enrolled_at: OffsetDateTime,
    pub last_used_at: Option<OffsetDateTime>,
    pub revoked_at: Option<OffsetDateTime>,
    /// The device that made the enrollment token for this device. `None`
    /// when the account made the token in a browser session or with an API
    /// key.
    pub enrolled_by_device_key_id: Option<String>,
}

/// The limits that a token insert checks in its transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TokenLimits {
    /// The most unused, unexpired tokens that one account can hold.
    pub max_unused_tokens: i64,
    /// The most live (not revoked) devices that one account can have.
    pub max_live_devices: i64,
}

/// The result of [`DbPool::insert_device_enrollment_token_within_limits`].
#[derive(Debug, Clone, PartialEq)]
pub enum TokenInsertOutcome {
    Stored(DeviceEnrollmentToken),
    /// The account already holds the most unused, unexpired tokens.
    AtLimit,
    /// The account already has the most live devices. Nothing changed.
    AtDeviceLimit,
    /// The device named as the maker of the token is not enrolled now for
    /// the account (revoked, or no such row). Nothing changed.
    CreatorNotEnrolled,
}

/// The result of [`DbPool::revoke_device_enrollment`].
#[derive(Debug, Clone, PartialEq)]
pub struct RevokeOutcome {
    /// The `revoked_at` of the device of the request. A device that was
    /// already revoked keeps its first time.
    pub revoked_at: OffsetDateTime,
    /// True when this call set the `revoked_at` of the device of the request.
    /// False when it was already revoked.
    pub revoked_now: bool,
    /// The `device_key_id` of each other device that this call revoked. A
    /// device that was already revoked is not in the list.
    pub also_revoked: Vec<String>,
}

/// One row as the revoke cascade sees it.
struct CascadeRow {
    device_key_id: String,
    enrolled_by_device_key_id: Option<String>,
    enrolled_at: OffsetDateTime,
    revoked: bool,
}

/// The devices that a revoke of `target` with `compromised_since` also
/// revokes: each device that `target` enrolled at or after
/// `compromised_since`, and each device that those devices enrolled, at any
/// time. `rows` are the enrollments of one account, revoked ones too, so the
/// cascade goes through a device that is already revoked. Never contains
/// `target`. The order is the order of discovery: breadth first, and the
/// children of one device in the order of `rows`.
///
/// Linear in the number of rows: a map from each device to the devices that
/// it enrolled, and a set of the devices already found.
fn cascade<'a>(
    rows: &'a [CascadeRow],
    target: &str,
    compromised_since: OffsetDateTime,
) -> Vec<&'a CascadeRow> {
    let mut children: HashMap<&str, Vec<&CascadeRow>> = HashMap::new();
    for row in rows {
        if let Some(parent) = row.enrolled_by_device_key_id.as_deref() {
            children.entry(parent).or_default().push(row);
        }
    }
    let mut seen: HashSet<&str> = HashSet::from([target]);
    let mut found: Vec<&CascadeRow> = Vec::new();
    for row in children.get(target).into_iter().flatten() {
        if row.enrolled_at >= compromised_since && seen.insert(row.device_key_id.as_str()) {
            found.push(row);
        }
    }
    let mut next = 0;
    while next < found.len() {
        let parent = found[next].device_key_id.as_str();
        next += 1;
        for row in children.get(parent).into_iter().flatten() {
            if seen.insert(row.device_key_id.as_str()) {
                found.push(row);
            }
        }
    }
    found
}

/// The values of a new enrollment row. The token supplies the account, the
/// label, and `enrolled_by_device_key_id`.
#[derive(Debug, Clone)]
pub struct NewDeviceEnrollment<'a> {
    pub device_key_id: &'a str,
    pub algorithm: &'a str,
    pub public_key: &'a [u8],
    pub protection: &'a str,
    pub evidence_verified: bool,
    pub signed_enrollment: &'a [u8],
    pub enrolled_at: OffsetDateTime,
}

/// The result of [`DbPool::complete_device_enrollment`].
#[derive(Debug, Clone, PartialEq)]
pub enum EnrollmentOutcome {
    /// The token is now used and the row is stored.
    Enrolled(Box<DeviceEnrollmentRecord>),
    /// The token does not exist, is expired, or is used, or the device that
    /// made it is not enrolled now. Nothing changed.
    TokenUnusable,
    /// An enrollment with this `device_key_id` exists. Nothing changed: the
    /// token is not used.
    DuplicateDevice,
    /// The account already has the most live devices. Nothing changed: the
    /// token is not used.
    AtDeviceLimit,
}

/// Rolls back the enrollment transaction with an outcome that is not an error.
enum TxAbort {
    Db(diesel::result::Error),
    Outcome(EnrollmentOutcome),
}

impl From<diesel::result::Error> for TxAbort {
    fn from(e: diesel::result::Error) -> Self {
        TxAbort::Db(e)
    }
}

fn finish(result: Result<EnrollmentOutcome, TxAbort>) -> QueryResult<EnrollmentOutcome> {
    match result {
        Ok(outcome) => Ok(outcome),
        Err(TxAbort::Outcome(outcome)) => Ok(outcome),
        // A concurrent insert of the same device key loses on the UNIQUE
        // index. That is the same answer as the check before the insert.
        Err(TxAbort::Db(diesel::result::Error::DatabaseError(
            diesel::result::DatabaseErrorKind::UniqueViolation,
            _,
        ))) => Ok(EnrollmentOutcome::DuplicateDevice),
        Err(TxAbort::Db(e)) => Err(e),
    }
}

#[cfg(feature = "postgres")]
pub mod pg {
    use super::{
        cascade, finish, CascadeRow, DeviceEnrollmentRecord, DeviceEnrollmentToken,
        EnrollmentOutcome, NewDeviceEnrollment, RevokeOutcome, TokenInsertOutcome, TokenLimits,
        TxAbort,
    };
    use crate::schema::pg::{device_enrollment_tokens, device_enrollments};
    use diesel::prelude::*;
    use time::OffsetDateTime;

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = device_enrollment_tokens)]
    struct TokenRow {
        id: uuid::Uuid,
        user_id: uuid::Uuid,
        token_hash: Vec<u8>,
        label: Option<String>,
        created_by_device_key_id: Option<String>,
        created_at: OffsetDateTime,
        expires_at: OffsetDateTime,
        used_at: Option<OffsetDateTime>,
    }

    impl From<TokenRow> for DeviceEnrollmentToken {
        fn from(r: TokenRow) -> Self {
            Self {
                id: r.id.to_string(),
                user_id: r.user_id.to_string(),
                token_hash: r.token_hash,
                label: r.label,
                created_by_device_key_id: r.created_by_device_key_id,
                created_at: r.created_at,
                expires_at: r.expires_at,
                used_at: r.used_at,
            }
        }
    }

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = device_enrollments)]
    struct EnrollmentRow {
        id: uuid::Uuid,
        user_id: uuid::Uuid,
        device_key_id: String,
        algorithm: String,
        public_key: Vec<u8>,
        protection: String,
        evidence_verified: bool,
        label: Option<String>,
        signed_enrollment: Vec<u8>,
        enrolled_at: OffsetDateTime,
        last_used_at: Option<OffsetDateTime>,
        revoked_at: Option<OffsetDateTime>,
        enrolled_by_device_key_id: Option<String>,
    }

    impl From<EnrollmentRow> for DeviceEnrollmentRecord {
        fn from(r: EnrollmentRow) -> Self {
            Self {
                id: r.id.to_string(),
                user_id: r.user_id.to_string(),
                device_key_id: r.device_key_id,
                algorithm: r.algorithm,
                public_key: r.public_key,
                protection: r.protection,
                evidence_verified: r.evidence_verified,
                label: r.label,
                signed_enrollment: r.signed_enrollment,
                enrolled_at: r.enrolled_at,
                last_used_at: r.last_used_at,
                revoked_at: r.revoked_at,
                enrolled_by_device_key_id: r.enrolled_by_device_key_id,
            }
        }
    }

    fn uuid(s: &str) -> QueryResult<uuid::Uuid> {
        s.parse().map_err(|_| diesel::result::Error::NotFound)
    }

    /// Lock the account row. Each write that must see a revoke takes this
    /// lock first: token insert, enrollment, and revoke. Thus they run one at
    /// a time for one account. The account purge (`DbPool::
    /// purge_user_tombstone`) also locks the account row before it changes
    /// the device tables. So each transaction that changes more than one
    /// device row takes the account lock first, and two of them cannot
    /// deadlock. The other writers (`touch`, `delete_stale_tokens`) are one
    /// statement each and do not wait for the account lock.
    /// `None` when the account does not exist.
    fn lock_account(conn: &mut PgConnection, user_uuid: uuid::Uuid) -> QueryResult<Option<()>> {
        crate::schema::pg::users::table
            .find(user_uuid)
            .select(crate::schema::pg::users::id)
            .for_update()
            .first::<uuid::Uuid>(conn)
            .optional()
            .map(|row| row.map(|_| ()))
    }

    /// True when `device_key_id` is enrolled for `user_uuid` and not revoked.
    fn is_live(
        conn: &mut PgConnection,
        user_uuid: uuid::Uuid,
        device_key_id: &str,
    ) -> QueryResult<bool> {
        let live: i64 = device_enrollments::table
            .filter(device_enrollments::user_id.eq(user_uuid))
            .filter(device_enrollments::device_key_id.eq(device_key_id))
            .filter(device_enrollments::revoked_at.is_null())
            .count()
            .get_result(conn)?;
        Ok(live > 0)
    }

    /// The number of live (not revoked) devices of `user_uuid`.
    fn count_live(conn: &mut PgConnection, user_uuid: uuid::Uuid) -> QueryResult<i64> {
        device_enrollments::table
            .filter(device_enrollments::user_id.eq(user_uuid))
            .filter(device_enrollments::revoked_at.is_null())
            .count()
            .get_result(conn)
    }

    /// Insert a token when the account has fewer than
    /// `limits.max_live_devices` live devices and holds fewer than
    /// `limits.max_unused_tokens` unused, unexpired tokens, and, for a token
    /// that a device makes, when that device is enrolled now.
    #[allow(clippy::too_many_arguments)]
    pub fn insert_token_within_limit(
        conn: &mut PgConnection,
        user_id: &str,
        token_hash: &[u8],
        label: Option<&str>,
        created_by_device_key_id: Option<&str>,
        created_at: OffsetDateTime,
        expires_at: OffsetDateTime,
        limits: TokenLimits,
    ) -> QueryResult<TokenInsertOutcome> {
        let user_uuid = uuid(user_id)?;
        conn.transaction(|conn| {
            // Concurrent calls count one at a time and cannot go past the
            // limit together. A revoke of the maker waits for this, or this
            // waits for the revoke and then sees it.
            lock_account(conn, user_uuid)?.ok_or(diesel::result::Error::NotFound)?;
            if let Some(maker) = created_by_device_key_id {
                if !is_live(conn, user_uuid, maker)? {
                    return Ok(TokenInsertOutcome::CreatorNotEnrolled);
                }
            }
            if count_live(conn, user_uuid)? >= limits.max_live_devices {
                return Ok(TokenInsertOutcome::AtDeviceLimit);
            }
            let unused: i64 = device_enrollment_tokens::table
                .filter(device_enrollment_tokens::user_id.eq(user_uuid))
                .filter(device_enrollment_tokens::used_at.is_null())
                .filter(device_enrollment_tokens::expires_at.gt(created_at))
                .count()
                .get_result(conn)?;
            if unused >= limits.max_unused_tokens {
                return Ok(TokenInsertOutcome::AtLimit);
            }
            diesel::insert_into(device_enrollment_tokens::table)
                .values((
                    device_enrollment_tokens::id.eq(uuid::Uuid::now_v7()),
                    device_enrollment_tokens::user_id.eq(user_uuid),
                    device_enrollment_tokens::token_hash.eq(token_hash),
                    device_enrollment_tokens::label.eq(label),
                    device_enrollment_tokens::created_by_device_key_id.eq(created_by_device_key_id),
                    device_enrollment_tokens::created_at.eq(created_at),
                    device_enrollment_tokens::expires_at.eq(expires_at),
                ))
                .returning(TokenRow::as_returning())
                .get_result(conn)
                .map(|row| TokenInsertOutcome::Stored(row.into()))
        })
    }

    pub fn delete_stale_tokens(conn: &mut PgConnection, now: OffsetDateTime) -> QueryResult<usize> {
        diesel::delete(
            device_enrollment_tokens::table.filter(
                device_enrollment_tokens::expires_at
                    .le(now)
                    .or(device_enrollment_tokens::used_at.is_not_null()),
            ),
        )
        .execute(conn)
    }

    pub fn find_token_by_hash(
        conn: &mut PgConnection,
        token_hash: &[u8],
    ) -> QueryResult<Option<DeviceEnrollmentToken>> {
        device_enrollment_tokens::table
            .filter(device_enrollment_tokens::token_hash.eq(token_hash))
            .select(TokenRow::as_select())
            .first(conn)
            .optional()
            .map(|r| r.map(Into::into))
    }

    pub fn complete_enrollment(
        conn: &mut PgConnection,
        token_id: &str,
        now: OffsetDateTime,
        new: &NewDeviceEnrollment<'_>,
        max_live_devices: i64,
    ) -> QueryResult<EnrollmentOutcome> {
        let Ok(token_uuid) = token_id.parse::<uuid::Uuid>() else {
            return Ok(EnrollmentOutcome::TokenUnusable);
        };
        finish(conn.transaction::<_, TxAbort, _>(|conn| {
            // Lock the account before the token row, in the same order as a
            // revoke, so the two cannot deadlock. The account of a token
            // never changes, so this read needs no lock.
            let owner = device_enrollment_tokens::table
                .find(token_uuid)
                .select(device_enrollment_tokens::user_id)
                .first::<uuid::Uuid>(conn)
                .optional()?;
            let Some(owner) = owner else {
                return Err(TxAbort::Outcome(EnrollmentOutcome::TokenUnusable));
            };
            if lock_account(conn, owner)?.is_none() {
                return Err(TxAbort::Outcome(EnrollmentOutcome::TokenUnusable));
            }
            // The conditional update is the single-use check. Of two
            // concurrent calls, one updates the row and the other gets 0.
            let marked = diesel::update(
                device_enrollment_tokens::table
                    .find(token_uuid)
                    .filter(device_enrollment_tokens::used_at.is_null())
                    .filter(device_enrollment_tokens::expires_at.gt(now)),
            )
            .set(device_enrollment_tokens::used_at.eq(Some(now)))
            .returning((
                device_enrollment_tokens::user_id,
                device_enrollment_tokens::label,
                device_enrollment_tokens::created_by_device_key_id,
            ))
            .get_results::<(uuid::Uuid, Option<String>, Option<String>)>(conn)?;
            let [(user_id, label, maker)] = marked.as_slice() else {
                return Err(TxAbort::Outcome(EnrollmentOutcome::TokenUnusable));
            };
            // A token of a device that is revoked now is not usable. The
            // revoke deletes such tokens; this check covers a token that was
            // stored while the revoke ran.
            if let Some(maker) = maker {
                if !is_live(conn, *user_id, maker)? {
                    return Err(TxAbort::Outcome(EnrollmentOutcome::TokenUnusable));
                }
            }
            let exists: i64 = device_enrollments::table
                .filter(device_enrollments::device_key_id.eq(new.device_key_id))
                .count()
                .get_result(conn)?;
            if exists > 0 {
                return Err(TxAbort::Outcome(EnrollmentOutcome::DuplicateDevice));
            }
            // The account row is locked, so no other enrollment of this
            // account counts at the same time.
            if count_live(conn, *user_id)? >= max_live_devices {
                return Err(TxAbort::Outcome(EnrollmentOutcome::AtDeviceLimit));
            }
            let row = diesel::insert_into(device_enrollments::table)
                .values((
                    device_enrollments::id.eq(uuid::Uuid::now_v7()),
                    device_enrollments::user_id.eq(*user_id),
                    device_enrollments::device_key_id.eq(new.device_key_id),
                    device_enrollments::algorithm.eq(new.algorithm),
                    device_enrollments::public_key.eq(new.public_key),
                    device_enrollments::protection.eq(new.protection),
                    device_enrollments::evidence_verified.eq(new.evidence_verified),
                    device_enrollments::label.eq(label.as_deref()),
                    device_enrollments::signed_enrollment.eq(new.signed_enrollment),
                    device_enrollments::enrolled_at.eq(new.enrolled_at),
                    device_enrollments::enrolled_by_device_key_id.eq(maker.as_deref()),
                ))
                .returning(EnrollmentRow::as_returning())
                .get_result(conn)?;
            Ok(EnrollmentOutcome::Enrolled(Box::new(row.into())))
        }))
    }

    pub fn find_enrollment(
        conn: &mut PgConnection,
        device_key_id: &str,
    ) -> QueryResult<Option<DeviceEnrollmentRecord>> {
        device_enrollments::table
            .filter(device_enrollments::device_key_id.eq(device_key_id))
            .select(EnrollmentRow::as_select())
            .first(conn)
            .optional()
            .map(|r| r.map(Into::into))
    }

    pub fn list_for_user(
        conn: &mut PgConnection,
        user_id: &str,
    ) -> QueryResult<Vec<DeviceEnrollmentRecord>> {
        let Ok(user_uuid) = user_id.parse::<uuid::Uuid>() else {
            return Ok(Vec::new());
        };
        device_enrollments::table
            .filter(device_enrollments::user_id.eq(user_uuid))
            .order((
                device_enrollments::enrolled_at.desc(),
                device_enrollments::id.desc(),
            ))
            .select(EnrollmentRow::as_select())
            .load(conn)
            .map(|rows| rows.into_iter().map(Into::into).collect())
    }

    /// See [`crate::db::DbPool::revoke_device_enrollment`].
    pub fn revoke(
        conn: &mut PgConnection,
        user_id: &str,
        device_key_id: &str,
        now: OffsetDateTime,
        compromised_since: Option<OffsetDateTime>,
    ) -> QueryResult<Option<RevokeOutcome>> {
        let Ok(user_uuid) = user_id.parse::<uuid::Uuid>() else {
            return Ok(None);
        };
        conn.transaction(|conn| {
            // With the account locked, no token insert and no enrollment of
            // this account runs at the same time. Thus the cascade sees every
            // device, and no token of a revoked device is stored after the
            // delete below.
            if lock_account(conn, user_uuid)?.is_none() {
                return Ok(None);
            }
            let target = device_enrollments::table
                .filter(device_enrollments::user_id.eq(user_uuid))
                .filter(device_enrollments::device_key_id.eq(device_key_id))
                .select(device_enrollments::id)
                .first::<uuid::Uuid>(conn)
                .optional()?;
            if target.is_none() {
                return Ok(None);
            }
            let set_revoked = |conn: &mut PgConnection, key: &str| {
                diesel::update(
                    device_enrollments::table
                        .filter(device_enrollments::user_id.eq(user_uuid))
                        .filter(device_enrollments::device_key_id.eq(key))
                        .filter(device_enrollments::revoked_at.is_null()),
                )
                .set(device_enrollments::revoked_at.eq(Some(now)))
                .execute(conn)
            };
            let revoked_now = set_revoked(conn, device_key_id)? > 0;
            let mut also_revoked = Vec::new();
            if let Some(since) = compromised_since {
                let rows: Vec<CascadeRow> = device_enrollments::table
                    .filter(device_enrollments::user_id.eq(user_uuid))
                    .select((
                        device_enrollments::device_key_id,
                        device_enrollments::enrolled_by_device_key_id,
                        device_enrollments::enrolled_at,
                        device_enrollments::revoked_at,
                    ))
                    .load::<(
                        String,
                        Option<String>,
                        OffsetDateTime,
                        Option<OffsetDateTime>,
                    )>(conn)?
                    .into_iter()
                    .map(|(key, by, at, revoked_at)| CascadeRow {
                        device_key_id: key,
                        enrolled_by_device_key_id: by,
                        enrolled_at: at,
                        revoked: revoked_at.is_some(),
                    })
                    .collect();
                // Only a live device needs a write. The account lock keeps
                // the `revoked` values of this read current.
                for row in cascade(&rows, device_key_id, since) {
                    if !row.revoked && set_revoked(conn, &row.device_key_id)? > 0 {
                        also_revoked.push(row.device_key_id.clone());
                    }
                }
            }
            // A token that a revoked device made must not outlive the device.
            // If it did, a person with a stolen device key could make tokens,
            // wait for the revocation, and then enroll a new device. Delete
            // each unused token of the account whose maker is not live now:
            // one statement, whatever the size of the cascade.
            let live_makers = device_enrollments::table
                .filter(device_enrollments::user_id.eq(user_uuid))
                .filter(device_enrollments::revoked_at.is_null())
                .select(device_enrollments::device_key_id);
            diesel::delete(
                device_enrollment_tokens::table
                    .filter(device_enrollment_tokens::user_id.eq(user_uuid))
                    .filter(device_enrollment_tokens::created_by_device_key_id.is_not_null())
                    .filter(
                        device_enrollment_tokens::created_by_device_key_id
                            .assume_not_null()
                            .ne_all(live_makers),
                    )
                    .filter(device_enrollment_tokens::used_at.is_null()),
            )
            .execute(conn)?;
            let revoked_at = device_enrollments::table
                .filter(device_enrollments::user_id.eq(user_uuid))
                .filter(device_enrollments::device_key_id.eq(device_key_id))
                .select(device_enrollments::revoked_at)
                .first::<Option<OffsetDateTime>>(conn)?
                .ok_or(diesel::result::Error::NotFound)?;
            Ok(Some(RevokeOutcome {
                revoked_at,
                revoked_now,
                also_revoked,
            }))
        })
    }

    pub fn touch(conn: &mut PgConnection, id: &str, now: OffsetDateTime) -> QueryResult<usize> {
        diesel::update(device_enrollments::table.find(uuid(id)?))
            .set(device_enrollments::last_used_at.eq(Some(now)))
            .execute(conn)
    }
}

#[cfg(feature = "sqlite")]
pub mod sqlite {
    use super::{
        cascade, finish, CascadeRow, DeviceEnrollmentRecord, DeviceEnrollmentToken,
        EnrollmentOutcome, NewDeviceEnrollment, RevokeOutcome, TokenInsertOutcome, TokenLimits,
        TxAbort,
    };
    use crate::db::db_time::{self, DbText as _};
    use crate::schema::sqlite::{device_enrollment_tokens, device_enrollments};
    use diesel::prelude::*;
    use time::OffsetDateTime;

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = device_enrollment_tokens)]
    struct TokenRow {
        id: String,
        user_id: String,
        token_hash: Vec<u8>,
        label: Option<String>,
        created_by_device_key_id: Option<String>,
        created_at: String,
        expires_at: String,
        used_at: Option<String>,
    }

    impl From<TokenRow> for DeviceEnrollmentToken {
        fn from(r: TokenRow) -> Self {
            Self {
                id: r.id,
                user_id: r.user_id,
                token_hash: r.token_hash,
                label: r.label,
                created_by_device_key_id: r.created_by_device_key_id,
                created_at: db_time::load(&r.created_at),
                expires_at: db_time::load(&r.expires_at),
                used_at: db_time::load_opt(r.used_at.as_deref()),
            }
        }
    }

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = device_enrollments)]
    struct EnrollmentRow {
        id: String,
        user_id: String,
        device_key_id: String,
        algorithm: String,
        public_key: Vec<u8>,
        protection: String,
        evidence_verified: bool,
        label: Option<String>,
        signed_enrollment: Vec<u8>,
        enrolled_at: String,
        last_used_at: Option<String>,
        revoked_at: Option<String>,
        enrolled_by_device_key_id: Option<String>,
    }

    impl From<EnrollmentRow> for DeviceEnrollmentRecord {
        fn from(r: EnrollmentRow) -> Self {
            Self {
                id: r.id,
                user_id: r.user_id,
                device_key_id: r.device_key_id,
                algorithm: r.algorithm,
                public_key: r.public_key,
                protection: r.protection,
                evidence_verified: r.evidence_verified,
                label: r.label,
                signed_enrollment: r.signed_enrollment,
                enrolled_at: db_time::load(&r.enrolled_at),
                last_used_at: db_time::load_opt(r.last_used_at.as_deref()),
                revoked_at: db_time::load_opt(r.revoked_at.as_deref()),
                enrolled_by_device_key_id: r.enrolled_by_device_key_id,
            }
        }
    }

    /// True when `device_key_id` is enrolled for `user_id` and not revoked.
    fn is_live(
        conn: &mut SqliteConnection,
        user_id: &str,
        device_key_id: &str,
    ) -> QueryResult<bool> {
        let live: i64 = device_enrollments::table
            .filter(device_enrollments::user_id.eq(user_id))
            .filter(device_enrollments::device_key_id.eq(device_key_id))
            .filter(device_enrollments::revoked_at.is_null())
            .count()
            .get_result(conn)?;
        Ok(live > 0)
    }

    /// The number of live (not revoked) devices of `user_id`.
    fn count_live(conn: &mut SqliteConnection, user_id: &str) -> QueryResult<i64> {
        device_enrollments::table
            .filter(device_enrollments::user_id.eq(user_id))
            .filter(device_enrollments::revoked_at.is_null())
            .count()
            .get_result(conn)
    }

    /// See the Postgres function. The first statement is the insert, so this
    /// is the writing transaction from the start: no other write commits
    /// between the checks and the insert, and a read is never stale (no
    /// `SQLITE_BUSY_SNAPSHOT` under WAL). A refusal rolls the insert back.
    #[allow(clippy::too_many_arguments)]
    pub fn insert_token_within_limit(
        conn: &mut SqliteConnection,
        user_id: &str,
        token_hash: &[u8],
        label: Option<&str>,
        created_by_device_key_id: Option<&str>,
        created_at: OffsetDateTime,
        expires_at: OffsetDateTime,
        limits: TokenLimits,
    ) -> QueryResult<TokenInsertOutcome> {
        let created = created_at.to_db_text();
        let mut refused = None;
        let result = conn.transaction(|conn| {
            let id = uuid::Uuid::now_v7().to_string();
            diesel::insert_into(device_enrollment_tokens::table)
                .values((
                    device_enrollment_tokens::id.eq(&id),
                    device_enrollment_tokens::user_id.eq(user_id),
                    device_enrollment_tokens::token_hash.eq(token_hash),
                    device_enrollment_tokens::label.eq(label),
                    device_enrollment_tokens::created_by_device_key_id.eq(created_by_device_key_id),
                    device_enrollment_tokens::created_at.eq(&created),
                    device_enrollment_tokens::expires_at.eq(expires_at.to_db_text()),
                ))
                .execute(conn)?;
            if let Some(maker) = created_by_device_key_id {
                if !is_live(conn, user_id, maker)? {
                    refused = Some(TokenInsertOutcome::CreatorNotEnrolled);
                    return Err(diesel::result::Error::RollbackTransaction);
                }
            }
            if count_live(conn, user_id)? >= limits.max_live_devices {
                refused = Some(TokenInsertOutcome::AtDeviceLimit);
                return Err(diesel::result::Error::RollbackTransaction);
            }
            // The count includes the new token.
            let unused: i64 = device_enrollment_tokens::table
                .filter(device_enrollment_tokens::user_id.eq(user_id))
                .filter(device_enrollment_tokens::used_at.is_null())
                .filter(device_enrollment_tokens::expires_at.gt(&created))
                .count()
                .get_result(conn)?;
            if unused > limits.max_unused_tokens {
                refused = Some(TokenInsertOutcome::AtLimit);
                return Err(diesel::result::Error::RollbackTransaction);
            }
            device_enrollment_tokens::table
                .find(&id)
                .select(TokenRow::as_select())
                .first(conn)
                .map(|row| TokenInsertOutcome::Stored(row.into()))
        });
        match (result, refused) {
            (Err(diesel::result::Error::RollbackTransaction), Some(outcome)) => Ok(outcome),
            (result, _) => result,
        }
    }

    pub fn delete_stale_tokens(
        conn: &mut SqliteConnection,
        now: OffsetDateTime,
    ) -> QueryResult<usize> {
        diesel::delete(
            device_enrollment_tokens::table.filter(
                device_enrollment_tokens::expires_at
                    .le(now.to_db_text())
                    .or(device_enrollment_tokens::used_at.is_not_null()),
            ),
        )
        .execute(conn)
    }

    pub fn find_token_by_hash(
        conn: &mut SqliteConnection,
        token_hash: &[u8],
    ) -> QueryResult<Option<DeviceEnrollmentToken>> {
        device_enrollment_tokens::table
            .filter(device_enrollment_tokens::token_hash.eq(token_hash))
            .select(TokenRow::as_select())
            .first(conn)
            .optional()
            .map(|r| r.map(Into::into))
    }

    /// See the Postgres function.
    pub fn complete_enrollment(
        conn: &mut SqliteConnection,
        token_id: &str,
        now: OffsetDateTime,
        new: &NewDeviceEnrollment<'_>,
        max_live_devices: i64,
    ) -> QueryResult<EnrollmentOutcome> {
        let now_text = now.to_db_text();
        finish(conn.transaction::<_, TxAbort, _>(|conn| {
            let marked = diesel::update(
                device_enrollment_tokens::table
                    .find(token_id)
                    .filter(device_enrollment_tokens::used_at.is_null())
                    .filter(device_enrollment_tokens::expires_at.gt(&now_text)),
            )
            .set(device_enrollment_tokens::used_at.eq(Some(&now_text)))
            .execute(conn)?;
            if marked != 1 {
                return Err(TxAbort::Outcome(EnrollmentOutcome::TokenUnusable));
            }
            let (user_id, label, maker) = device_enrollment_tokens::table
                .find(token_id)
                .select((
                    device_enrollment_tokens::user_id,
                    device_enrollment_tokens::label,
                    device_enrollment_tokens::created_by_device_key_id,
                ))
                .first::<(String, Option<String>, Option<String>)>(conn)?;
            // See the Postgres function. The update above made this the
            // writing transaction, so no revoke commits while it runs.
            if let Some(maker) = &maker {
                if !is_live(conn, &user_id, maker)? {
                    return Err(TxAbort::Outcome(EnrollmentOutcome::TokenUnusable));
                }
            }
            let exists: i64 = device_enrollments::table
                .filter(device_enrollments::device_key_id.eq(new.device_key_id))
                .count()
                .get_result(conn)?;
            if exists > 0 {
                return Err(TxAbort::Outcome(EnrollmentOutcome::DuplicateDevice));
            }
            // The update above made this the writing transaction, so no other
            // enrollment commits between this count and the insert.
            if count_live(conn, &user_id)? >= max_live_devices {
                return Err(TxAbort::Outcome(EnrollmentOutcome::AtDeviceLimit));
            }
            let id = uuid::Uuid::now_v7().to_string();
            diesel::insert_into(device_enrollments::table)
                .values((
                    device_enrollments::id.eq(&id),
                    device_enrollments::user_id.eq(&user_id),
                    device_enrollments::device_key_id.eq(new.device_key_id),
                    device_enrollments::algorithm.eq(new.algorithm),
                    device_enrollments::public_key.eq(new.public_key),
                    device_enrollments::protection.eq(new.protection),
                    device_enrollments::evidence_verified.eq(new.evidence_verified),
                    device_enrollments::label.eq(label.as_deref()),
                    device_enrollments::signed_enrollment.eq(new.signed_enrollment),
                    device_enrollments::enrolled_at.eq(new.enrolled_at.to_db_text()),
                    device_enrollments::enrolled_by_device_key_id.eq(maker.as_deref()),
                ))
                .execute(conn)?;
            let row = device_enrollments::table
                .find(&id)
                .select(EnrollmentRow::as_select())
                .first::<EnrollmentRow>(conn)?;
            Ok(EnrollmentOutcome::Enrolled(Box::new(row.into())))
        }))
    }

    pub fn find_enrollment(
        conn: &mut SqliteConnection,
        device_key_id: &str,
    ) -> QueryResult<Option<DeviceEnrollmentRecord>> {
        device_enrollments::table
            .filter(device_enrollments::device_key_id.eq(device_key_id))
            .select(EnrollmentRow::as_select())
            .first(conn)
            .optional()
            .map(|r| r.map(Into::into))
    }

    pub fn list_for_user(
        conn: &mut SqliteConnection,
        user_id: &str,
    ) -> QueryResult<Vec<DeviceEnrollmentRecord>> {
        device_enrollments::table
            .filter(device_enrollments::user_id.eq(user_id))
            .order((
                device_enrollments::enrolled_at.desc(),
                device_enrollments::id.desc(),
            ))
            .select(EnrollmentRow::as_select())
            .load(conn)
            .map(|rows| rows.into_iter().map(Into::into).collect())
    }

    /// See the Postgres function. The first statement writes, so this is the
    /// writing transaction from the start, and no token insert or enrollment
    /// commits while it runs.
    pub fn revoke(
        conn: &mut SqliteConnection,
        user_id: &str,
        device_key_id: &str,
        now: OffsetDateTime,
        compromised_since: Option<OffsetDateTime>,
    ) -> QueryResult<Option<RevokeOutcome>> {
        let now_text = now.to_db_text();
        conn.transaction(|conn| {
            let set_revoked = |conn: &mut SqliteConnection, key: &str| {
                diesel::update(
                    device_enrollments::table
                        .filter(device_enrollments::user_id.eq(user_id))
                        .filter(device_enrollments::device_key_id.eq(key))
                        .filter(device_enrollments::revoked_at.is_null()),
                )
                .set(device_enrollments::revoked_at.eq(Some(&now_text)))
                .execute(conn)
            };
            let revoked_now = set_revoked(conn, device_key_id)? > 0;
            let target = device_enrollments::table
                .filter(device_enrollments::user_id.eq(user_id))
                .filter(device_enrollments::device_key_id.eq(device_key_id))
                .select(device_enrollments::revoked_at)
                .first::<Option<String>>(conn)
                .optional()?;
            let Some(Some(revoked_at)) = target else {
                return Ok(None);
            };
            let mut also_revoked = Vec::new();
            if let Some(since) = compromised_since {
                let rows: Vec<CascadeRow> = device_enrollments::table
                    .filter(device_enrollments::user_id.eq(user_id))
                    .select((
                        device_enrollments::device_key_id,
                        device_enrollments::enrolled_by_device_key_id,
                        device_enrollments::enrolled_at,
                        device_enrollments::revoked_at,
                    ))
                    .load::<(String, Option<String>, String, Option<String>)>(conn)?
                    .into_iter()
                    .map(|(key, by, at, revoked_at)| CascadeRow {
                        device_key_id: key,
                        enrolled_by_device_key_id: by,
                        enrolled_at: db_time::load(&at),
                        revoked: revoked_at.is_some(),
                    })
                    .collect();
                // See the Postgres function.
                for row in cascade(&rows, device_key_id, since) {
                    if !row.revoked && set_revoked(conn, &row.device_key_id)? > 0 {
                        also_revoked.push(row.device_key_id.clone());
                    }
                }
            }
            // See the Postgres function.
            let live_makers = device_enrollments::table
                .filter(device_enrollments::user_id.eq(user_id))
                .filter(device_enrollments::revoked_at.is_null())
                .select(device_enrollments::device_key_id);
            diesel::delete(
                device_enrollment_tokens::table
                    .filter(device_enrollment_tokens::user_id.eq(user_id))
                    .filter(device_enrollment_tokens::created_by_device_key_id.is_not_null())
                    .filter(
                        device_enrollment_tokens::created_by_device_key_id
                            .assume_not_null()
                            .ne_all(live_makers),
                    )
                    .filter(device_enrollment_tokens::used_at.is_null()),
            )
            .execute(conn)?;
            Ok(Some(RevokeOutcome {
                revoked_at: db_time::load(&revoked_at),
                revoked_now,
                also_revoked,
            }))
        })
    }

    pub fn touch(conn: &mut SqliteConnection, id: &str, now: OffsetDateTime) -> QueryResult<usize> {
        diesel::update(device_enrollments::table.find(id))
            .set(device_enrollments::last_used_at.eq(Some(now.to_db_text())))
            .execute(conn)
    }
}

/// Remove used and expired enrollment tokens of every account. Run at
/// start-up. Token issue also removes them; this covers a domain where no
/// account makes a token for a long time. The result is the number of rows
/// removed (0 on an error, which is logged).
pub fn prune_stale_tokens_on_startup(pool: &DbPool) -> usize {
    match pool
        .delete_stale_device_enrollment_tokens(liblinkkeys::timestamp::now_whole_milliseconds())
    {
        Ok(n) => {
            if n > 0 {
                log::info!("removed {n} used or expired device enrollment token(s)");
            }
            n
        }
        Err(e) => {
            log::error!("pruning device enrollment tokens failed: {e}");
            0
        }
    }
}

impl DbPool {
    /// Store a new enrollment token for `user_id`, in one transaction, unless
    /// the device in `created_by_device_key_id` is not enrolled for the
    /// account now, the account has `limits.max_live_devices` live devices,
    /// or the account already holds `limits.max_unused_tokens` unused,
    /// unexpired tokens.
    #[allow(clippy::too_many_arguments)]
    pub fn insert_device_enrollment_token_within_limits(
        &self,
        user_id: &str,
        token_hash: &[u8],
        label: Option<&str>,
        created_by_device_key_id: Option<&str>,
        created_at: OffsetDateTime,
        expires_at: OffsetDateTime,
        limits: TokenLimits,
    ) -> QueryResult<TokenInsertOutcome> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => pg::insert_token_within_limit(
                &mut *super::pg_conn(p)?,
                user_id,
                token_hash,
                label,
                created_by_device_key_id,
                created_at,
                expires_at,
                limits,
            ),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => sqlite::insert_token_within_limit(
                &mut *super::sqlite_conn(p)?,
                user_id,
                token_hash,
                label,
                created_by_device_key_id,
                created_at,
                expires_at,
                limits,
            ),
        }
    }

    /// Delete every token of every account that expired at or before `now`
    /// or that is used. Neither kind can enroll a device again. Token issue
    /// and server startup call this.
    pub fn delete_stale_device_enrollment_tokens(&self, now: OffsetDateTime) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => pg::delete_stale_tokens(&mut *super::pg_conn(p)?, now),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => sqlite::delete_stale_tokens(&mut *super::sqlite_conn(p)?, now),
        }
    }

    pub fn find_device_enrollment_token_by_hash(
        &self,
        token_hash: &[u8],
    ) -> QueryResult<Option<DeviceEnrollmentToken>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => pg::find_token_by_hash(&mut *super::pg_conn(p)?, token_hash),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                sqlite::find_token_by_hash(&mut *super::sqlite_conn(p)?, token_hash)
            }
        }
    }

    /// In one transaction: mark the token used (only when it is unused and
    /// unexpired), refuse a token whose maker device is not enrolled now,
    /// refuse a `device_key_id` that exists, refuse when the account already
    /// has `max_live_devices` live devices, and store the row for the account
    /// of the token, with the label and the maker of the token.
    pub fn complete_device_enrollment(
        &self,
        token_id: &str,
        now: OffsetDateTime,
        new: &NewDeviceEnrollment<'_>,
        max_live_devices: i64,
    ) -> QueryResult<EnrollmentOutcome> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => pg::complete_enrollment(
                &mut *super::pg_conn(p)?,
                token_id,
                now,
                new,
                max_live_devices,
            ),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => sqlite::complete_enrollment(
                &mut *super::sqlite_conn(p)?,
                token_id,
                now,
                new,
                max_live_devices,
            ),
        }
    }

    pub fn find_device_enrollment(
        &self,
        device_key_id: &str,
    ) -> QueryResult<Option<DeviceEnrollmentRecord>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => pg::find_enrollment(&mut *super::pg_conn(p)?, device_key_id),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                sqlite::find_enrollment(&mut *super::sqlite_conn(p)?, device_key_id)
            }
        }
    }

    /// Every enrollment of `user_id`, revoked ones too, newest first.
    pub fn list_device_enrollments_for_user(
        &self,
        user_id: &str,
    ) -> QueryResult<Vec<DeviceEnrollmentRecord>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => pg::list_for_user(&mut *super::pg_conn(p)?, user_id),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => sqlite::list_for_user(&mut *super::sqlite_conn(p)?, user_id),
        }
    }

    /// Revoke the device `device_key_id` of `user_id`, in one transaction.
    /// Revocation is permanent: a revoked row keeps its first `revoked_at`.
    ///
    /// With `compromised_since`, also revoke each device of the same account
    /// that this device enrolled at or after that time, and each device that
    /// those devices enrolled, at any time. The cascade goes through devices
    /// that are already revoked. It never leaves the account.
    ///
    /// Deletes each unused token of the account whose maker device is not
    /// live after the revoke. `None` when `user_id` has no such device.
    pub fn revoke_device_enrollment(
        &self,
        user_id: &str,
        device_key_id: &str,
        now: OffsetDateTime,
        compromised_since: Option<OffsetDateTime>,
    ) -> QueryResult<Option<RevokeOutcome>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => pg::revoke(
                &mut *super::pg_conn(p)?,
                user_id,
                device_key_id,
                now,
                compromised_since,
            ),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => sqlite::revoke(
                &mut *super::sqlite_conn(p)?,
                user_id,
                device_key_id,
                now,
                compromised_since,
            ),
        }
    }

    /// Set `last_used_at` of the enrollment row `id`.
    pub fn touch_device_enrollment(&self, id: &str, now: OffsetDateTime) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => pg::touch(&mut *super::pg_conn(p)?, id, now),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => sqlite::touch(&mut *super::sqlite_conn(p)?, id, now),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{cascade, CascadeRow};
    use time::macros::datetime;
    use time::OffsetDateTime;

    fn row(key: &str, by: Option<&str>, at: OffsetDateTime) -> CascadeRow {
        CascadeRow {
            device_key_id: key.to_string(),
            enrolled_by_device_key_id: by.map(str::to_string),
            enrolled_at: at,
            revoked: false,
        }
    }

    fn ids(rows: &[CascadeRow], target: &str, since: OffsetDateTime) -> Vec<String> {
        cascade(rows, target, since)
            .into_iter()
            .map(|r| r.device_key_id.clone())
            .collect()
    }

    #[test]
    fn cascade_takes_the_time_only_for_the_first_level() {
        let t = datetime!(2026-12-10 00:00 UTC);
        let rows = [
            row("a", None, t - time::Duration::days(9)),
            row("b", Some("a"), t - time::Duration::days(1)),
            row("c", Some("a"), t),
            // Enrolled by C before the time: C was never trusted.
            row("d", Some("c"), t - time::Duration::days(2)),
            row("e", Some("d"), t + time::Duration::days(1)),
            row("f", Some("b"), t + time::Duration::days(1)),
        ];
        assert_eq!(ids(&rows, "a", t), vec!["c", "d", "e"]);
        assert!(ids(&rows, "a", t + time::Duration::days(5)).is_empty());
    }

    #[test]
    fn cascade_ends_on_a_loop_and_never_returns_the_target() {
        let t = datetime!(2026-12-10 00:00 UTC);
        // No service makes a loop, but bad data must not hang the revoke.
        let rows = [
            row("a", Some("c"), t),
            row("b", Some("a"), t),
            row("c", Some("b"), t),
        ];
        assert_eq!(ids(&rows, "a", t), vec!["b", "c"]);
    }

    #[test]
    fn cascade_is_breadth_first_in_row_order() {
        let t = datetime!(2026-12-10 00:00 UTC);
        let rows = [
            row("a", None, t),
            row("c1", Some("b1"), t),
            row("b1", Some("a"), t),
            row("b2", Some("a"), t),
            row("c2", Some("b2"), t),
            row("c3", Some("b1"), t),
        ];
        assert_eq!(ids(&rows, "a", t), vec!["b1", "b2", "c1", "c3", "c2"]);
    }

    /// A long chain and a wide tree. The cascade is linear, so this needs no
    /// time limit. The old quadratic scan took seconds for these sizes in a
    /// debug build.
    #[test]
    fn cascade_of_a_long_chain_and_a_wide_tree() {
        let t = datetime!(2026-12-10 00:00 UTC);
        const N: usize = 20_000;
        let keys: Vec<String> = (0..N).map(|i| format!("dk-{i}")).collect();
        let chain: Vec<CascadeRow> = (0..N)
            .map(|i| row(&keys[i], i.checked_sub(1).map(|p| keys[p].as_str()), t))
            .collect();
        let found = ids(&chain, "dk-0", t);
        assert_eq!(found.len(), N - 1);
        assert_eq!(found.first().map(String::as_str), Some("dk-1"));
        assert_eq!(found.last(), keys.last());

        let wide: Vec<CascadeRow> = (0..N)
            .map(|i| row(&keys[i], (i > 0).then_some("dk-0"), t))
            .collect();
        assert_eq!(ids(&wide, "dk-0", t), keys[1..].to_vec());
    }
}
