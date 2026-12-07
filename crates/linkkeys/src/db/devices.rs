//! Storage for device enrollment: the one-time enrollment tokens and the
//! enrolled device keys (`docs/device-enrollment-and-attestation.md`).
//!
//! Pure storage. No signing, no verification, no policy. The token table holds
//! only the SHA-256 of each token. `signed_enrollment` holds the exact CBOR of
//! the `SignedDeviceEnrollment` that the domain signed, and it is served
//! without a change.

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
}

/// The values of a new enrollment row. The token supplies the account and the
/// label.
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
    /// The token does not exist, is expired, or is used. Nothing changed.
    TokenUnusable,
    /// An enrollment with this `device_key_id` exists. Nothing changed: the
    /// token is not used.
    DuplicateDevice,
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
        finish, DeviceEnrollmentRecord, DeviceEnrollmentToken, EnrollmentOutcome,
        NewDeviceEnrollment, TxAbort,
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
            }
        }
    }

    fn uuid(s: &str) -> QueryResult<uuid::Uuid> {
        s.parse().map_err(|_| diesel::result::Error::NotFound)
    }

    /// Insert a token when the account holds fewer than `max_unused` unused,
    /// unexpired tokens. `Ok(None)` when the account is at the limit.
    #[allow(clippy::too_many_arguments)]
    pub fn insert_token_within_limit(
        conn: &mut PgConnection,
        user_id: &str,
        token_hash: &[u8],
        label: Option<&str>,
        created_by_device_key_id: Option<&str>,
        created_at: OffsetDateTime,
        expires_at: OffsetDateTime,
        max_unused: i64,
    ) -> QueryResult<Option<DeviceEnrollmentToken>> {
        let user_uuid = uuid(user_id)?;
        conn.transaction(|conn| {
            // Lock the account row, so concurrent calls count one at a time
            // and cannot go past the limit together.
            crate::schema::pg::users::table
                .find(user_uuid)
                .select(crate::schema::pg::users::id)
                .for_update()
                .first::<uuid::Uuid>(conn)?;
            let unused: i64 = device_enrollment_tokens::table
                .filter(device_enrollment_tokens::user_id.eq(user_uuid))
                .filter(device_enrollment_tokens::used_at.is_null())
                .filter(device_enrollment_tokens::expires_at.gt(created_at))
                .count()
                .get_result(conn)?;
            if unused >= max_unused {
                return Ok(None);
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
                .map(|row| Some(row.into()))
        })
    }

    pub fn delete_expired_tokens(
        conn: &mut PgConnection,
        now: OffsetDateTime,
    ) -> QueryResult<usize> {
        diesel::delete(
            device_enrollment_tokens::table.filter(device_enrollment_tokens::expires_at.le(now)),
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
    ) -> QueryResult<EnrollmentOutcome> {
        let Ok(token_uuid) = token_id.parse::<uuid::Uuid>() else {
            return Ok(EnrollmentOutcome::TokenUnusable);
        };
        finish(conn.transaction::<_, TxAbort, _>(|conn| {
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
            ))
            .get_results::<(uuid::Uuid, Option<String>)>(conn)?;
            let [(user_id, label)] = marked.as_slice() else {
                return Err(TxAbort::Outcome(EnrollmentOutcome::TokenUnusable));
            };
            let exists: i64 = device_enrollments::table
                .filter(device_enrollments::device_key_id.eq(new.device_key_id))
                .count()
                .get_result(conn)?;
            if exists > 0 {
                return Err(TxAbort::Outcome(EnrollmentOutcome::DuplicateDevice));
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

    pub fn revoke(
        conn: &mut PgConnection,
        user_id: &str,
        device_key_id: &str,
        now: OffsetDateTime,
    ) -> QueryResult<Option<OffsetDateTime>> {
        let Ok(user_uuid) = user_id.parse::<uuid::Uuid>() else {
            return Ok(None);
        };
        conn.transaction(|conn| {
            diesel::update(
                device_enrollments::table
                    .filter(device_enrollments::user_id.eq(user_uuid))
                    .filter(device_enrollments::device_key_id.eq(device_key_id))
                    .filter(device_enrollments::revoked_at.is_null()),
            )
            .set(device_enrollments::revoked_at.eq(Some(now)))
            .execute(conn)?;
            // A token that the device made must not outlive the device. If
            // it did, a person with a stolen device key could make tokens,
            // wait for the revocation, and then enroll a new device.
            diesel::delete(
                device_enrollment_tokens::table
                    .filter(device_enrollment_tokens::user_id.eq(user_uuid))
                    .filter(device_enrollment_tokens::created_by_device_key_id.eq(device_key_id))
                    .filter(device_enrollment_tokens::used_at.is_null()),
            )
            .execute(conn)?;
            device_enrollments::table
                .filter(device_enrollments::user_id.eq(user_uuid))
                .filter(device_enrollments::device_key_id.eq(device_key_id))
                .select(device_enrollments::revoked_at)
                .first::<Option<OffsetDateTime>>(conn)
                .optional()
                .map(Option::flatten)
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
        finish, DeviceEnrollmentRecord, DeviceEnrollmentToken, EnrollmentOutcome,
        NewDeviceEnrollment, TxAbort,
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
            }
        }
    }

    /// See the Postgres function.
    #[allow(clippy::too_many_arguments)]
    pub fn insert_token_within_limit(
        conn: &mut SqliteConnection,
        user_id: &str,
        token_hash: &[u8],
        label: Option<&str>,
        created_by_device_key_id: Option<&str>,
        created_at: OffsetDateTime,
        expires_at: OffsetDateTime,
        max_unused: i64,
    ) -> QueryResult<Option<DeviceEnrollmentToken>> {
        let created = created_at.to_db_text();
        conn.transaction(|conn| {
            let unused: i64 = device_enrollment_tokens::table
                .filter(device_enrollment_tokens::user_id.eq(user_id))
                .filter(device_enrollment_tokens::used_at.is_null())
                .filter(device_enrollment_tokens::expires_at.gt(&created))
                .count()
                .get_result(conn)?;
            if unused >= max_unused {
                return Ok(None);
            }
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
            device_enrollment_tokens::table
                .find(&id)
                .select(TokenRow::as_select())
                .first(conn)
                .map(|row| Some(row.into()))
        })
    }

    pub fn delete_expired_tokens(
        conn: &mut SqliteConnection,
        now: OffsetDateTime,
    ) -> QueryResult<usize> {
        diesel::delete(
            device_enrollment_tokens::table
                .filter(device_enrollment_tokens::expires_at.le(now.to_db_text())),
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
            let (user_id, label) = device_enrollment_tokens::table
                .find(token_id)
                .select((
                    device_enrollment_tokens::user_id,
                    device_enrollment_tokens::label,
                ))
                .first::<(String, Option<String>)>(conn)?;
            let exists: i64 = device_enrollments::table
                .filter(device_enrollments::device_key_id.eq(new.device_key_id))
                .count()
                .get_result(conn)?;
            if exists > 0 {
                return Err(TxAbort::Outcome(EnrollmentOutcome::DuplicateDevice));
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

    pub fn revoke(
        conn: &mut SqliteConnection,
        user_id: &str,
        device_key_id: &str,
        now: OffsetDateTime,
    ) -> QueryResult<Option<OffsetDateTime>> {
        conn.transaction(|conn| {
            diesel::update(
                device_enrollments::table
                    .filter(device_enrollments::user_id.eq(user_id))
                    .filter(device_enrollments::device_key_id.eq(device_key_id))
                    .filter(device_enrollments::revoked_at.is_null()),
            )
            .set(device_enrollments::revoked_at.eq(Some(now.to_db_text())))
            .execute(conn)?;
            // A token that the device made must not outlive the device. If
            // it did, a person with a stolen device key could make tokens,
            // wait for the revocation, and then enroll a new device.
            diesel::delete(
                device_enrollment_tokens::table
                    .filter(device_enrollment_tokens::user_id.eq(user_id))
                    .filter(device_enrollment_tokens::created_by_device_key_id.eq(device_key_id))
                    .filter(device_enrollment_tokens::used_at.is_null()),
            )
            .execute(conn)?;
            device_enrollments::table
                .filter(device_enrollments::user_id.eq(user_id))
                .filter(device_enrollments::device_key_id.eq(device_key_id))
                .select(device_enrollments::revoked_at)
                .first::<Option<String>>(conn)
                .optional()
                .map(|r| db_time::load_opt(r.flatten().as_deref()))
        })
    }

    pub fn touch(conn: &mut SqliteConnection, id: &str, now: OffsetDateTime) -> QueryResult<usize> {
        diesel::update(device_enrollments::table.find(id))
            .set(device_enrollments::last_used_at.eq(Some(now.to_db_text())))
            .execute(conn)
    }
}

impl DbPool {
    /// Store a new enrollment token for `user_id`, unless the account already
    /// holds `max_unused` unused, unexpired tokens. `Ok(None)` at the limit.
    #[allow(clippy::too_many_arguments)]
    pub fn insert_device_enrollment_token(
        &self,
        user_id: &str,
        token_hash: &[u8],
        label: Option<&str>,
        created_by_device_key_id: Option<&str>,
        created_at: OffsetDateTime,
        expires_at: OffsetDateTime,
        max_unused: i64,
    ) -> QueryResult<Option<DeviceEnrollmentToken>> {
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
                max_unused,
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
                max_unused,
            ),
        }
    }

    /// Delete every token that expired at or before `now`, used or not.
    pub fn delete_expired_device_enrollment_tokens(
        &self,
        now: OffsetDateTime,
    ) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => pg::delete_expired_tokens(&mut *super::pg_conn(p)?, now),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => sqlite::delete_expired_tokens(&mut *super::sqlite_conn(p)?, now),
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
    /// unexpired), refuse a `device_key_id` that exists, and store the row
    /// for the account of the token, with the label of the token.
    pub fn complete_device_enrollment(
        &self,
        token_id: &str,
        now: OffsetDateTime,
        new: &NewDeviceEnrollment<'_>,
    ) -> QueryResult<EnrollmentOutcome> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                pg::complete_enrollment(&mut *super::pg_conn(p)?, token_id, now, new)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                sqlite::complete_enrollment(&mut *super::sqlite_conn(p)?, token_id, now, new)
            }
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

    /// Revoke the device `device_key_id` of `user_id`. Revocation is
    /// permanent: a revoked row keeps its first `revoked_at`. Returns the
    /// `revoked_at` of the row, or `None` when `user_id` has no such device.
    pub fn revoke_device_enrollment(
        &self,
        user_id: &str,
        device_key_id: &str,
        now: OffsetDateTime,
    ) -> QueryResult<Option<OffsetDateTime>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                pg::revoke(&mut *super::pg_conn(p)?, user_id, device_key_id, now)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                sqlite::revoke(&mut *super::sqlite_conn(p)?, user_id, device_key_id, now)
            }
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
