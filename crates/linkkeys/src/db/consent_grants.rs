//! Persistence for consent grants. One active grant per (user, audience,
//! application): `upsert` replaces any existing grant for that key within a
//! transaction, and `find_active` returns the current non-revoked,
//! non-expired grant if any.
//!
//! `app` is `(subject_user_id, application_id)` of the audience's application,
//! or `None` for a grant that covers requests with no application. `None`
//! matches only rows whose application columns are NULL: a no-application
//! grant never stands in for an application, and the reverse.

use super::{DbPool, QueryResult};

/// The application key of a grant: `(subject_user_id, application_id)`.
pub type GrantApp<'a> = Option<(&'a str, &'a str)>;

/// List and revoke for one account ("saved approvals",
/// `services::saved_approvals`).
impl DbPool {
    /// The current consent grants of `user_id` (not revoked, not expired),
    /// newest first. An id that is not a UUID has no grants.
    pub fn list_active_consent_grants_for_user(
        &self,
        user_id: &str,
        now: time::OffsetDateTime,
    ) -> QueryResult<Vec<super::models::ConsentGrantRow>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let Ok(uid) = user_id.parse::<uuid::Uuid>() else {
                    return Ok(Vec::new());
                };
                pg::list_active_for_user(&mut *super::pg_conn(p)?, uid, now)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                use super::db_time::DbText as _;
                sqlite::list_active_for_user(
                    &mut *super::sqlite_conn(p)?,
                    user_id,
                    &now.to_db_text(),
                )
            }
        }
    }

    /// Revoke grant `grant_id` of `user_id`. A grant that has a revocation
    /// time keeps it. Returns the stored revocation time, or `None` when
    /// `user_id` has no grant with that id (also for an id that is not a
    /// UUID). The row stays until the next consent for the same audience and
    /// application replaces it.
    pub fn revoke_consent_grant_for_user(
        &self,
        user_id: &str,
        grant_id: &str,
        now: time::OffsetDateTime,
    ) -> QueryResult<Option<time::OffsetDateTime>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let (Ok(uid), Ok(id)) = (
                    user_id.parse::<uuid::Uuid>(),
                    grant_id.parse::<uuid::Uuid>(),
                ) else {
                    return Ok(None);
                };
                pg::revoke_for_user(&mut *super::pg_conn(p)?, uid, id, now)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                use super::db_time::DbText as _;
                sqlite::revoke_for_user(
                    &mut *super::sqlite_conn(p)?,
                    user_id,
                    grant_id,
                    &now.to_db_text(),
                )
            }
        }
    }
}

#[cfg(feature = "postgres")]
pub mod pg {
    use diesel::pg::Pg;
    use diesel::prelude::*;

    use super::GrantApp;
    use crate::db::models::pg::{ConsentGrantDbRow, NewConsentGrantDbRow};
    use crate::db::models::ConsentGrantRow;
    use crate::schema::pg::consent_grants;

    fn for_key<'a>(
        user_id: uuid::Uuid,
        audience: &'a str,
        app: GrantApp<'a>,
    ) -> consent_grants::BoxedQuery<'a, Pg> {
        let query = consent_grants::table
            .filter(consent_grants::user_id.eq(user_id))
            .filter(consent_grants::audience.eq(audience))
            .into_boxed();
        match app {
            Some((subject_user_id, application_id)) => query
                .filter(consent_grants::app_subject_user_id.eq(subject_user_id))
                .filter(consent_grants::app_application_id.eq(application_id)),
            None => query
                .filter(consent_grants::app_subject_user_id.is_null())
                .filter(consent_grants::app_application_id.is_null()),
        }
    }

    /// Replace any existing grant for (user_id, audience, app) with this one.
    ///
    /// With `only_if_active` (the time now), the replace happens only when a
    /// grant that is not revoked and not expired is there; otherwise nothing
    /// changes and the answer is `false`. A sign-in that uses the saved
    /// approval renews it this way, so a revocation that came after the
    /// sign-in read the approval is not lost. The `DELETE ... RETURNING`
    /// reads the committed row, so the check and the replace are one step.
    #[allow(clippy::too_many_arguments)]
    pub fn upsert(
        conn: &mut diesel::PgConnection,
        id: uuid::Uuid,
        user_id: uuid::Uuid,
        subject_domain: &str,
        audience: &str,
        app: GrantApp<'_>,
        claim_types_json: &str,
        requested_types_json: &str,
        signed_grant: &[u8],
        offered_claims: Option<&[u8]>,
        issued_at: time::OffsetDateTime,
        expires_at: time::OffsetDateTime,
        only_if_active: Option<time::OffsetDateTime>,
    ) -> QueryResult<bool> {
        let replaced = conn.transaction(|conn| {
            let existing: Vec<uuid::Uuid> = for_key(user_id, audience, app)
                .select(consent_grants::id)
                .load(conn)?;
            let removed: Vec<(Option<time::OffsetDateTime>, time::OffsetDateTime)> =
                diesel::delete(consent_grants::table.filter(consent_grants::id.eq_any(existing)))
                    .returning((consent_grants::revoked_at, consent_grants::expires_at))
                    .get_results(conn)?;
            if let Some(now) = only_if_active {
                let had_active = removed
                    .iter()
                    .any(|(revoked_at, expires_at)| revoked_at.is_none() && *expires_at > now);
                if !had_active {
                    // Put the removed rows back.
                    return Err(diesel::result::Error::RollbackTransaction);
                }
            }
            let new_row = NewConsentGrantDbRow {
                id,
                user_id,
                subject_domain: subject_domain.to_string(),
                audience: audience.to_string(),
                claim_types: claim_types_json.to_string(),
                requested_types: requested_types_json.to_string(),
                signed_grant: signed_grant.to_vec(),
                offered_claims: offered_claims.map(|b| b.to_vec()),
                issued_at,
                expires_at,
                app_subject_user_id: app.map(|(s, _)| s.to_string()),
                app_application_id: app.map(|(_, a)| a.to_string()),
            };
            diesel::insert_into(consent_grants::table)
                .values(&new_row)
                .execute(conn)?;
            Ok(())
        });
        match replaced {
            Ok(()) => Ok(true),
            Err(diesel::result::Error::RollbackTransaction) if only_if_active.is_some() => {
                Ok(false)
            }
            Err(e) => Err(e),
        }
    }

    /// The current valid grant for (user_id, audience, app): not revoked, not
    /// expired.
    pub fn find_active(
        conn: &mut diesel::PgConnection,
        user_id: uuid::Uuid,
        audience: &str,
        app: GrantApp<'_>,
        now: time::OffsetDateTime,
    ) -> QueryResult<Option<ConsentGrantRow>> {
        let row = for_key(user_id, audience, app)
            .filter(consent_grants::revoked_at.is_null())
            .filter(consent_grants::expires_at.gt(now))
            .select(ConsentGrantDbRow::as_select())
            .first::<ConsentGrantDbRow>(conn)
            .optional()?;
        Ok(row.map(Into::into))
    }

    /// True when any current grant exists for (user_id, audience), for any
    /// application or none.
    pub fn any_active(
        conn: &mut diesel::PgConnection,
        user_id: uuid::Uuid,
        audience: &str,
        now: time::OffsetDateTime,
    ) -> QueryResult<bool> {
        diesel::select(diesel::dsl::exists(
            consent_grants::table
                .filter(consent_grants::user_id.eq(user_id))
                .filter(consent_grants::audience.eq(audience))
                .filter(consent_grants::revoked_at.is_null())
                .filter(consent_grants::expires_at.gt(now)),
        ))
        .get_result(conn)
    }

    /// Every current grant of every user: not revoked, not expired.
    pub fn list_active_all(
        conn: &mut diesel::PgConnection,
        now: time::OffsetDateTime,
    ) -> QueryResult<Vec<ConsentGrantRow>> {
        consent_grants::table
            .filter(consent_grants::revoked_at.is_null())
            .filter(consent_grants::expires_at.gt(now))
            .order(consent_grants::issued_at.asc())
            .select(ConsentGrantDbRow::as_select())
            .load::<ConsentGrantDbRow>(conn)
            .map(|rows| rows.into_iter().map(Into::into).collect())
    }

    /// The current grants of one user (not revoked, not expired), newest
    /// first.
    pub fn list_active_for_user(
        conn: &mut diesel::PgConnection,
        user_id: uuid::Uuid,
        now: time::OffsetDateTime,
    ) -> QueryResult<Vec<ConsentGrantRow>> {
        consent_grants::table
            .filter(consent_grants::user_id.eq(user_id))
            .filter(consent_grants::revoked_at.is_null())
            .filter(consent_grants::expires_at.gt(now))
            .order((consent_grants::issued_at.desc(), consent_grants::id.desc()))
            .select(ConsentGrantDbRow::as_select())
            .load::<ConsentGrantDbRow>(conn)
            .map(|rows| rows.into_iter().map(Into::into).collect())
    }

    /// Set `revoked_at` of grant `id` of `user_id` when it is not set, then
    /// return the stored `revoked_at`. `None`: no such grant for this user.
    pub fn revoke_for_user(
        conn: &mut diesel::PgConnection,
        user_id: uuid::Uuid,
        id: uuid::Uuid,
        now: time::OffsetDateTime,
    ) -> QueryResult<Option<time::OffsetDateTime>> {
        conn.transaction(|conn| {
            diesel::update(
                consent_grants::table
                    .filter(consent_grants::id.eq(id))
                    .filter(consent_grants::user_id.eq(user_id))
                    .filter(consent_grants::revoked_at.is_null()),
            )
            .set(consent_grants::revoked_at.eq(Some(now)))
            .execute(conn)?;
            consent_grants::table
                .filter(consent_grants::id.eq(id))
                .filter(consent_grants::user_id.eq(user_id))
                .select(consent_grants::revoked_at)
                .first::<Option<time::OffsetDateTime>>(conn)
                .optional()
                .map(Option::flatten)
        })
    }

    /// Replace the stored `CBOR(SignedConsentGrant)` of one grant.
    pub fn update_signed_grant(
        conn: &mut diesel::PgConnection,
        id: uuid::Uuid,
        signed_grant: &[u8],
    ) -> QueryResult<usize> {
        diesel::update(consent_grants::table.find(id))
            .set(consent_grants::signed_grant.eq(signed_grant.to_vec()))
            .execute(conn)
    }
}

#[cfg(feature = "sqlite")]
pub mod sqlite {
    use diesel::prelude::*;
    use diesel::sqlite::Sqlite;

    use super::GrantApp;
    use crate::db::models::sqlite::{ConsentGrantDbRow, NewConsentGrantDbRow};
    use crate::db::models::ConsentGrantRow;
    use crate::schema::sqlite::consent_grants;

    fn for_key<'a>(
        user_id: &'a str,
        audience: &'a str,
        app: GrantApp<'a>,
    ) -> consent_grants::BoxedQuery<'a, Sqlite> {
        let query = consent_grants::table
            .filter(consent_grants::user_id.eq(user_id))
            .filter(consent_grants::audience.eq(audience))
            .into_boxed();
        match app {
            Some((subject_user_id, application_id)) => query
                .filter(consent_grants::app_subject_user_id.eq(subject_user_id))
                .filter(consent_grants::app_application_id.eq(application_id)),
            None => query
                .filter(consent_grants::app_subject_user_id.is_null())
                .filter(consent_grants::app_application_id.is_null()),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn upsert(
        conn: &mut diesel::SqliteConnection,
        id: &str,
        user_id: &str,
        subject_domain: &str,
        audience: &str,
        app: GrantApp<'_>,
        claim_types_json: &str,
        requested_types_json: &str,
        signed_grant: &[u8],
        offered_claims: Option<&[u8]>,
        issued_at: &str,
        expires_at: &str,
        only_if_active: Option<&str>,
    ) -> QueryResult<bool> {
        // One transaction for the check and the replace. If a revocation is
        // committed between the two, SQLite refuses the write of this
        // transaction (its read is then out of date), so the revocation is
        // never written over: the sign-in fails and can be tried again.
        conn.transaction(|conn| {
            if let Some(now) = only_if_active {
                let active: i64 = for_key(user_id, audience, app)
                    .filter(consent_grants::revoked_at.is_null())
                    .filter(consent_grants::expires_at.gt(now))
                    .count()
                    .get_result(conn)?;
                if active == 0 {
                    return Ok(false);
                }
            }
            let existing: Vec<String> = for_key(user_id, audience, app)
                .select(consent_grants::id)
                .load(conn)?;
            diesel::delete(consent_grants::table.filter(consent_grants::id.eq_any(existing)))
                .execute(conn)?;
            let new_row = NewConsentGrantDbRow {
                id: id.to_string(),
                user_id: user_id.to_string(),
                subject_domain: subject_domain.to_string(),
                audience: audience.to_string(),
                claim_types: claim_types_json.to_string(),
                requested_types: requested_types_json.to_string(),
                signed_grant: signed_grant.to_vec(),
                offered_claims: offered_claims.map(|b| b.to_vec()),
                issued_at: issued_at.to_string(),
                expires_at: expires_at.to_string(),
                app_subject_user_id: app.map(|(s, _)| s.to_string()),
                app_application_id: app.map(|(_, a)| a.to_string()),
            };
            diesel::insert_into(consent_grants::table)
                .values(&new_row)
                .execute(conn)?;
            Ok(true)
        })
    }

    /// `now` is an RFC3339 string; expiry comparison is lexicographic, which is
    /// correct for RFC3339 timestamps stored as text.
    pub fn find_active(
        conn: &mut diesel::SqliteConnection,
        user_id: &str,
        audience: &str,
        app: GrantApp<'_>,
        now: &str,
    ) -> QueryResult<Option<ConsentGrantRow>> {
        let row = for_key(user_id, audience, app)
            .filter(consent_grants::revoked_at.is_null())
            .filter(consent_grants::expires_at.gt(now))
            .select(ConsentGrantDbRow::as_select())
            .first::<ConsentGrantDbRow>(conn)
            .optional()?;
        Ok(row.map(Into::into))
    }

    pub fn any_active(
        conn: &mut diesel::SqliteConnection,
        user_id: &str,
        audience: &str,
        now: &str,
    ) -> QueryResult<bool> {
        diesel::select(diesel::dsl::exists(
            consent_grants::table
                .filter(consent_grants::user_id.eq(user_id))
                .filter(consent_grants::audience.eq(audience))
                .filter(consent_grants::revoked_at.is_null())
                .filter(consent_grants::expires_at.gt(now)),
        ))
        .get_result(conn)
    }

    pub fn list_active_all(
        conn: &mut diesel::SqliteConnection,
        now: &str,
    ) -> QueryResult<Vec<ConsentGrantRow>> {
        consent_grants::table
            .filter(consent_grants::revoked_at.is_null())
            .filter(consent_grants::expires_at.gt(now))
            .order(consent_grants::issued_at.asc())
            .select(ConsentGrantDbRow::as_select())
            .load::<ConsentGrantDbRow>(conn)
            .map(|rows| rows.into_iter().map(Into::into).collect())
    }

    pub fn list_active_for_user(
        conn: &mut diesel::SqliteConnection,
        user_id: &str,
        now: &str,
    ) -> QueryResult<Vec<ConsentGrantRow>> {
        consent_grants::table
            .filter(consent_grants::user_id.eq(user_id))
            .filter(consent_grants::revoked_at.is_null())
            .filter(consent_grants::expires_at.gt(now))
            .order((consent_grants::issued_at.desc(), consent_grants::id.desc()))
            .select(ConsentGrantDbRow::as_select())
            .load::<ConsentGrantDbRow>(conn)
            .map(|rows| rows.into_iter().map(Into::into).collect())
    }

    pub fn revoke_for_user(
        conn: &mut diesel::SqliteConnection,
        user_id: &str,
        id: &str,
        now: &str,
    ) -> QueryResult<Option<time::OffsetDateTime>> {
        conn.transaction(|conn| {
            diesel::update(
                consent_grants::table
                    .filter(consent_grants::id.eq(id))
                    .filter(consent_grants::user_id.eq(user_id))
                    .filter(consent_grants::revoked_at.is_null()),
            )
            .set(consent_grants::revoked_at.eq(Some(now)))
            .execute(conn)?;
            consent_grants::table
                .filter(consent_grants::id.eq(id))
                .filter(consent_grants::user_id.eq(user_id))
                .select(consent_grants::revoked_at)
                .first::<Option<String>>(conn)
                .optional()
                .map(|r| crate::db::db_time::load_opt(r.flatten().as_deref()))
        })
    }

    pub fn update_signed_grant(
        conn: &mut diesel::SqliteConnection,
        id: &str,
        signed_grant: &[u8],
    ) -> QueryResult<usize> {
        diesel::update(consent_grants::table.find(id))
            .set(consent_grants::signed_grant.eq(signed_grant.to_vec()))
            .execute(conn)
    }
}
