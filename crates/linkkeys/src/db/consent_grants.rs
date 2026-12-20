//! Persistence for consent grants. One grant per (user, audience,
//! application): `upsert` replaces any existing grant for that key within a
//! transaction (a new decision of the user, a new id), `renew` gives the
//! active grant a new expiry and signature in place (a sign-in from the saved
//! approval, the same id), and `find_active` returns the current
//! non-revoked, non-expired grant if any.
//!
//! `app` is `(subject_user_id, application_id)` of the audience's application,
//! or `None` for a grant that covers requests with no application. `None`
//! matches only rows whose application columns are NULL: a no-application
//! grant never stands in for an application, and the reverse.

use super::{DbPool, QueryResult};

/// The application key of a grant: `(subject_user_id, application_id)`.
pub type GrantApp<'a> = Option<(&'a str, &'a str)>;

/// The result of [`DbPool::revoke_consent_grant_for_user`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantRevoke {
    /// The stored `revoked_at`. A grant that was already revoked keeps its
    /// first time.
    pub revoked_at: time::OffsetDateTime,
    /// True when this call set `revoked_at`. False when it was already set.
    pub revoked_now: bool,
    /// The audience (relying party) of the grant.
    pub audience: String,
    /// The application id of the grant, `None` for a grant with no
    /// application.
    pub application_id: Option<String>,
}

impl GrantRevoke {
    fn from_row(row: super::models::ConsentGrantRow, revoked_now: bool) -> Option<Self> {
        Some(Self {
            revoked_at: row.revoked_at?,
            revoked_now,
            audience: row.audience,
            application_id: row.app_application_id,
        })
    }
}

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
    /// time keeps it. Returns what the revoke found, read in the same
    /// transaction, or `None` when `user_id` has no grant with that id (also
    /// for an id that is not a UUID). The row stays until the next consent
    /// for the same audience and application replaces it.
    pub fn revoke_consent_grant_for_user(
        &self,
        user_id: &str,
        grant_id: &str,
        now: time::OffsetDateTime,
    ) -> QueryResult<Option<GrantRevoke>> {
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
    /// The new grant has a new id. Only a new decision of the user writes
    /// with this function; a sign-in from the saved approval uses [`renew`].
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
    ) -> QueryResult<()> {
        conn.transaction(|conn| {
            let existing: Vec<uuid::Uuid> = for_key(user_id, audience, app)
                .select(consent_grants::id)
                .load(conn)?;
            diesel::delete(consent_grants::table.filter(consent_grants::id.eq_any(existing)))
                .execute(conn)?;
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
        })
    }

    /// Renew grant `id` of `user_id` in place: write the claim lists, the
    /// offered terms, the signed grant (signed over these lists and this
    /// id), the issue time and the expiry. The id does not change. One
    /// guarded `UPDATE`, a compare-and-swap: it changes the row only when
    /// the grant is not revoked, not expired at `now`, and its stored signed
    /// grant is still `expected_signed_grant` (the bytes the sign-in read).
    /// So a change that another sign-in made after the read (for example a
    /// narrowing of the lists) is never overwritten. `false`: nothing
    /// changed.
    ///
    /// The lists and the signature are written together, so the stored lists
    /// always match the stored signature, also when two renewals race.
    ///
    /// PostgreSQL checks the guard again on the committed row when the
    /// `UPDATE` waited for a lock. So a revocation that commits first makes
    /// the renewal change nothing, and a renewal that commits first leaves
    /// the same id for the revocation to find.
    #[allow(clippy::too_many_arguments)]
    pub fn renew(
        conn: &mut diesel::PgConnection,
        id: uuid::Uuid,
        user_id: uuid::Uuid,
        claim_types_json: &str,
        requested_types_json: &str,
        signed_grant: &[u8],
        offered_claims: Option<&[u8]>,
        issued_at: time::OffsetDateTime,
        expires_at: time::OffsetDateTime,
        now: time::OffsetDateTime,
        expected_signed_grant: &[u8],
    ) -> QueryResult<bool> {
        let updated = diesel::update(
            consent_grants::table
                .filter(consent_grants::id.eq(id))
                .filter(consent_grants::user_id.eq(user_id))
                .filter(consent_grants::revoked_at.is_null())
                .filter(consent_grants::expires_at.gt(now))
                .filter(consent_grants::signed_grant.eq(expected_signed_grant.to_vec())),
        )
        .set((
            consent_grants::claim_types.eq(claim_types_json),
            consent_grants::requested_types.eq(requested_types_json),
            consent_grants::signed_grant.eq(signed_grant.to_vec()),
            consent_grants::offered_claims.eq(offered_claims.map(|b| b.to_vec())),
            consent_grants::issued_at.eq(issued_at),
            consent_grants::expires_at.eq(expires_at),
        ))
        .execute(conn)?;
        Ok(updated == 1)
    }

    /// Give grant `id` of `user_id` a new signed grant, issue time and expiry,
    /// and nothing else: the claim lists and the offered terms stay. A
    /// compare-and-swap: the `UPDATE` changes the row only when the grant is
    /// not revoked, not expired at `now`, and its stored signed grant is
    /// still `expected_signed_grant`. The same signed grant means the same
    /// claim lists, so a new signature over the lists that were read matches
    /// the stored lists. `false`: nothing changed.
    #[allow(clippy::too_many_arguments)]
    pub fn renew_signature(
        conn: &mut diesel::PgConnection,
        id: uuid::Uuid,
        user_id: uuid::Uuid,
        signed_grant: &[u8],
        issued_at: time::OffsetDateTime,
        expires_at: time::OffsetDateTime,
        now: time::OffsetDateTime,
        expected_signed_grant: &[u8],
    ) -> QueryResult<bool> {
        let updated = diesel::update(
            consent_grants::table
                .filter(consent_grants::id.eq(id))
                .filter(consent_grants::user_id.eq(user_id))
                .filter(consent_grants::revoked_at.is_null())
                .filter(consent_grants::expires_at.gt(now))
                .filter(consent_grants::signed_grant.eq(expected_signed_grant.to_vec())),
        )
        .set((
            consent_grants::signed_grant.eq(signed_grant.to_vec()),
            consent_grants::issued_at.eq(issued_at),
            consent_grants::expires_at.eq(expires_at),
        ))
        .execute(conn)?;
        Ok(updated == 1)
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
    /// read the row. `None`: no such grant for this user.
    pub fn revoke_for_user(
        conn: &mut diesel::PgConnection,
        user_id: uuid::Uuid,
        id: uuid::Uuid,
        now: time::OffsetDateTime,
    ) -> QueryResult<Option<super::GrantRevoke>> {
        conn.transaction(|conn| {
            let updated = diesel::update(
                consent_grants::table
                    .filter(consent_grants::id.eq(id))
                    .filter(consent_grants::user_id.eq(user_id))
                    .filter(consent_grants::revoked_at.is_null()),
            )
            .set(consent_grants::revoked_at.eq(Some(now)))
            .execute(conn)?;
            let row = consent_grants::table
                .filter(consent_grants::id.eq(id))
                .filter(consent_grants::user_id.eq(user_id))
                .select(ConsentGrantDbRow::as_select())
                .first::<ConsentGrantDbRow>(conn)
                .optional()?;
            Ok(row.and_then(|row| super::GrantRevoke::from_row(row.into(), updated == 1)))
        })
    }

    /// Replace the stored `CBOR(SignedConsentGrant)` of one grant, only when
    /// it still holds `expected` (the bytes the caller read). Returns false
    /// when it holds other bytes: a newer signature is stored.
    pub fn update_signed_grant(
        conn: &mut diesel::PgConnection,
        id: uuid::Uuid,
        signed_grant: &[u8],
        expected: &[u8],
    ) -> QueryResult<bool> {
        let updated = diesel::update(
            consent_grants::table
                .filter(consent_grants::id.eq(id))
                .filter(consent_grants::signed_grant.eq(expected.to_vec())),
        )
        .set(consent_grants::signed_grant.eq(signed_grant.to_vec()))
        .execute(conn)?;
        Ok(updated == 1)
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

    /// Replace any existing grant for (user_id, audience, app) with this one.
    /// See the PostgreSQL `upsert`.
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
    ) -> QueryResult<()> {
        conn.transaction(|conn| {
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
            Ok(())
        })
    }

    /// Renew grant `id` of `user_id` in place with one guarded `UPDATE`, a
    /// compare-and-swap on the signed grant. See the PostgreSQL `renew`. SQLite has one writer at a time, so the guard
    /// and the write are one step. `now` is an RFC3339 string.
    #[allow(clippy::too_many_arguments)]
    pub fn renew(
        conn: &mut diesel::SqliteConnection,
        id: &str,
        user_id: &str,
        claim_types_json: &str,
        requested_types_json: &str,
        signed_grant: &[u8],
        offered_claims: Option<&[u8]>,
        issued_at: &str,
        expires_at: &str,
        now: &str,
        expected_signed_grant: &[u8],
    ) -> QueryResult<bool> {
        let updated = diesel::update(
            consent_grants::table
                .filter(consent_grants::id.eq(id))
                .filter(consent_grants::user_id.eq(user_id))
                .filter(consent_grants::revoked_at.is_null())
                .filter(consent_grants::expires_at.gt(now))
                .filter(consent_grants::signed_grant.eq(expected_signed_grant.to_vec())),
        )
        .set((
            consent_grants::claim_types.eq(claim_types_json),
            consent_grants::requested_types.eq(requested_types_json),
            consent_grants::signed_grant.eq(signed_grant.to_vec()),
            consent_grants::offered_claims.eq(offered_claims.map(|b| b.to_vec())),
            consent_grants::issued_at.eq(issued_at),
            consent_grants::expires_at.eq(expires_at),
        ))
        .execute(conn)?;
        Ok(updated == 1)
    }

    /// The compare-and-swap renewal of the signature and the times only. See
    /// the PostgreSQL `renew_signature`.
    #[allow(clippy::too_many_arguments)]
    pub fn renew_signature(
        conn: &mut diesel::SqliteConnection,
        id: &str,
        user_id: &str,
        signed_grant: &[u8],
        issued_at: &str,
        expires_at: &str,
        now: &str,
        expected_signed_grant: &[u8],
    ) -> QueryResult<bool> {
        let updated = diesel::update(
            consent_grants::table
                .filter(consent_grants::id.eq(id))
                .filter(consent_grants::user_id.eq(user_id))
                .filter(consent_grants::revoked_at.is_null())
                .filter(consent_grants::expires_at.gt(now))
                .filter(consent_grants::signed_grant.eq(expected_signed_grant.to_vec())),
        )
        .set((
            consent_grants::signed_grant.eq(signed_grant.to_vec()),
            consent_grants::issued_at.eq(issued_at),
            consent_grants::expires_at.eq(expires_at),
        ))
        .execute(conn)?;
        Ok(updated == 1)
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
    ) -> QueryResult<Option<super::GrantRevoke>> {
        conn.transaction(|conn| {
            let updated = diesel::update(
                consent_grants::table
                    .filter(consent_grants::id.eq(id))
                    .filter(consent_grants::user_id.eq(user_id))
                    .filter(consent_grants::revoked_at.is_null()),
            )
            .set(consent_grants::revoked_at.eq(Some(now)))
            .execute(conn)?;
            let row = consent_grants::table
                .filter(consent_grants::id.eq(id))
                .filter(consent_grants::user_id.eq(user_id))
                .select(ConsentGrantDbRow::as_select())
                .first::<ConsentGrantDbRow>(conn)
                .optional()?;
            Ok(row.and_then(|row| super::GrantRevoke::from_row(row.into(), updated == 1)))
        })
    }

    pub fn update_signed_grant(
        conn: &mut diesel::SqliteConnection,
        id: &str,
        signed_grant: &[u8],
        expected: &[u8],
    ) -> QueryResult<bool> {
        let updated = diesel::update(
            consent_grants::table
                .filter(consent_grants::id.eq(id))
                .filter(consent_grants::signed_grant.eq(expected.to_vec())),
        )
        .set(consent_grants::signed_grant.eq(signed_grant.to_vec()))
        .execute(conn)?;
        Ok(updated == 1)
    }
}
