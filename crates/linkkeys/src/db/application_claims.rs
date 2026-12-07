//! Persistence for application claims: the application claim-type registry
//! (`application_claim_types`) and one stored value for each (account,
//! application id, claim type) (`application_claims`). Storage only. The
//! subject rules, the value rules, and the signing are in
//! `crate::services::application_claims`.
//!
//! `signed_claim` holds the CBOR of the current signed `ApplicationClaim`.
//! A renewal replaces it only when the stored bytes did not change since the
//! caller read them (compare and swap), so concurrent readers cannot write
//! over a newer value.

use time::OffsetDateTime;

use super::{DbPool, QueryResult};

/// The `completed_seeds` row of the default application claim-type seed.
pub const APPLICATION_CLAIM_TYPES_SEED: &str = "application_claim_types";

/// One entry of the application claim-type registry. `value_type` and
/// `set_by` are the CSIL labels.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationClaimTypeRecord {
    pub claim_type: String,
    pub label: String,
    pub description: String,
    pub value_type: String,
    pub max_bytes: i32,
    pub set_by: String,
}

/// One stored application claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplicationClaimRecord {
    pub id: String,
    pub subject_user_id: String,
    pub application_id: String,
    pub claim_type: String,
    pub claim_value: Vec<u8>,
    pub signed_claim: Vec<u8>,
    pub attested_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
    pub set_by_user_id: Option<String>,
}

/// The values to write for one application claim.
#[derive(Debug, Clone)]
pub struct NewApplicationClaim<'a> {
    /// The row id for a new row. An existing row keeps its id.
    pub id: &'a str,
    pub subject_user_id: &'a str,
    pub application_id: &'a str,
    pub claim_type: &'a str,
    pub claim_value: &'a [u8],
    pub signed_claim: &'a [u8],
    pub attested_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
    pub set_by_user_id: Option<&'a str>,
}

/// A new signed copy of a stored claim.
#[derive(Debug, Clone)]
pub struct RenewedApplicationClaim<'a> {
    pub id: &'a str,
    /// The stored bytes that the caller read. The update happens only when
    /// they are still the stored bytes.
    pub previous_signed_claim: &'a [u8],
    pub signed_claim: &'a [u8],
    pub attested_at: OffsetDateTime,
    pub expires_at: OffsetDateTime,
}

#[cfg(feature = "postgres")]
pub mod pg {
    use diesel::prelude::*;
    use diesel::PgConnection;

    use super::{
        ApplicationClaimRecord, ApplicationClaimTypeRecord, NewApplicationClaim,
        RenewedApplicationClaim,
    };
    use crate::schema::pg::{
        application_claim_types, application_claims, application_instances, completed_seeds,
    };

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = application_claim_types)]
    struct TypeRow {
        claim_type: String,
        label: String,
        description: String,
        value_type: String,
        max_bytes: i32,
        set_by: String,
    }

    impl From<TypeRow> for ApplicationClaimTypeRecord {
        fn from(r: TypeRow) -> Self {
            Self {
                claim_type: r.claim_type,
                label: r.label,
                description: r.description,
                value_type: r.value_type,
                max_bytes: r.max_bytes,
                set_by: r.set_by,
            }
        }
    }

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = application_claims)]
    struct ClaimRow {
        id: uuid::Uuid,
        subject_user_id: uuid::Uuid,
        application_id: String,
        claim_type: String,
        claim_value: Vec<u8>,
        signed_claim: Vec<u8>,
        attested_at: time::OffsetDateTime,
        expires_at: time::OffsetDateTime,
        set_by_user_id: Option<uuid::Uuid>,
    }

    impl From<ClaimRow> for ApplicationClaimRecord {
        fn from(r: ClaimRow) -> Self {
            Self {
                id: r.id.to_string(),
                subject_user_id: r.subject_user_id.to_string(),
                application_id: r.application_id,
                claim_type: r.claim_type,
                claim_value: r.claim_value,
                signed_claim: r.signed_claim,
                attested_at: r.attested_at,
                expires_at: r.expires_at,
                set_by_user_id: r.set_by_user_id.map(|id| id.to_string()),
            }
        }
    }

    fn parse_uuid(s: &str) -> QueryResult<uuid::Uuid> {
        s.parse().map_err(|_| diesel::result::Error::NotFound)
    }

    pub fn list_types(conn: &mut PgConnection) -> QueryResult<Vec<ApplicationClaimTypeRecord>> {
        application_claim_types::table
            .order(application_claim_types::claim_type.asc())
            .select(TypeRow::as_select())
            .load::<TypeRow>(conn)
            .map(|rows| rows.into_iter().map(Into::into).collect())
    }

    pub fn find_type(
        conn: &mut PgConnection,
        claim_type: &str,
    ) -> QueryResult<Option<ApplicationClaimTypeRecord>> {
        application_claim_types::table
            .find(claim_type)
            .select(TypeRow::as_select())
            .first::<TypeRow>(conn)
            .optional()
            .map(|o| o.map(Into::into))
    }

    pub fn upsert_type(
        conn: &mut PgConnection,
        record: &ApplicationClaimTypeRecord,
    ) -> QueryResult<usize> {
        let now = liblinkkeys::timestamp::now_whole_milliseconds();
        diesel::insert_into(application_claim_types::table)
            .values((
                application_claim_types::claim_type.eq(&record.claim_type),
                application_claim_types::label.eq(&record.label),
                application_claim_types::description.eq(&record.description),
                application_claim_types::value_type.eq(&record.value_type),
                application_claim_types::max_bytes.eq(record.max_bytes),
                application_claim_types::set_by.eq(&record.set_by),
                application_claim_types::created_at.eq(now),
                application_claim_types::updated_at.eq(now),
            ))
            .on_conflict(application_claim_types::claim_type)
            .do_update()
            .set((
                application_claim_types::label.eq(&record.label),
                application_claim_types::description.eq(&record.description),
                application_claim_types::value_type.eq(&record.value_type),
                application_claim_types::max_bytes.eq(record.max_bytes),
                application_claim_types::set_by.eq(&record.set_by),
                application_claim_types::updated_at.eq(now),
            ))
            .execute(conn)
    }

    /// Insert `defaults` only when the registry is empty. Returns how many
    /// rows were inserted.
    pub fn seed_types_once(
        conn: &mut PgConnection,
        defaults: &[ApplicationClaimTypeRecord],
    ) -> QueryResult<usize> {
        conn.transaction(|conn| {
            let now = liblinkkeys::timestamp::now_whole_milliseconds();
            // The marker row is written first. Its primary key makes a
            // second server that starts at the same time wait here, and then
            // find the marker and insert nothing.
            let marked = diesel::insert_into(completed_seeds::table)
                .values((
                    completed_seeds::name.eq(super::APPLICATION_CLAIM_TYPES_SEED),
                    completed_seeds::completed_at.eq(now),
                ))
                .on_conflict_do_nothing()
                .execute(conn)?;
            if marked == 0 {
                return Ok(0);
            }
            // A registry with rows was seeded before the marker existed.
            let count: i64 = application_claim_types::table.count().get_result(conn)?;
            if count > 0 {
                return Ok(0);
            }
            let mut inserted = 0;
            for record in defaults {
                inserted += diesel::insert_into(application_claim_types::table)
                    .values((
                        application_claim_types::claim_type.eq(&record.claim_type),
                        application_claim_types::label.eq(&record.label),
                        application_claim_types::description.eq(&record.description),
                        application_claim_types::value_type.eq(&record.value_type),
                        application_claim_types::max_bytes.eq(record.max_bytes),
                        application_claim_types::set_by.eq(&record.set_by),
                        application_claim_types::created_at.eq(now),
                        application_claim_types::updated_at.eq(now),
                    ))
                    .on_conflict_do_nothing()
                    .execute(conn)?;
            }
            Ok(inserted)
        })
    }

    pub fn delete_type(conn: &mut PgConnection, claim_type: &str) -> QueryResult<usize> {
        diesel::delete(application_claim_types::table.find(claim_type)).execute(conn)
    }

    pub fn find_claim(
        conn: &mut PgConnection,
        subject_user_id: &str,
        application_id: &str,
        claim_type: &str,
    ) -> QueryResult<Option<ApplicationClaimRecord>> {
        application_claims::table
            .filter(application_claims::subject_user_id.eq(parse_uuid(subject_user_id)?))
            .filter(application_claims::application_id.eq(application_id))
            .filter(application_claims::claim_type.eq(claim_type))
            .select(ClaimRow::as_select())
            .first::<ClaimRow>(conn)
            .optional()
            .map(|o| o.map(Into::into))
    }

    pub fn list_claims(
        conn: &mut PgConnection,
        subject_user_id: &str,
        application_id: Option<&str>,
    ) -> QueryResult<Vec<ApplicationClaimRecord>> {
        let mut q = application_claims::table
            .filter(application_claims::subject_user_id.eq(parse_uuid(subject_user_id)?))
            .into_boxed();
        if let Some(app) = application_id {
            q = q.filter(application_claims::application_id.eq(app));
        }
        q.order((
            application_claims::application_id.asc(),
            application_claims::claim_type.asc(),
        ))
        .select(ClaimRow::as_select())
        .load::<ClaimRow>(conn)
        .map(|rows| rows.into_iter().map(Into::into).collect())
    }

    pub fn upsert_claim(
        conn: &mut PgConnection,
        claim: &NewApplicationClaim<'_>,
    ) -> QueryResult<usize> {
        let now = liblinkkeys::timestamp::now_whole_milliseconds();
        let set_by = claim.set_by_user_id.map(parse_uuid).transpose()?;
        diesel::insert_into(application_claims::table)
            .values((
                application_claims::id.eq(parse_uuid(claim.id)?),
                application_claims::subject_user_id.eq(parse_uuid(claim.subject_user_id)?),
                application_claims::application_id.eq(claim.application_id),
                application_claims::claim_type.eq(claim.claim_type),
                application_claims::claim_value.eq(claim.claim_value),
                application_claims::signed_claim.eq(claim.signed_claim),
                application_claims::attested_at.eq(claim.attested_at),
                application_claims::expires_at.eq(claim.expires_at),
                application_claims::set_by_user_id.eq(set_by),
                application_claims::created_at.eq(now),
                application_claims::updated_at.eq(now),
            ))
            .on_conflict((
                application_claims::subject_user_id,
                application_claims::application_id,
                application_claims::claim_type,
            ))
            .do_update()
            .set((
                application_claims::claim_value.eq(claim.claim_value),
                application_claims::signed_claim.eq(claim.signed_claim),
                application_claims::attested_at.eq(claim.attested_at),
                application_claims::expires_at.eq(claim.expires_at),
                application_claims::set_by_user_id.eq(set_by),
                application_claims::updated_at.eq(now),
            ))
            .execute(conn)
    }

    pub fn renew_claim(
        conn: &mut PgConnection,
        renewal: &RenewedApplicationClaim<'_>,
    ) -> QueryResult<usize> {
        let now = liblinkkeys::timestamp::now_whole_milliseconds();
        diesel::update(
            application_claims::table
                .filter(application_claims::id.eq(parse_uuid(renewal.id)?))
                .filter(application_claims::signed_claim.eq(renewal.previous_signed_claim)),
        )
        .set((
            application_claims::signed_claim.eq(renewal.signed_claim),
            application_claims::attested_at.eq(renewal.attested_at),
            application_claims::expires_at.eq(renewal.expires_at),
            application_claims::updated_at.eq(now),
        ))
        .execute(conn)
    }

    pub fn delete_claim(
        conn: &mut PgConnection,
        subject_user_id: &str,
        application_id: &str,
        claim_type: &str,
    ) -> QueryResult<usize> {
        diesel::delete(
            application_claims::table
                .filter(application_claims::subject_user_id.eq(parse_uuid(subject_user_id)?))
                .filter(application_claims::application_id.eq(application_id))
                .filter(application_claims::claim_type.eq(claim_type)),
        )
        .execute(conn)
    }

    pub fn delete_claims_of_other_applications(
        conn: &mut PgConnection,
        subject_user_id: &str,
        keep_application_id: &str,
    ) -> QueryResult<usize> {
        diesel::delete(
            application_claims::table
                .filter(application_claims::subject_user_id.eq(parse_uuid(subject_user_id)?))
                .filter(application_claims::application_id.ne(keep_application_id)),
        )
        .execute(conn)
    }

    pub fn enrolled_application_ids(
        conn: &mut PgConnection,
        subject_user_id: &str,
    ) -> QueryResult<Vec<String>> {
        application_instances::table
            .filter(application_instances::subject_user_id.eq(parse_uuid(subject_user_id)?))
            .select(application_instances::application_id)
            .distinct()
            .order(application_instances::application_id.asc())
            .load::<String>(conn)
    }
}

#[cfg(feature = "sqlite")]
pub mod sqlite {
    use diesel::prelude::*;
    use diesel::SqliteConnection;

    use super::{
        ApplicationClaimRecord, ApplicationClaimTypeRecord, NewApplicationClaim,
        RenewedApplicationClaim,
    };
    use crate::db::db_time::DbText as _;
    use crate::schema::sqlite::{
        application_claim_types, application_claims, application_instances, completed_seeds,
    };

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = application_claim_types)]
    struct TypeRow {
        claim_type: String,
        label: String,
        description: String,
        value_type: String,
        max_bytes: i32,
        set_by: String,
    }

    impl From<TypeRow> for ApplicationClaimTypeRecord {
        fn from(r: TypeRow) -> Self {
            Self {
                claim_type: r.claim_type,
                label: r.label,
                description: r.description,
                value_type: r.value_type,
                max_bytes: r.max_bytes,
                set_by: r.set_by,
            }
        }
    }

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = application_claims)]
    struct ClaimRow {
        id: String,
        subject_user_id: String,
        application_id: String,
        claim_type: String,
        claim_value: Vec<u8>,
        signed_claim: Vec<u8>,
        attested_at: String,
        expires_at: String,
        set_by_user_id: Option<String>,
    }

    impl From<ClaimRow> for ApplicationClaimRecord {
        fn from(r: ClaimRow) -> Self {
            Self {
                id: r.id,
                subject_user_id: r.subject_user_id,
                application_id: r.application_id,
                claim_type: r.claim_type,
                claim_value: r.claim_value,
                signed_claim: r.signed_claim,
                attested_at: crate::db::db_time::load(&r.attested_at),
                expires_at: crate::db::db_time::load(&r.expires_at),
                set_by_user_id: r.set_by_user_id,
            }
        }
    }

    pub fn list_types(conn: &mut SqliteConnection) -> QueryResult<Vec<ApplicationClaimTypeRecord>> {
        application_claim_types::table
            .order(application_claim_types::claim_type.asc())
            .select(TypeRow::as_select())
            .load::<TypeRow>(conn)
            .map(|rows| rows.into_iter().map(Into::into).collect())
    }

    pub fn find_type(
        conn: &mut SqliteConnection,
        claim_type: &str,
    ) -> QueryResult<Option<ApplicationClaimTypeRecord>> {
        application_claim_types::table
            .find(claim_type)
            .select(TypeRow::as_select())
            .first::<TypeRow>(conn)
            .optional()
            .map(|o| o.map(Into::into))
    }

    pub fn upsert_type(
        conn: &mut SqliteConnection,
        record: &ApplicationClaimTypeRecord,
    ) -> QueryResult<usize> {
        let now = liblinkkeys::timestamp::now_whole_milliseconds().to_db_text();
        diesel::insert_into(application_claim_types::table)
            .values((
                application_claim_types::claim_type.eq(&record.claim_type),
                application_claim_types::label.eq(&record.label),
                application_claim_types::description.eq(&record.description),
                application_claim_types::value_type.eq(&record.value_type),
                application_claim_types::max_bytes.eq(record.max_bytes),
                application_claim_types::set_by.eq(&record.set_by),
                application_claim_types::created_at.eq(&now),
                application_claim_types::updated_at.eq(&now),
            ))
            .on_conflict(application_claim_types::claim_type)
            .do_update()
            .set((
                application_claim_types::label.eq(&record.label),
                application_claim_types::description.eq(&record.description),
                application_claim_types::value_type.eq(&record.value_type),
                application_claim_types::max_bytes.eq(record.max_bytes),
                application_claim_types::set_by.eq(&record.set_by),
                application_claim_types::updated_at.eq(&now),
            ))
            .execute(conn)
    }

    /// Insert `defaults` only when the registry is empty. Returns how many
    /// rows were inserted.
    pub fn seed_types_once(
        conn: &mut SqliteConnection,
        defaults: &[ApplicationClaimTypeRecord],
    ) -> QueryResult<usize> {
        conn.transaction(|conn| {
            let now = liblinkkeys::timestamp::now_whole_milliseconds().to_db_text();
            let marked = diesel::insert_into(completed_seeds::table)
                .values((
                    completed_seeds::name.eq(super::APPLICATION_CLAIM_TYPES_SEED),
                    completed_seeds::completed_at.eq(&now),
                ))
                .on_conflict_do_nothing()
                .execute(conn)?;
            if marked == 0 {
                return Ok(0);
            }
            // A registry with rows was seeded before the marker existed.
            let count: i64 = application_claim_types::table.count().get_result(conn)?;
            if count > 0 {
                return Ok(0);
            }
            let mut inserted = 0;
            for record in defaults {
                inserted += diesel::insert_into(application_claim_types::table)
                    .values((
                        application_claim_types::claim_type.eq(&record.claim_type),
                        application_claim_types::label.eq(&record.label),
                        application_claim_types::description.eq(&record.description),
                        application_claim_types::value_type.eq(&record.value_type),
                        application_claim_types::max_bytes.eq(record.max_bytes),
                        application_claim_types::set_by.eq(&record.set_by),
                        application_claim_types::created_at.eq(&now),
                        application_claim_types::updated_at.eq(&now),
                    ))
                    .on_conflict_do_nothing()
                    .execute(conn)?;
            }
            Ok(inserted)
        })
    }

    pub fn delete_type(conn: &mut SqliteConnection, claim_type: &str) -> QueryResult<usize> {
        diesel::delete(application_claim_types::table.find(claim_type)).execute(conn)
    }

    pub fn find_claim(
        conn: &mut SqliteConnection,
        subject_user_id: &str,
        application_id: &str,
        claim_type: &str,
    ) -> QueryResult<Option<ApplicationClaimRecord>> {
        application_claims::table
            .filter(application_claims::subject_user_id.eq(subject_user_id))
            .filter(application_claims::application_id.eq(application_id))
            .filter(application_claims::claim_type.eq(claim_type))
            .select(ClaimRow::as_select())
            .first::<ClaimRow>(conn)
            .optional()
            .map(|o| o.map(Into::into))
    }

    pub fn list_claims(
        conn: &mut SqliteConnection,
        subject_user_id: &str,
        application_id: Option<&str>,
    ) -> QueryResult<Vec<ApplicationClaimRecord>> {
        let mut q = application_claims::table
            .filter(application_claims::subject_user_id.eq(subject_user_id))
            .into_boxed();
        if let Some(app) = application_id {
            q = q.filter(application_claims::application_id.eq(app));
        }
        q.order((
            application_claims::application_id.asc(),
            application_claims::claim_type.asc(),
        ))
        .select(ClaimRow::as_select())
        .load::<ClaimRow>(conn)
        .map(|rows| rows.into_iter().map(Into::into).collect())
    }

    pub fn upsert_claim(
        conn: &mut SqliteConnection,
        claim: &NewApplicationClaim<'_>,
    ) -> QueryResult<usize> {
        let now = liblinkkeys::timestamp::now_whole_milliseconds().to_db_text();
        let attested_at = claim.attested_at.to_db_text();
        let expires_at = claim.expires_at.to_db_text();
        diesel::insert_into(application_claims::table)
            .values((
                application_claims::id.eq(claim.id),
                application_claims::subject_user_id.eq(claim.subject_user_id),
                application_claims::application_id.eq(claim.application_id),
                application_claims::claim_type.eq(claim.claim_type),
                application_claims::claim_value.eq(claim.claim_value),
                application_claims::signed_claim.eq(claim.signed_claim),
                application_claims::attested_at.eq(&attested_at),
                application_claims::expires_at.eq(&expires_at),
                application_claims::set_by_user_id.eq(claim.set_by_user_id),
                application_claims::created_at.eq(&now),
                application_claims::updated_at.eq(&now),
            ))
            .on_conflict((
                application_claims::subject_user_id,
                application_claims::application_id,
                application_claims::claim_type,
            ))
            .do_update()
            .set((
                application_claims::claim_value.eq(claim.claim_value),
                application_claims::signed_claim.eq(claim.signed_claim),
                application_claims::attested_at.eq(&attested_at),
                application_claims::expires_at.eq(&expires_at),
                application_claims::set_by_user_id.eq(claim.set_by_user_id),
                application_claims::updated_at.eq(&now),
            ))
            .execute(conn)
    }

    pub fn renew_claim(
        conn: &mut SqliteConnection,
        renewal: &RenewedApplicationClaim<'_>,
    ) -> QueryResult<usize> {
        let now = liblinkkeys::timestamp::now_whole_milliseconds().to_db_text();
        diesel::update(
            application_claims::table
                .filter(application_claims::id.eq(renewal.id))
                .filter(application_claims::signed_claim.eq(renewal.previous_signed_claim)),
        )
        .set((
            application_claims::signed_claim.eq(renewal.signed_claim),
            application_claims::attested_at.eq(renewal.attested_at.to_db_text()),
            application_claims::expires_at.eq(renewal.expires_at.to_db_text()),
            application_claims::updated_at.eq(&now),
        ))
        .execute(conn)
    }

    pub fn delete_claim(
        conn: &mut SqliteConnection,
        subject_user_id: &str,
        application_id: &str,
        claim_type: &str,
    ) -> QueryResult<usize> {
        diesel::delete(
            application_claims::table
                .filter(application_claims::subject_user_id.eq(subject_user_id))
                .filter(application_claims::application_id.eq(application_id))
                .filter(application_claims::claim_type.eq(claim_type)),
        )
        .execute(conn)
    }

    pub fn delete_claims_of_other_applications(
        conn: &mut SqliteConnection,
        subject_user_id: &str,
        keep_application_id: &str,
    ) -> QueryResult<usize> {
        diesel::delete(
            application_claims::table
                .filter(application_claims::subject_user_id.eq(subject_user_id))
                .filter(application_claims::application_id.ne(keep_application_id)),
        )
        .execute(conn)
    }

    pub fn enrolled_application_ids(
        conn: &mut SqliteConnection,
        subject_user_id: &str,
    ) -> QueryResult<Vec<String>> {
        application_instances::table
            .filter(application_instances::subject_user_id.eq(subject_user_id))
            .select(application_instances::application_id)
            .distinct()
            .order(application_instances::application_id.asc())
            .load::<String>(conn)
    }
}

macro_rules! dispatch {
    ($self:ident, $f:ident ( $($arg:expr),* )) => {
        match $self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => pg::$f(&mut *super::pg_conn(p)?, $($arg),*),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => sqlite::$f(&mut *super::sqlite_conn(p)?, $($arg),*),
        }
    };
}

impl DbPool {
    /// The application claim-type registry, ordered by claim type.
    pub fn list_application_claim_types(&self) -> QueryResult<Vec<ApplicationClaimTypeRecord>> {
        dispatch!(self, list_types())
    }

    pub fn find_application_claim_type(
        &self,
        claim_type: &str,
    ) -> QueryResult<Option<ApplicationClaimTypeRecord>> {
        dispatch!(self, find_type(claim_type))
    }

    /// Create or update one registry entry.
    pub fn upsert_application_claim_type(
        &self,
        record: &ApplicationClaimTypeRecord,
    ) -> QueryResult<usize> {
        dispatch!(self, upsert_type(record))
    }

    /// Insert `defaults` one time for a database. The seed records that it
    /// ran in `completed_seeds` and does not run again, also when an
    /// administrator later removes every type. A registry that already has
    /// rows counts as seeded: it gets the marker and no new rows. Returns how
    /// many rows were inserted.
    pub fn seed_application_claim_types_once(
        &self,
        defaults: &[ApplicationClaimTypeRecord],
    ) -> QueryResult<usize> {
        dispatch!(self, seed_types_once(defaults))
    }

    /// Remove one registry entry. The foreign key removes each stored claim
    /// of that type. Returns rows removed (0: no such type).
    pub fn delete_application_claim_type(&self, claim_type: &str) -> QueryResult<usize> {
        dispatch!(self, delete_type(claim_type))
    }

    pub fn find_application_claim(
        &self,
        subject_user_id: &str,
        application_id: &str,
        claim_type: &str,
    ) -> QueryResult<Option<ApplicationClaimRecord>> {
        dispatch!(
            self,
            find_claim(subject_user_id, application_id, claim_type)
        )
    }

    /// The stored claims of one account, for one application id or for all.
    pub fn list_application_claims(
        &self,
        subject_user_id: &str,
        application_id: Option<&str>,
    ) -> QueryResult<Vec<ApplicationClaimRecord>> {
        dispatch!(self, list_claims(subject_user_id, application_id))
    }

    /// Insert a claim, or replace the value and signed copy of the existing
    /// claim of the same (account, application id, claim type).
    pub fn upsert_application_claim(&self, claim: &NewApplicationClaim<'_>) -> QueryResult<usize> {
        dispatch!(self, upsert_claim(claim))
    }

    /// Store a new signed copy. Returns 0 when the stored bytes changed after
    /// the caller read them.
    pub fn renew_application_claim(
        &self,
        renewal: &RenewedApplicationClaim<'_>,
    ) -> QueryResult<usize> {
        dispatch!(self, renew_claim(renewal))
    }

    pub fn delete_application_claim(
        &self,
        subject_user_id: &str,
        application_id: &str,
        claim_type: &str,
    ) -> QueryResult<usize> {
        dispatch!(
            self,
            delete_claim(subject_user_id, application_id, claim_type)
        )
    }

    /// Remove the claims of an account for each application id other than
    /// `keep_application_id`.
    pub fn delete_application_claims_of_other_applications(
        &self,
        subject_user_id: &str,
        keep_application_id: &str,
    ) -> QueryResult<usize> {
        dispatch!(
            self,
            delete_claims_of_other_applications(subject_user_id, keep_application_id)
        )
    }

    /// The distinct application ids for which an account enrolled one or
    /// more application instances.
    pub fn enrolled_application_ids(&self, subject_user_id: &str) -> QueryResult<Vec<String>> {
        dispatch!(self, enrolled_application_ids(subject_user_id))
    }
}
