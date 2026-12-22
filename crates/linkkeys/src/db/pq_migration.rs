//! Storage of the post-quantum key migration: the pending signing keys and the
//! signed succession steps. Pure storage; the state machine is in
//! `crate::services::pq_migration`.
//!
//! The two writes that change which keys sign are each one transaction:
//! [`DbPool::begin_pq_migration`] stores every pending key and every
//! succession step, or none; [`DbPool::activate_pending_domain_keys`] moves the
//! pending keys into `domain_keys`, revokes the classical signing keys and
//! empties the pending table, or changes nothing.

use super::{DbPool, QueryResult};

/// A new signing key that does not sign until its fingerprint is in DNS.
#[derive(Debug, Clone)]
pub struct PendingDomainKey {
    pub id: String,
    pub public_key: Vec<u8>,
    pub private_key_encrypted: Vec<u8>,
    pub fingerprint: String,
    pub algorithm: String,
    pub expires_at: time::OffsetDateTime,
}

/// A stored succession step. `record` is the CSIL CBOR of `KeySuccession`.
#[derive(Debug, Clone)]
pub struct StoredSuccession {
    pub step: i32,
    pub new_fingerprint: String,
    pub retired_fingerprint: String,
    pub record: Vec<u8>,
}

/// Key algorithms whose signing keys the activation revokes.
const CLASSICAL_SIGNING: &[&str] = &["ed25519"];

#[cfg(feature = "postgres")]
pub mod pg {
    use super::{PendingDomainKey, StoredSuccession, CLASSICAL_SIGNING};
    use crate::schema::pg::{domain_keys, key_successions, pending_domain_keys};
    use diesel::prelude::*;

    #[derive(Queryable, Selectable, Insertable)]
    #[diesel(table_name = pending_domain_keys)]
    struct PendingRow {
        id: uuid::Uuid,
        public_key: Vec<u8>,
        private_key_encrypted: Vec<u8>,
        fingerprint: String,
        algorithm: String,
        expires_at: time::OffsetDateTime,
    }

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = key_successions)]
    struct SuccessionRow {
        step: i32,
        new_fingerprint: String,
        retired_fingerprint: String,
        record: Vec<u8>,
    }

    #[derive(Insertable)]
    #[diesel(table_name = key_successions)]
    struct NewSuccessionRow {
        id: uuid::Uuid,
        step: i32,
        new_fingerprint: String,
        retired_fingerprint: String,
        record: Vec<u8>,
    }

    fn parse_id(id: &str) -> QueryResult<uuid::Uuid> {
        id.parse().map_err(|_| diesel::result::Error::NotFound)
    }

    pub fn begin(
        conn: &mut diesel::PgConnection,
        pending: &[PendingDomainKey],
        successions: &[StoredSuccession],
    ) -> QueryResult<()> {
        conn.transaction(|conn| {
            for k in pending {
                diesel::insert_into(pending_domain_keys::table)
                    .values(PendingRow {
                        id: parse_id(&k.id)?,
                        public_key: k.public_key.clone(),
                        private_key_encrypted: k.private_key_encrypted.clone(),
                        fingerprint: k.fingerprint.clone(),
                        algorithm: k.algorithm.clone(),
                        expires_at: k.expires_at,
                    })
                    .execute(conn)?;
            }
            for s in successions {
                diesel::insert_into(key_successions::table)
                    .values(NewSuccessionRow {
                        id: uuid::Uuid::now_v7(),
                        step: s.step,
                        new_fingerprint: s.new_fingerprint.clone(),
                        retired_fingerprint: s.retired_fingerprint.clone(),
                        record: s.record.clone(),
                    })
                    .execute(conn)?;
            }
            Ok(())
        })
    }

    pub fn list_pending(conn: &mut diesel::PgConnection) -> QueryResult<Vec<PendingDomainKey>> {
        let rows = pending_domain_keys::table
            .order(pending_domain_keys::expires_at.asc())
            .select(PendingRow::as_select())
            .load::<PendingRow>(conn)?;
        Ok(rows
            .into_iter()
            .map(|r| PendingDomainKey {
                id: r.id.to_string(),
                public_key: r.public_key,
                private_key_encrypted: r.private_key_encrypted,
                fingerprint: r.fingerprint,
                algorithm: r.algorithm,
                expires_at: r.expires_at,
            })
            .collect())
    }

    pub fn list_successions(conn: &mut diesel::PgConnection) -> QueryResult<Vec<StoredSuccession>> {
        let rows = key_successions::table
            .order(key_successions::step.asc())
            .select(SuccessionRow::as_select())
            .load::<SuccessionRow>(conn)?;
        Ok(rows
            .into_iter()
            .map(|r| StoredSuccession {
                step: r.step,
                new_fingerprint: r.new_fingerprint,
                retired_fingerprint: r.retired_fingerprint,
                record: r.record,
            })
            .collect())
    }

    pub fn activate(conn: &mut diesel::PgConnection) -> QueryResult<usize> {
        conn.transaction(|conn| {
            let pending = list_pending(conn)?;
            if pending.is_empty() {
                return Ok(0);
            }
            let now = liblinkkeys::timestamp::now_whole_milliseconds();
            for k in &pending {
                diesel::insert_into(domain_keys::table)
                    .values(crate::db::models::pg::NewDomainKeyRow {
                        id: parse_id(&k.id)?,
                        public_key: k.public_key.clone(),
                        private_key_encrypted: k.private_key_encrypted.clone(),
                        fingerprint: k.fingerprint.clone(),
                        algorithm: k.algorithm.clone(),
                        key_usage: "sign".to_string(),
                        expires_at: k.expires_at,
                        signed_by_key_id: None,
                        key_signature: None,
                    })
                    .execute(conn)?;
            }
            diesel::update(
                domain_keys::table
                    .filter(domain_keys::key_usage.eq("sign"))
                    .filter(domain_keys::algorithm.eq_any(CLASSICAL_SIGNING))
                    .filter(domain_keys::revoked_at.is_null()),
            )
            .set(domain_keys::revoked_at.eq(now))
            .execute(conn)?;
            diesel::delete(pending_domain_keys::table).execute(conn)?;
            Ok(pending.len())
        })
    }
}

#[cfg(feature = "sqlite")]
pub mod sqlite {
    use super::{PendingDomainKey, StoredSuccession, CLASSICAL_SIGNING};
    use crate::db::db_time::DbText as _;
    use crate::schema::sqlite::{domain_keys, key_successions, pending_domain_keys};
    use diesel::prelude::*;

    #[derive(Queryable, Selectable, Insertable)]
    #[diesel(table_name = pending_domain_keys)]
    struct PendingRow {
        id: String,
        public_key: Vec<u8>,
        private_key_encrypted: Vec<u8>,
        fingerprint: String,
        algorithm: String,
        expires_at: String,
        created_at: String,
    }

    #[derive(Queryable, Selectable)]
    #[diesel(table_name = key_successions)]
    struct SuccessionRow {
        step: i32,
        new_fingerprint: String,
        retired_fingerprint: String,
        record: Vec<u8>,
    }

    #[derive(Insertable)]
    #[diesel(table_name = key_successions)]
    struct NewSuccessionRow {
        id: String,
        step: i32,
        new_fingerprint: String,
        retired_fingerprint: String,
        record: Vec<u8>,
        created_at: String,
    }

    pub fn begin(
        conn: &mut diesel::SqliteConnection,
        pending: &[PendingDomainKey],
        successions: &[StoredSuccession],
    ) -> QueryResult<()> {
        let now = liblinkkeys::timestamp::now_whole_milliseconds().to_db_text();
        conn.transaction(|conn| {
            for k in pending {
                diesel::insert_into(pending_domain_keys::table)
                    .values(PendingRow {
                        id: k.id.clone(),
                        public_key: k.public_key.clone(),
                        private_key_encrypted: k.private_key_encrypted.clone(),
                        fingerprint: k.fingerprint.clone(),
                        algorithm: k.algorithm.clone(),
                        expires_at: k.expires_at.to_db_text(),
                        created_at: now.clone(),
                    })
                    .execute(conn)?;
            }
            for s in successions {
                diesel::insert_into(key_successions::table)
                    .values(NewSuccessionRow {
                        id: uuid::Uuid::now_v7().to_string(),
                        step: s.step,
                        new_fingerprint: s.new_fingerprint.clone(),
                        retired_fingerprint: s.retired_fingerprint.clone(),
                        record: s.record.clone(),
                        created_at: now.clone(),
                    })
                    .execute(conn)?;
            }
            Ok(())
        })
    }

    pub fn list_pending(conn: &mut diesel::SqliteConnection) -> QueryResult<Vec<PendingDomainKey>> {
        let rows = pending_domain_keys::table
            .order(pending_domain_keys::expires_at.asc())
            .select(PendingRow::as_select())
            .load::<PendingRow>(conn)?;
        Ok(rows
            .into_iter()
            .map(|r| PendingDomainKey {
                id: r.id,
                public_key: r.public_key,
                private_key_encrypted: r.private_key_encrypted,
                fingerprint: r.fingerprint,
                algorithm: r.algorithm,
                expires_at: crate::db::db_time::load(&r.expires_at),
            })
            .collect())
    }

    pub fn list_successions(
        conn: &mut diesel::SqliteConnection,
    ) -> QueryResult<Vec<StoredSuccession>> {
        let rows = key_successions::table
            .order(key_successions::step.asc())
            .select(SuccessionRow::as_select())
            .load::<SuccessionRow>(conn)?;
        Ok(rows
            .into_iter()
            .map(|r| StoredSuccession {
                step: r.step,
                new_fingerprint: r.new_fingerprint,
                retired_fingerprint: r.retired_fingerprint,
                record: r.record,
            })
            .collect())
    }

    pub fn activate(conn: &mut diesel::SqliteConnection) -> QueryResult<usize> {
        conn.transaction(|conn| {
            let pending = list_pending(conn)?;
            if pending.is_empty() {
                return Ok(0);
            }
            let now = liblinkkeys::timestamp::now_whole_milliseconds().to_db_text();
            for k in &pending {
                diesel::insert_into(domain_keys::table)
                    .values(crate::db::models::sqlite::NewDomainKeyRow {
                        id: k.id.clone(),
                        public_key: k.public_key.clone(),
                        private_key_encrypted: k.private_key_encrypted.clone(),
                        fingerprint: k.fingerprint.clone(),
                        algorithm: k.algorithm.clone(),
                        key_usage: "sign".to_string(),
                        expires_at: k.expires_at.to_db_text(),
                        signed_by_key_id: None,
                        key_signature: None,
                    })
                    .execute(conn)?;
            }
            diesel::update(
                domain_keys::table
                    .filter(domain_keys::key_usage.eq("sign"))
                    .filter(domain_keys::algorithm.eq_any(CLASSICAL_SIGNING))
                    .filter(domain_keys::revoked_at.is_null()),
            )
            .set(domain_keys::revoked_at.eq(now))
            .execute(conn)?;
            diesel::delete(pending_domain_keys::table).execute(conn)?;
            Ok(pending.len())
        })
    }
}

impl DbPool {
    /// Store the pending keys and the succession steps in one transaction.
    pub fn begin_pq_migration(
        &self,
        pending: &[PendingDomainKey],
        successions: &[StoredSuccession],
    ) -> QueryResult<()> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => pg::begin(&mut *super::pg_conn(p)?, pending, successions),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => sqlite::begin(&mut *super::sqlite_conn(p)?, pending, successions),
        }
    }

    pub fn list_pending_domain_keys(&self) -> QueryResult<Vec<PendingDomainKey>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => pg::list_pending(&mut *super::pg_conn(p)?),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => sqlite::list_pending(&mut *super::sqlite_conn(p)?),
        }
    }

    pub fn list_key_successions(&self) -> QueryResult<Vec<StoredSuccession>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => pg::list_successions(&mut *super::pg_conn(p)?),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => sqlite::list_successions(&mut *super::sqlite_conn(p)?),
        }
    }

    /// Move the pending keys into `domain_keys` and revoke the classical
    /// signing keys, in one transaction. Returns the number of keys moved (0
    /// when nothing was pending; then nothing changed).
    pub fn activate_pending_domain_keys(&self) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => pg::activate(&mut *super::pg_conn(p)?),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => sqlite::activate(&mut *super::sqlite_conn(p)?),
        }
    }
}
