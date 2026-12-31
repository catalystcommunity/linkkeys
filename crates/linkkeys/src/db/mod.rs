pub mod account_security;
pub mod act_as;
pub mod app_access;
pub mod application_claims;
pub mod application_keys;
pub mod applications;
pub mod auth_credentials;
pub mod claim_policy;
pub mod claims;
pub mod comparison_keys;
pub mod consent_grants;
pub mod db_time;
pub mod devices;
pub mod domain_keys;
pub mod domain_pins;
pub mod guestbook;
pub(crate) mod human;
pub mod issued_revocations;
pub mod local_rp;
pub mod models;
pub mod nonces;
pub mod peer_keys;
pub mod pq_migration;
pub mod profiles;
pub mod relations;
pub mod rp_cache;
pub mod sign_in_policy;
mod signup;
pub mod used_signing_requests;
pub mod user_keys;
pub mod user_release_prefs;
pub mod users;

#[cfg(feature = "sqlite")]
use crate::db::db_time::DbText as _;
use diesel::prelude::*;
use diesel::r2d2::{self, ConnectionManager};
use std::env;

use diesel_migrations::{embed_migrations, EmbeddedMigrations, MigrationHarness};

#[cfg(feature = "sqlite")]
#[derive(Debug)]
struct SqliteConnectionCustomizer;

#[cfg(feature = "sqlite")]
impl r2d2::CustomizeConnection<diesel::SqliteConnection, diesel::r2d2::Error>
    for SqliteConnectionCustomizer
{
    fn on_acquire(
        &self,
        connection: &mut diesel::SqliteConnection,
    ) -> Result<(), diesel::r2d2::Error> {
        use diesel::connection::SimpleConnection;
        connection
            .batch_execute("PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;")
            .map_err(diesel::r2d2::Error::QueryError)
    }
}

// Schema migrations are tracked by diesel (the `__diesel_schema_migrations`
// table); diesel runs only the pending ones. Migrations are pure SCHEMA DDL,
// living under migrations/<backend>/<version>_<name>/up.sql. Idempotent DATA
// backfills are NOT migrations — they are "transforms" run separately at
// startup (see main.rs). Paths are relative to this crate's manifest dir; the
// migrations tree is at the workspace root.
#[cfg(feature = "postgres")]
const PG_MIGRATIONS: EmbeddedMigrations = embed_migrations!("../../migrations/postgres");
#[cfg(feature = "sqlite")]
const SQLITE_MIGRATIONS: EmbeddedMigrations = embed_migrations!("../../migrations/sqlite");

#[derive(diesel::QueryableByName)]
struct MigCount {
    #[diesel(sql_type = diesel::sql_types::BigInt)]
    n: i64,
}

/// ONE-TIME diesel-tracking baseline (2026-06-18 migration-system transition).
///
/// Deployed DBs were originally diesel-migrated through `20260614000001`
/// (`claim_signatures`), then the interim custom runner applied
/// `create_consent_grants`, `create_profiles`, and `admin_accounts` WITHOUT
/// recording them in `__diesel_schema_migrations`. Now that diesel tracks
/// migrations again, those three would be seen as pending and re-run → "already
/// exists" crash. Record them as applied (they exist) so diesel skips them and
/// runs only genuinely-new migrations (e.g. `claim_policy`).
///
/// Guarded + idempotent: acts only when diesel's table exists AND carries the
/// pre-transition cutoff version (so a fresh DB — table absent — is untouched and
/// diesel builds the whole schema normally). `ON CONFLICT DO NOTHING` makes
/// re-runs no-ops. The version strings are compile-time constants, not input.
/// Safe to delete once every deployment has booted on diesel tracking.
const LEGACY_APPLIED_UNTRACKED: &[&str] = &["20260614000002", "20260615000001", "20260616000001"];
const LEGACY_TRACKING_CUTOFF: &str = "20260614000001";

/// Run pending schema migrations on a Postgres connection. Returns the number run.
#[cfg(feature = "postgres")]
pub fn migrate_pg(conn: &mut diesel::PgConnection) -> Result<usize, String> {
    let applied = diesel::sql_query(format!(
        "SELECT count(*) AS n FROM __diesel_schema_migrations WHERE version = '{}'",
        LEGACY_TRACKING_CUTOFF
    ))
    .get_result::<MigCount>(conn)
    .map(|c| c.n > 0)
    .unwrap_or(false); // table absent (fresh DB) → nothing to baseline
    if applied {
        for v in LEGACY_APPLIED_UNTRACKED {
            diesel::sql_query(format!(
                "INSERT INTO __diesel_schema_migrations (version) VALUES ('{}') ON CONFLICT (version) DO NOTHING",
                v
            ))
            .execute(conn)
            .map_err(|e| e.to_string())?;
        }
    }
    let applied = conn
        .run_pending_migrations(PG_MIGRATIONS)
        .map(|v| v.len())
        .map_err(|e| e.to_string())?;
    comparison_keys::fill_pg(conn)?;
    Ok(applied)
}

/// The embedded SQLite migrations, for tests that run them one at a time to
/// check a data migration.
#[cfg(feature = "sqlite")]
#[doc(hidden)]
pub fn sqlite_migrations() -> EmbeddedMigrations {
    SQLITE_MIGRATIONS
}

/// Run pending schema migrations on a SQLite connection. Returns the number run.
#[cfg(feature = "sqlite")]
pub fn migrate_sqlite(conn: &mut diesel::SqliteConnection) -> Result<usize, String> {
    let applied = diesel::sql_query(format!(
        "SELECT count(*) AS n FROM __diesel_schema_migrations WHERE version = '{}'",
        LEGACY_TRACKING_CUTOFF
    ))
    .get_result::<MigCount>(conn)
    .map(|c| c.n > 0)
    .unwrap_or(false);
    if applied {
        for v in LEGACY_APPLIED_UNTRACKED {
            diesel::sql_query(format!(
                "INSERT INTO __diesel_schema_migrations (version) VALUES ('{}') ON CONFLICT (version) DO NOTHING",
                v
            ))
            .execute(conn)
            .map_err(|e| e.to_string())?;
        }
    }
    let applied = conn
        .run_pending_migrations(SQLITE_MIGRATIONS)
        .map(|v| v.len())
        .map_err(|e| e.to_string())?;
    comparison_keys::fill_sqlite(conn)?;
    Ok(applied)
}

/// Fetch a pooled connection, mapping the r2d2 checkout error into a diesel
/// error so call sites stay `QueryResult`-shaped.
#[cfg(feature = "postgres")]
fn pg_conn(
    p: &r2d2::Pool<ConnectionManager<diesel::PgConnection>>,
) -> QueryResult<r2d2::PooledConnection<ConnectionManager<diesel::PgConnection>>> {
    p.get().map_err(|e| {
        diesel::result::Error::DatabaseError(
            diesel::result::DatabaseErrorKind::Unknown,
            Box::new(e.to_string()),
        )
    })
}

#[cfg(feature = "sqlite")]
fn sqlite_conn(
    p: &r2d2::Pool<ConnectionManager<diesel::SqliteConnection>>,
) -> QueryResult<r2d2::PooledConnection<ConnectionManager<diesel::SqliteConnection>>> {
    p.get().map_err(|e| {
        diesel::result::Error::DatabaseError(
            diesel::result::DatabaseErrorKind::Unknown,
            Box::new(e.to_string()),
        )
    })
}

pub enum DbPool {
    #[cfg(feature = "postgres")]
    Postgres(r2d2::Pool<ConnectionManager<diesel::PgConnection>>),
    #[cfg(feature = "sqlite")]
    Sqlite(r2d2::Pool<ConnectionManager<diesel::SqliteConnection>>),
}

fn parse_release_policy_env() -> Vec<(String, String, String)> {
    std::env::var("CONSENT_RELEASE_POLICIES")
        .unwrap_or_default()
        .split(';')
        .filter_map(|entry| {
            let mut parts = entry.split('|').map(str::trim);
            let audience = parts.next()?;
            let claim_type = parts.next()?;
            let disposition = parts.next()?;
            if parts.next().is_some()
                || audience.is_empty()
                || claim_type.is_empty()
                || !matches!(disposition, "forced_allow" | "forced_deny")
            {
                log::warn!(
                    "Ignoring malformed CONSENT_RELEASE_POLICIES entry: {}",
                    entry
                );
                return None;
            }
            Some((
                audience.to_string(),
                claim_type.to_string(),
                disposition.to_string(),
            ))
        })
        .collect()
}

fn parse_release_policy_delete_env() -> Vec<(String, String)> {
    std::env::var("CONSENT_RELEASE_POLICY_DELETES")
        .unwrap_or_default()
        .split(';')
        .filter_map(|entry| {
            let mut parts = entry.split('|').map(str::trim);
            let audience = parts.next()?;
            let claim_type = parts.next()?;
            if parts.next().is_some() || audience.is_empty() || claim_type.is_empty() {
                log::warn!(
                    "Ignoring malformed CONSENT_RELEASE_POLICY_DELETES entry: {}",
                    entry
                );
                return None;
            }
            Some((audience.to_string(), claim_type.to_string()))
        })
        .collect()
}

fn parse_trusted_issuers_env() -> Vec<(String, String)> {
    std::env::var("TRUSTED_ISSUERS")
        .unwrap_or_default()
        .split(';')
        .filter_map(|entry| {
            let mut parts = entry.split('|').map(str::trim);
            let claim_type = parts.next()?;
            let issuer_domain = parts.next()?;
            if parts.next().is_some() || claim_type.is_empty() || issuer_domain.is_empty() {
                log::warn!("Ignoring malformed TRUSTED_ISSUERS entry: {}", entry);
                return None;
            }
            Some((claim_type.to_string(), issuer_domain.to_string()))
        })
        .collect()
}

impl Clone for DbPool {
    fn clone(&self) -> Self {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => DbPool::Postgres(p.clone()),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => DbPool::Sqlite(p.clone()),
        }
    }
}

pub fn create_pool() -> DbPool {
    let backend = env::var("DATABASE_BACKEND").unwrap_or_else(|_| "postgres".to_string());
    let url =
        env::var("DATABASE_URL").unwrap_or_else(|_| default_database_url(&backend).to_string());

    match backend.as_str() {
        #[cfg(feature = "postgres")]
        "postgres" => {
            let manager = ConnectionManager::<diesel::PgConnection>::new(url);
            let pool = r2d2::Pool::builder()
                .max_size(15)
                .min_idle(Some(5))
                .test_on_check_out(true)
                .build(manager)
                .expect("Failed to create postgres pool");
            DbPool::Postgres(pool)
        }
        #[cfg(feature = "sqlite")]
        "sqlite" => {
            let manager = ConnectionManager::<diesel::SqliteConnection>::new(url);
            let pool = r2d2::Pool::builder()
                .max_size(15)
                .min_idle(Some(5))
                .test_on_check_out(true)
                .connection_customizer(Box::new(SqliteConnectionCustomizer))
                .build(manager)
                .expect("Failed to create sqlite pool");
            DbPool::Sqlite(pool)
        }
        other => panic!(
            "Unsupported DATABASE_BACKEND: '{}'. Use 'postgres' or 'sqlite'.",
            other
        ),
    }
}

/// Per-account cap on presentable profiles (`MAX_PROFILES_PER_ACCOUNT`, default
/// 1 — keeps the system single-identity and the multi-profile UI hidden until an
/// operator opts in). The root anchor is separate and not counted.
pub fn max_profiles_per_account() -> i64 {
    std::env::var("MAX_PROFILES_PER_ACCOUNT")
        .ok()
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|n| *n >= 1)
        .unwrap_or(1)
}

fn default_database_url(backend: &str) -> &'static str {
    match backend {
        "postgres" => "postgres://devuser:devpass@localhost/linkkeys",
        "sqlite" => "linkkeys.db",
        _ => "postgres://devuser:devpass@localhost/linkkeys",
    }
}

/// Run pending migrations with backend-appropriate locking.
///
/// For Postgres: uses advisory locks so concurrent pods don't race.
/// For SQLite: uses WAL mode + busy timeout for serialized writes.
///
/// Runs all pending migrations under a cross-process lock (advisory lock on
/// Postgres, WAL on SQLite). Does not signal readiness — the caller sets the
/// ready flag once *all* startup DB writes (migrations + data backfills) are
/// done, so nothing contends on the SQLite lock while reading domain keys.
pub fn run_migrations_with_locking(pool: &DbPool) {
    match pool {
        #[cfg(feature = "postgres")]
        DbPool::Postgres(pool) => {
            let mut conn = pool.get().expect("Failed to get connection for migrations");

            // Advisory lock hash for "linkkeys_migrations"
            const LOCK_KEY: i64 = 0x6c696e6b6b657973;
            diesel::sql_query(format!("SELECT pg_advisory_lock({})", LOCK_KEY))
                .execute(&mut *conn)
                .expect("Failed to acquire advisory lock");

            let migration_result = migrate_pg(&mut conn);

            diesel::sql_query(format!("SELECT pg_advisory_unlock({})", LOCK_KEY))
                .execute(&mut *conn)
                .expect("Failed to release advisory lock");

            match migration_result {
                Ok(count) if count > 0 => log::info!("Ran {} pending migration(s)", count),
                Ok(_) => {}
                Err(e) => {
                    log::error!("Migration failed: {}", e);
                    std::process::exit(1);
                }
            }
        }
        #[cfg(feature = "sqlite")]
        DbPool::Sqlite(pool) => {
            let mut conn = pool.get().expect("Failed to get connection for migrations");

            diesel::sql_query("PRAGMA journal_mode=WAL")
                .execute(&mut *conn)
                .expect("Failed to set WAL mode");
            diesel::sql_query("PRAGMA busy_timeout=5000")
                .execute(&mut *conn)
                .expect("Failed to set busy timeout");

            match migrate_sqlite(&mut conn) {
                Ok(count) if count > 0 => log::info!("Ran {} pending migration(s)", count),
                Ok(_) => {}
                Err(e) => {
                    log::error!("Migration failed: {}", e);
                    std::process::exit(1);
                }
            }
        }
    }

    log::info!("Migrations complete");
}

/// See [`DbPool::advisory_lock`].
pub struct AdvisoryLock {
    #[cfg_attr(not(feature = "postgres"), allow(dead_code))]
    key: i64,
    #[cfg(feature = "postgres")]
    conn: Option<r2d2::PooledConnection<ConnectionManager<diesel::PgConnection>>>,
}

impl Drop for AdvisoryLock {
    fn drop(&mut self) {
        #[cfg(feature = "postgres")]
        if let Some(conn) = self.conn.as_mut() {
            if let Err(e) = diesel::sql_query(format!("SELECT pg_advisory_unlock({})", self.key))
                .execute(&mut **conn)
            {
                log::warn!("advisory unlock {} failed: {e}", self.key);
            }
        }
    }
}

// -- Convenience methods to eliminate match-on-DbPool boilerplate --

impl DbPool {
    pub fn list_active_domain_keys(&self) -> QueryResult<Vec<models::DomainKey>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                domain_keys::pg::list_active(&mut conn)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                domain_keys::sqlite::list_active(&mut conn)
            }
        }
    }

    pub fn list_all_domain_keys(&self) -> QueryResult<Vec<models::DomainKey>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                domain_keys::pg::list_all(&mut conn)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                domain_keys::sqlite::list_all(&mut conn)
            }
        }
    }

    /// Replace an encryption key's vouch (signer id + signature). Used to
    /// re-vouch under the current vouch-tag epoch.
    /// Store a new vouch for an encryption key, with the expiry it signs.
    pub fn update_domain_key_vouch(
        &self,
        key_id: &str,
        signed_by_key_id: &str,
        key_signature: &[u8],
        expires_at: time::OffsetDateTime,
    ) -> QueryResult<models::DomainKey> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => domain_keys::pg::update_vouch(
                &mut *pg_conn(p)?,
                key_id,
                signed_by_key_id,
                key_signature,
                expires_at,
            ),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => domain_keys::sqlite::update_vouch(
                &mut *sqlite_conn(p)?,
                key_id,
                signed_by_key_id,
                key_signature,
                expires_at,
            ),
        }
    }

    /// Revoke a domain key by id (SEC-08). Verification already rejects revoked
    /// keys via `signing_key_validity`; peers stop honoring it after their next
    /// pin recheck / DNS re-resolve.
    pub fn revoke_domain_key(&self, key_id: &str) -> QueryResult<models::DomainKey> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => domain_keys::pg::revoke(&mut *pg_conn(p)?, key_id),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => domain_keys::sqlite::revoke(&mut *sqlite_conn(p)?, key_id),
        }
    }

    /// Revoke a user key by id (SEC-08). The only revocation lever for user keys,
    /// which have no DNS anchor.
    pub fn revoke_user_key(&self, key_id: &str) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => user_keys::pg::revoke(&mut *pg_conn(p)?, key_id),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => user_keys::sqlite::revoke(&mut *sqlite_conn(p)?, key_id),
        }
    }

    pub fn find_user_by_id(&self, user_id: &str) -> QueryResult<models::User> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                users::pg::find_by_id(&mut conn, user_id)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                users::sqlite::find_by_id(&mut conn, user_id)
            }
        }
    }

    pub fn list_all_active_user_keys(&self) -> QueryResult<Vec<models::UserKey>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => user_keys::pg::list_all_active(&mut *pg_conn(p)?),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => user_keys::sqlite::list_all_active(&mut *sqlite_conn(p)?),
        }
    }

    /// Hold a cross-replica lock until the guard drops: a Postgres session
    /// advisory lock on its own connection. SQLite has one writer process and
    /// needs none. A failure to take the lock is logged and the guard holds
    /// nothing; the callers' writes are idempotent.
    pub fn advisory_lock(&self, key: i64) -> AdvisoryLock {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let conn = p.get().ok().and_then(|mut conn| {
                    diesel::sql_query(format!("SELECT pg_advisory_lock({key})"))
                        .execute(&mut *conn)
                        .map_err(|e| log::warn!("advisory lock {key} failed: {e}"))
                        .ok()
                        .map(|_| conn)
                });
                AdvisoryLock {
                    key,
                    #[cfg(feature = "postgres")]
                    conn,
                }
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(_) => AdvisoryLock {
                key,
                #[cfg(feature = "postgres")]
                conn: None,
            },
        }
    }

    pub fn list_active_user_keys(&self, user_id: &str) -> QueryResult<Vec<models::UserKey>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                user_keys::pg::list_active_for_user(&mut conn, user_id)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                user_keys::sqlite::list_active_for_user(&mut conn, user_id)
            }
        }
    }

    pub fn find_credentials_for_user(
        &self,
        user_id: &str,
        credential_type: &str,
    ) -> QueryResult<Vec<models::AuthCredential>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                auth_credentials::pg::find_for_user(&mut conn, user_id, credential_type)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                auth_credentials::sqlite::find_for_user(&mut conn, user_id, credential_type)
            }
        }
    }

    pub fn find_active_credential_by_hash(
        &self,
        credential_type: &str,
        credential_hash: &str,
    ) -> QueryResult<Option<models::AuthCredential>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => auth_credentials::pg::find_by_active_hash(
                &mut *pg_conn(p)?,
                credential_type,
                credential_hash,
            ),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => auth_credentials::sqlite::find_by_active_hash(
                &mut *sqlite_conn(p)?,
                credential_type,
                credential_hash,
            ),
        }
    }

    pub fn find_legacy_api_key_candidates(
        &self,
        user_id_prefix: &str,
        limit: i64,
    ) -> QueryResult<Vec<(models::User, models::AuthCredential)>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => auth_credentials::pg::find_legacy_api_key_candidates(
                &mut *pg_conn(p)?,
                user_id_prefix,
                limit,
            ),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => auth_credentials::sqlite::find_legacy_api_key_candidates(
                &mut *sqlite_conn(p)?,
                user_id_prefix,
                limit,
            ),
        }
    }

    pub fn list_active_claims(&self, user_id: &str) -> QueryResult<Vec<models::ClaimRow>> {
        let mut claims = self.stored_claims(user_id)?;
        if crate::services::human::enabled() {
            claims.retain(|c| c.claim_type != "is_human");
            if let Some(claim) = crate::services::human::current_claim(self, user_id)? {
                claims.push(claim);
            }
        }
        Ok(claims)
    }

    fn stored_claims(&self, user_id: &str) -> QueryResult<Vec<models::ClaimRow>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                claims::pg::list_active_for_user(&mut conn, user_id)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                claims::sqlite::list_active_for_user(&mut conn, user_id)
            }
        }
    }

    pub fn create_relation(
        &self,
        subject_type: &str,
        subject_id: &str,
        relation: &str,
        object_type: &str,
        object_id: &str,
    ) -> QueryResult<models::Relation> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                relations::pg::create(
                    &mut conn,
                    subject_type,
                    subject_id,
                    relation,
                    object_type,
                    object_id,
                )
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                relations::sqlite::create(
                    &mut conn,
                    subject_type,
                    subject_id,
                    relation,
                    object_type,
                    object_id,
                )
            }
        }
    }

    /// Grant a relation idempotently: an identical active grant returns
    /// `Ok(false)` (already present) instead of erroring on the partial unique
    /// index. Break-glass/bootstrap provisioning must be safe to re-run, so the
    /// unique-violation is folded into a no-op here rather than surfacing at the
    /// (diesel-unaware) CLI layer.
    pub fn grant_relation_idempotent(
        &self,
        subject_type: &str,
        subject_id: &str,
        relation: &str,
        object_type: &str,
        object_id: &str,
    ) -> QueryResult<bool> {
        match self.create_relation(subject_type, subject_id, relation, object_type, object_id) {
            Ok(_) => Ok(true),
            Err(diesel::result::Error::DatabaseError(
                diesel::result::DatabaseErrorKind::UniqueViolation,
                _,
            )) => Ok(false),
            Err(e) => Err(e),
        }
    }

    pub fn remove_relation(&self, id: &str) -> QueryResult<models::Relation> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                relations::pg::remove(&mut conn, id)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                relations::sqlite::remove(&mut conn, id)
            }
        }
    }

    pub fn list_relations_for_subject(
        &self,
        subject_type: &str,
        subject_id: &str,
    ) -> QueryResult<Vec<models::Relation>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                relations::pg::list_for_subject(&mut conn, subject_type, subject_id)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                relations::sqlite::list_for_subject(&mut conn, subject_type, subject_id)
            }
        }
    }

    pub fn list_relations_for_object(
        &self,
        object_type: &str,
        object_id: &str,
    ) -> QueryResult<Vec<models::Relation>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                relations::pg::list_for_object(&mut conn, object_type, object_id)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                relations::sqlite::list_for_object(&mut conn, object_type, object_id)
            }
        }
    }

    pub fn check_permission(
        &self,
        user_id: &str,
        relation: &str,
        object_type: &str,
        object_id: &str,
    ) -> QueryResult<bool> {
        // Normalize the same way grant_relation does on the store side (db-05):
        // the id fields are whitespace-trimmed so the compare path matches stored
        // grants byte-for-byte. (Types/relation are canonical via VALID_*.)
        let user_id = user_id.trim();
        let object_id = object_id.trim();

        // A deactivated or non-existent user holds no permissions, even if stale
        // relation grants still reference them (db-06). Deactivation thus revokes
        // access without requiring the grant graph to be cleaned up first.
        match self.find_user_by_id(user_id) {
            Ok(u) if u.is_active => {}
            Ok(_) => return Ok(false),
            Err(diesel::result::Error::NotFound) => return Ok(false),
            Err(e) => return Err(e),
        }

        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                // 1. Direct check
                if relations::pg::check_direct(
                    &mut conn,
                    "user",
                    user_id,
                    relation,
                    object_type,
                    object_id,
                )? {
                    return Ok(true);
                }
                // 2. Admin override
                if relations::pg::check_direct(
                    &mut conn,
                    "user",
                    user_id,
                    "admin",
                    object_type,
                    object_id,
                )? {
                    return Ok(true);
                }
                // 3. Check via group memberships
                let user_relations = relations::pg::list_for_subject(&mut conn, "user", user_id)?;
                for rel in &user_relations {
                    if rel.relation == "member" && rel.object_type == "group" {
                        // 4. Group direct check
                        if relations::pg::check_direct(
                            &mut conn,
                            "group",
                            &rel.object_id,
                            relation,
                            object_type,
                            object_id,
                        )? {
                            return Ok(true);
                        }
                        // 5. Group admin override
                        if relations::pg::check_direct(
                            &mut conn,
                            "group",
                            &rel.object_id,
                            "admin",
                            object_type,
                            object_id,
                        )? {
                            return Ok(true);
                        }
                    }
                }
                Ok(false)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                // 1. Direct check
                if relations::sqlite::check_direct(
                    &mut conn,
                    "user",
                    user_id,
                    relation,
                    object_type,
                    object_id,
                )? {
                    return Ok(true);
                }
                // 2. Admin override
                if relations::sqlite::check_direct(
                    &mut conn,
                    "user",
                    user_id,
                    "admin",
                    object_type,
                    object_id,
                )? {
                    return Ok(true);
                }
                // 3. Check via group memberships
                let user_relations =
                    relations::sqlite::list_for_subject(&mut conn, "user", user_id)?;
                for rel in &user_relations {
                    if rel.relation == "member" && rel.object_type == "group" {
                        // 4. Group direct check
                        if relations::sqlite::check_direct(
                            &mut conn,
                            "group",
                            &rel.object_id,
                            relation,
                            object_type,
                            object_id,
                        )? {
                            return Ok(true);
                        }
                        // 5. Group admin override
                        if relations::sqlite::check_direct(
                            &mut conn,
                            "group",
                            &rel.object_id,
                            "admin",
                            object_type,
                            object_id,
                        )? {
                            return Ok(true);
                        }
                    }
                }
                Ok(false)
            }
        }
    }

    pub fn is_protected_admin_user(&self, user_id: &str, domain: &str) -> QueryResult<bool> {
        let user = self.find_user_by_id(user_id)?;
        if user.is_admin_account {
            return Ok(true);
        }
        let relations = self.list_relations_for_subject("user", user_id)?;
        Ok(relations
            .iter()
            .any(|r| r.relation == "admin" && r.object_type == "domain" && r.object_id == domain))
    }

    pub fn list_all_users(&self) -> QueryResult<Vec<models::User>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                users::pg::list_all(&mut conn)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                users::sqlite::list_all(&mut conn)
            }
        }
    }

    pub fn activate_user(&self, user_id: &str) -> QueryResult<models::User> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                users::pg::activate(&mut conn, user_id)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                users::sqlite::activate(&mut conn, user_id)
            }
        }
    }

    pub fn deactivate_user(&self, user_id: &str) -> QueryResult<models::User> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                users::pg::deactivate(&mut conn, user_id)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                users::sqlite::deactivate(&mut conn, user_id)
            }
        }
    }

    pub fn deactivate_account_security(&self, user_id: &str) -> QueryResult<models::User> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => account_security::pg::deactivate_account(
                &mut *pg_conn(p)?,
                user_id
                    .parse()
                    .map_err(|_| diesel::result::Error::NotFound)?,
            ),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                account_security::sqlite::deactivate_account(&mut *sqlite_conn(p)?, user_id)
            }
        }
    }

    /// Irreversibly minimize a user while keeping the UUID-bearing row as a
    /// permanent tombstone. This is not migration forwarding; callers must only
    /// use it when no forwarding/legal retention obligation needs live data.
    pub fn purge_user_tombstone(
        &self,
        user_id: &str,
        reason: Option<&str>,
    ) -> QueryResult<models::UserPurgeSummary> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                use crate::schema::pg::{
                    account_challenges, admin_review_queue, auth_credentials, browser_sessions,
                    claims, consent_grants, local_rp_claim_tickets, notification_outbox,
                    profile_claim_prefs, profiles, relations, user_authentication_activity,
                    user_keys, user_release_prefs, users as user_rows, verified_contact_methods,
                };

                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                let uid: uuid::Uuid = user_id
                    .parse()
                    .map_err(|_| diesel::result::Error::NotFound)?;
                conn.transaction(|conn| {
                    let now = liblinkkeys::timestamp::now_whole_milliseconds();
                    user_rows::table
                        .find(uid)
                        .select(user_rows::id)
                        .for_update()
                        .first::<uuid::Uuid>(conn)?;

                    let profile_ids: Vec<String> = profiles::table
                        .filter(profiles::account_id.eq(uid))
                        .select(profiles::id)
                        .load::<uuid::Uuid>(conn)?
                        .into_iter()
                        .map(|id| id.to_string())
                        .collect();
                    if !profile_ids.is_empty() {
                        diesel::delete(
                            profile_claim_prefs::table
                                .filter(profile_claim_prefs::profile_id.eq_any(&profile_ids)),
                        )
                        .execute(conn)?;
                    }

                    let credentials_revoked = diesel::update(
                        auth_credentials::table
                            .filter(auth_credentials::user_id.eq(uid))
                            .filter(auth_credentials::revoked_at.is_null()),
                    )
                    .set((
                        auth_credentials::revoked_at.eq(Some(now)),
                        auth_credentials::updated_at.eq(now),
                    ))
                    .execute(conn)?;

                    let keys_revoked = diesel::update(
                        user_keys::table
                            .filter(user_keys::user_id.eq(uid))
                            .filter(user_keys::revoked_at.is_null()),
                    )
                    .set(user_keys::revoked_at.eq(Some(now)))
                    .execute(conn)?;

                    let claims_revoked = diesel::update(
                        claims::table
                            .filter(claims::user_id.eq(uid))
                            .filter(claims::revoked_at.is_null()),
                    )
                    .set((claims::revoked_at.eq(Some(now)), claims::updated_at.eq(now)))
                    .execute(conn)?;

                    let relations_removed = diesel::update(
                        relations::table
                            .filter(
                                relations::subject_type
                                    .eq("user")
                                    .and(relations::subject_id.eq(user_id))
                                    .or(relations::object_type
                                        .eq("user")
                                        .and(relations::object_id.eq(user_id))),
                            )
                            .filter(relations::removed_at.is_null()),
                    )
                    .set((
                        relations::removed_at.eq(Some(now)),
                        relations::updated_at.eq(now),
                    ))
                    .execute(conn)?;

                    let consent_grants_deleted = diesel::delete(
                        consent_grants::table.filter(consent_grants::user_id.eq(uid)),
                    )
                    .execute(conn)?;
                    let release_prefs_deleted = diesel::delete(
                        user_release_prefs::table.filter(user_release_prefs::user_id.eq(uid)),
                    )
                    .execute(conn)?;
                    let email_verifications_deleted = 0;
                    diesel::delete(
                        notification_outbox::table.filter(notification_outbox::user_id.eq(uid)),
                    )
                    .execute(conn)?;
                    diesel::delete(
                        account_challenges::table.filter(account_challenges::user_id.eq(uid)),
                    )
                    .execute(conn)?;
                    diesel::delete(
                        verified_contact_methods::table
                            .filter(verified_contact_methods::user_id.eq(uid)),
                    )
                    .execute(conn)?;
                    diesel::delete(
                        browser_sessions::table.filter(browser_sessions::user_id.eq(uid)),
                    )
                    .execute(conn)?;
                    diesel::delete(
                        user_authentication_activity::table
                            .filter(user_authentication_activity::user_id.eq(uid)),
                    )
                    .execute(conn)?;
                    let reviews_resolved = diesel::update(
                        admin_review_queue::table
                            .filter(admin_review_queue::user_id.eq(uid))
                            .filter(admin_review_queue::status.eq("pending")),
                    )
                    .set((
                        admin_review_queue::status.eq("purged"),
                        admin_review_queue::resolved_by.eq(Some("local-purge")),
                        admin_review_queue::resolved_at.eq(Some(now)),
                        admin_review_queue::updated_at.eq(now),
                    ))
                    .execute(conn)?;

                    // Phase 4 finding (dns-less-local-rp-design.md): purge
                    // minimizes the `users` row rather than deleting it, so a
                    // local RP claim ticket's foreign key to that row never
                    // cascades away on its own. Delete the purged user's
                    // outstanding tickets explicitly.
                    let local_rp_claim_tickets_deleted = diesel::delete(
                        local_rp_claim_tickets::table
                            .filter(local_rp_claim_tickets::user_id.eq(uid)),
                    )
                    .execute(conn)?;

                    // Application claims and devices of the purged account. The
                    // `users` row stays, so no foreign key removes them.
                    {
                        use crate::schema::pg::{
                            application_claims, device_enrollment_tokens, device_enrollments,
                        };
                        diesel::delete(
                            application_claims::table
                                .filter(application_claims::subject_user_id.eq(uid)),
                        )
                        .execute(conn)?;
                        diesel::delete(
                            device_enrollment_tokens::table
                                .filter(device_enrollment_tokens::user_id.eq(uid)),
                        )
                        .execute(conn)?;
                        diesel::update(
                            device_enrollments::table
                                .filter(device_enrollments::user_id.eq(uid))
                                .filter(device_enrollments::revoked_at.is_null()),
                        )
                        .set(device_enrollments::revoked_at.eq(Some(now)))
                        .execute(conn)?;
                        // A device label is a name the person chose.
                        diesel::update(
                            device_enrollments::table.filter(device_enrollments::user_id.eq(uid)),
                        )
                        .set(device_enrollments::label.eq(None::<String>))
                        .execute(conn)?;
                    }

                    let profiles_deleted =
                        diesel::delete(profiles::table.filter(profiles::account_id.eq(uid)))
                            .execute(conn)?;
                    let user = users::pg::purge_tombstone(conn, user_id, reason)?;

                    Ok(models::UserPurgeSummary {
                        user,
                        credentials_revoked,
                        keys_revoked,
                        claims_revoked,
                        relations_removed,
                        profiles_deleted,
                        consent_grants_deleted,
                        release_prefs_deleted,
                        email_verifications_deleted,
                        reviews_resolved,
                        local_rp_claim_tickets_deleted,
                    })
                })
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                use crate::schema::sqlite::{
                    account_challenges, admin_review_queue, auth_credentials, browser_sessions,
                    claims, consent_grants, local_rp_claim_tickets, notification_outbox,
                    profile_claim_prefs, profiles, relations, user_authentication_activity,
                    user_keys, user_release_prefs, verified_contact_methods,
                };

                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                conn.transaction(|conn| {
                    let now = liblinkkeys::timestamp::now_whole_milliseconds().to_db_text();

                    let profile_ids: Vec<String> = profiles::table
                        .filter(profiles::account_id.eq(user_id))
                        .select(profiles::id)
                        .load::<String>(conn)?;
                    if !profile_ids.is_empty() {
                        diesel::delete(
                            profile_claim_prefs::table
                                .filter(profile_claim_prefs::profile_id.eq_any(&profile_ids)),
                        )
                        .execute(conn)?;
                    }

                    let credentials_revoked = diesel::update(
                        auth_credentials::table
                            .filter(auth_credentials::user_id.eq(user_id))
                            .filter(auth_credentials::revoked_at.is_null()),
                    )
                    .set((
                        auth_credentials::revoked_at.eq(Some(&now)),
                        auth_credentials::updated_at.eq(&now),
                    ))
                    .execute(conn)?;

                    let keys_revoked = diesel::update(
                        user_keys::table
                            .filter(user_keys::user_id.eq(user_id))
                            .filter(user_keys::revoked_at.is_null()),
                    )
                    .set(user_keys::revoked_at.eq(Some(&now)))
                    .execute(conn)?;

                    let claims_revoked = diesel::update(
                        claims::table
                            .filter(claims::user_id.eq(user_id))
                            .filter(claims::revoked_at.is_null()),
                    )
                    .set((
                        claims::revoked_at.eq(Some(&now)),
                        claims::updated_at.eq(&now),
                    ))
                    .execute(conn)?;

                    let relations_removed = diesel::update(
                        relations::table
                            .filter(
                                relations::subject_type
                                    .eq("user")
                                    .and(relations::subject_id.eq(user_id))
                                    .or(relations::object_type
                                        .eq("user")
                                        .and(relations::object_id.eq(user_id))),
                            )
                            .filter(relations::removed_at.is_null()),
                    )
                    .set((
                        relations::removed_at.eq(Some(&now)),
                        relations::updated_at.eq(&now),
                    ))
                    .execute(conn)?;

                    let consent_grants_deleted = diesel::delete(
                        consent_grants::table.filter(consent_grants::user_id.eq(user_id)),
                    )
                    .execute(conn)?;
                    let release_prefs_deleted = diesel::delete(
                        user_release_prefs::table.filter(user_release_prefs::user_id.eq(user_id)),
                    )
                    .execute(conn)?;
                    let email_verifications_deleted = 0;
                    diesel::delete(
                        notification_outbox::table.filter(notification_outbox::user_id.eq(user_id)),
                    )
                    .execute(conn)?;
                    diesel::delete(
                        account_challenges::table.filter(account_challenges::user_id.eq(user_id)),
                    )
                    .execute(conn)?;
                    diesel::delete(
                        verified_contact_methods::table
                            .filter(verified_contact_methods::user_id.eq(user_id)),
                    )
                    .execute(conn)?;
                    diesel::delete(
                        browser_sessions::table.filter(browser_sessions::user_id.eq(user_id)),
                    )
                    .execute(conn)?;
                    diesel::delete(
                        user_authentication_activity::table
                            .filter(user_authentication_activity::user_id.eq(user_id)),
                    )
                    .execute(conn)?;
                    let reviews_resolved = diesel::update(
                        admin_review_queue::table
                            .filter(admin_review_queue::user_id.eq(user_id))
                            .filter(admin_review_queue::status.eq("pending")),
                    )
                    .set((
                        admin_review_queue::status.eq("purged"),
                        admin_review_queue::resolved_by.eq(Some("local-purge")),
                        admin_review_queue::resolved_at.eq(Some(&now)),
                        admin_review_queue::updated_at.eq(&now),
                    ))
                    .execute(conn)?;

                    // See the postgres arm above (Phase 4 finding): purge
                    // minimizes the `users` row, so delete the purged user's
                    // outstanding local RP claim tickets explicitly.
                    let local_rp_claim_tickets_deleted = diesel::delete(
                        local_rp_claim_tickets::table
                            .filter(local_rp_claim_tickets::user_id.eq(user_id)),
                    )
                    .execute(conn)?;

                    // Application claims and devices of the purged account. The
                    // `users` row stays, so no foreign key removes them.
                    {
                        use crate::schema::sqlite::{
                            application_claims, device_enrollment_tokens, device_enrollments,
                        };
                        diesel::delete(
                            application_claims::table
                                .filter(application_claims::subject_user_id.eq(user_id)),
                        )
                        .execute(conn)?;
                        diesel::delete(
                            device_enrollment_tokens::table
                                .filter(device_enrollment_tokens::user_id.eq(user_id)),
                        )
                        .execute(conn)?;
                        diesel::update(
                            device_enrollments::table
                                .filter(device_enrollments::user_id.eq(user_id))
                                .filter(device_enrollments::revoked_at.is_null()),
                        )
                        .set(device_enrollments::revoked_at.eq(Some(&now)))
                        .execute(conn)?;
                        // A device label is a name the person chose.
                        diesel::update(
                            device_enrollments::table
                                .filter(device_enrollments::user_id.eq(user_id)),
                        )
                        .set(device_enrollments::label.eq(None::<String>))
                        .execute(conn)?;
                    }

                    let profiles_deleted =
                        diesel::delete(profiles::table.filter(profiles::account_id.eq(user_id)))
                            .execute(conn)?;
                    let user = users::sqlite::purge_tombstone(conn, user_id, reason)?;

                    Ok(models::UserPurgeSummary {
                        user,
                        credentials_revoked,
                        keys_revoked,
                        claims_revoked,
                        relations_removed,
                        profiles_deleted,
                        consent_grants_deleted,
                        release_prefs_deleted,
                        email_verifications_deleted,
                        reviews_resolved,
                        local_rp_claim_tickets_deleted,
                    })
                })
            }
        }
    }

    pub fn find_credential_by_id(&self, id: &str) -> QueryResult<models::AuthCredential> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                auth_credentials::pg::find_by_id(&mut conn, id)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                auth_credentials::sqlite::find_by_id(&mut conn, id)
            }
        }
    }

    pub fn find_claim_by_id(&self, id: &str) -> QueryResult<models::ClaimRow> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                claims::pg::find_by_id(&mut conn, id)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                claims::sqlite::find_by_id(&mut conn, id)
            }
        }
    }

    pub fn revoke_all_credentials_for_user(&self, user_id: &str) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                auth_credentials::pg::revoke_all_for_user(&mut conn, user_id)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                auth_credentials::sqlite::revoke_all_for_user(&mut conn, user_id)
            }
        }
    }

    pub fn remove_credential(&self, credential_id: &str) -> QueryResult<models::AuthCredential> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                auth_credentials::pg::remove(&mut conn, credential_id)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                auth_credentials::sqlite::remove(&mut conn, credential_id)
            }
        }
    }

    pub fn remove_claim(&self, claim_id: &str) -> QueryResult<models::ClaimRow> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                claims::pg::remove(&mut conn, claim_id)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                claims::sqlite::remove(&mut conn, claim_id)
            }
        }
    }

    /// Create a user (human account) and provision its profiles atomically: a
    /// default presentable profile whose id REUSES the account id (so existing
    /// claims/assertions that reference the account id keep resolving — the
    /// migration to profiles is value-preserving), plus a fresh never-leaked
    /// root anchor profile.
    pub fn create_user(&self, username: &str, display_name: &str) -> QueryResult<models::User> {
        self.create_account(username, display_name, None)
    }

    /// Create an account with its root and default profiles. With
    /// `application_id` it is an application account.
    pub fn create_account(
        &self,
        username: &str,
        display_name: &str,
        application_id: Option<&str>,
    ) -> QueryResult<models::User> {
        let domain = crate::conversions::get_domain_name();
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                conn.transaction(|conn| {
                    let user = users::pg::create(conn, username, display_name, application_id)?;
                    let account_id: uuid::Uuid = user
                        .id
                        .parse()
                        .map_err(|_| diesel::result::Error::NotFound)?;
                    profiles::pg::create(conn, account_id, account_id, &domain, false, None)?;
                    profiles::pg::create(
                        conn,
                        uuid::Uuid::now_v7(),
                        account_id,
                        &domain,
                        true,
                        Some("root"),
                    )?;
                    Ok(user)
                })
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                conn.transaction(|conn| {
                    let user = users::sqlite::create(conn, username, display_name, application_id)?;
                    profiles::sqlite::create(conn, &user.id, &user.id, &domain, false, None)?;
                    profiles::sqlite::create(
                        conn,
                        &uuid::Uuid::now_v7().to_string(),
                        &user.id,
                        &domain,
                        true,
                        Some("root"),
                    )?;
                    Ok(user)
                })
            }
        }
    }

    /// All profiles for an account (root + presentable), oldest first.
    pub fn list_profiles_for_account(&self, account_id: &str) -> QueryResult<Vec<models::Profile>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                let aid: uuid::Uuid = account_id
                    .parse()
                    .map_err(|_| diesel::result::Error::NotFound)?;
                profiles::pg::list_for_account(&mut conn, aid)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                profiles::sqlite::list_for_account(&mut conn, account_id)
            }
        }
    }

    /// The presentable (non-root) profiles for an account — the personas a login
    /// may present. The root anchor is excluded (it is never leaked).
    pub fn list_presentable_profiles_for_account(
        &self,
        account_id: &str,
    ) -> QueryResult<Vec<models::Profile>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                let aid: uuid::Uuid = account_id
                    .parse()
                    .map_err(|_| diesel::result::Error::NotFound)?;
                profiles::pg::list_presentable_for_account(&mut conn, aid)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                profiles::sqlite::list_presentable_for_account(&mut conn, account_id)
            }
        }
    }

    /// Create a presentable profile, enforcing the per-account cap on TOTAL
    /// presentable profiles (`MAX_PROFILES_PER_ACCOUNT`, default 1). NB: the
    /// default profile created at account creation already counts, so at the
    /// default of 1 this always rejects — additional personas require raising
    /// the cap. `Err` when the cap is reached. (Count-then-create is not atomic;
    /// a concurrent racer could exceed the cap by one — acceptable pre-alpha.)
    ///
    /// NOT YET SAFE to use beyond the default profile: claims and `find_user_by_id`
    /// are still keyed by the account id, so a non-default persona resolves no
    /// claims and its userinfo redemption 404s (fail-closed, not a leak). Raising
    /// the cap and using extra personas must wait for per-profile claim keying +
    /// threading the resolved subject through the consent grant.
    pub fn create_presentable_profile(
        &self,
        account_id: &str,
        label: Option<&str>,
    ) -> Result<models::Profile, String> {
        let domain = crate::conversions::get_domain_name();
        let limit = max_profiles_per_account();
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let mut conn = p.get().map_err(|e| e.to_string())?;
                let aid: uuid::Uuid = account_id
                    .parse()
                    .map_err(|_| "invalid account id".to_string())?;
                let n = profiles::pg::count_presentable_for_account(&mut conn, aid)
                    .map_err(|e| e.to_string())?;
                if n >= limit {
                    return Err("profile limit reached".to_string());
                }
                profiles::pg::create(&mut conn, uuid::Uuid::now_v7(), aid, &domain, false, label)
                    .map_err(|e| e.to_string())
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                let mut conn = p.get().map_err(|e| e.to_string())?;
                let n = profiles::sqlite::count_presentable_for_account(&mut conn, account_id)
                    .map_err(|e| e.to_string())?;
                if n >= limit {
                    return Err("profile limit reached".to_string());
                }
                profiles::sqlite::create(
                    &mut conn,
                    &uuid::Uuid::now_v7().to_string(),
                    account_id,
                    &domain,
                    false,
                    label,
                )
                .map_err(|e| e.to_string())
            }
        }
    }

    /// Idempotently seed the claim-type policy registry with the starter
    /// defaults (insert-if-absent, so admin edits are never overwritten) and, on
    /// first boot only, seed the per-audience release policy from the deprecated
    /// `CONSENT_FORCED_ALLOW` / `CONSENT_FORCED_DENY` env vars into the global
    /// `*` audience. Run at startup after migrations. Returns how many registry
    /// entries were newly inserted.
    pub fn seed_default_policies(&self) -> QueryResult<usize> {
        // TODO(later-session): remove the env-var seed once all deployments have
        // migrated their release policy into the database. `release_policies` is
        // the source of truth; the env vars are a one-time bootstrap.
        let parse_env = |var: &str| {
            std::env::var(var)
                .unwrap_or_default()
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect::<Vec<String>>()
        };
        let forced_allow = parse_env("CONSENT_FORCED_ALLOW");
        let forced_deny = parse_env("CONSENT_FORCED_DENY");
        let release_policy_deletes = parse_release_policy_delete_env();
        let release_policies = parse_release_policy_env();
        let trusted_issuers = parse_trusted_issuers_env();

        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                let mut inserted = 0;
                for policy in claim_policy::default_registry() {
                    inserted += claim_policy::pg::insert_policy_if_absent(&mut conn, policy)?;
                }
                if claim_policy::pg::count_release_policies(&mut conn)? == 0 {
                    for ct in &forced_allow {
                        claim_policy::pg::upsert_release_policy(
                            &mut conn,
                            "*",
                            ct,
                            "forced_allow",
                        )?;
                    }
                    for ct in &forced_deny {
                        claim_policy::pg::upsert_release_policy(&mut conn, "*", ct, "forced_deny")?;
                    }
                }
                for (audience, claim_type) in &release_policy_deletes {
                    claim_policy::pg::delete_release_policy(&mut conn, audience, claim_type)?;
                }
                for (audience, claim_type, disposition) in &release_policies {
                    claim_policy::pg::upsert_release_policy(
                        &mut conn,
                        audience,
                        claim_type,
                        disposition,
                    )?;
                }
                for (claim_type, issuer_domain) in &trusted_issuers {
                    claim_policy::pg::add_trusted_issuer(&mut conn, claim_type, issuer_domain)?;
                }
                Ok(inserted)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                let mut inserted = 0;
                for policy in claim_policy::default_registry() {
                    inserted += claim_policy::sqlite::insert_policy_if_absent(&mut conn, policy)?;
                }
                if claim_policy::sqlite::count_release_policies(&mut conn)? == 0 {
                    for ct in &forced_allow {
                        claim_policy::sqlite::upsert_release_policy(
                            &mut conn,
                            "*",
                            ct,
                            "forced_allow",
                        )?;
                    }
                    for ct in &forced_deny {
                        claim_policy::sqlite::upsert_release_policy(
                            &mut conn,
                            "*",
                            ct,
                            "forced_deny",
                        )?;
                    }
                }
                for (audience, claim_type) in &release_policy_deletes {
                    claim_policy::sqlite::delete_release_policy(&mut conn, audience, claim_type)?;
                }
                for (audience, claim_type, disposition) in &release_policies {
                    claim_policy::sqlite::upsert_release_policy(
                        &mut conn,
                        audience,
                        claim_type,
                        disposition,
                    )?;
                }
                for (claim_type, issuer_domain) in &trusted_issuers {
                    claim_policy::sqlite::add_trusted_issuer(&mut conn, claim_type, issuer_domain)?;
                }
                Ok(inserted)
            }
        }
    }

    // ---- Claim-type policy registry & related policy tables ----
    //
    // Thin DbPool wrappers over `claim_policy::{pg,sqlite}`, dispatching on the
    // backend. The pure set/sign decision lives in `liblinkkeys::claim_policy`;
    // these are storage only.

    pub fn list_claim_policies(&self) -> QueryResult<Vec<models::ClaimTypePolicy>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => claim_policy::pg::list_policies(&mut *pg_conn(p)?),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => claim_policy::sqlite::list_policies(&mut *sqlite_conn(p)?),
        }
    }

    pub fn find_claim_policy(
        &self,
        claim_type: &str,
    ) -> QueryResult<Option<models::ClaimTypePolicy>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => claim_policy::pg::find_policy(&mut *pg_conn(p)?, claim_type),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                claim_policy::sqlite::find_policy(&mut *sqlite_conn(p)?, claim_type)
            }
        }
    }

    pub fn upsert_claim_policy(&self, policy: models::ClaimTypePolicy) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => claim_policy::pg::upsert_policy(&mut *pg_conn(p)?, policy),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => claim_policy::sqlite::upsert_policy(&mut *sqlite_conn(p)?, policy),
        }
    }

    pub fn delete_claim_policy(&self, claim_type: &str) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => claim_policy::pg::delete_policy(&mut *pg_conn(p)?, claim_type),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                claim_policy::sqlite::delete_policy(&mut *sqlite_conn(p)?, claim_type)
            }
        }
    }

    // -- Per-locale claim-type labels (operator overrides of the built-in
    // liblinkkeys i18n catalog) --

    pub fn list_claim_labels_i18n(
        &self,
        claim_type: &str,
    ) -> QueryResult<Vec<models::ClaimLabelI18n>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                claim_policy::pg::list_claim_labels(&mut *pg_conn(p)?, claim_type)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                claim_policy::sqlite::list_claim_labels(&mut *sqlite_conn(p)?, claim_type)
            }
        }
    }

    pub fn find_claim_label_i18n(
        &self,
        claim_type: &str,
        locale: &str,
    ) -> QueryResult<Option<models::ClaimLabelI18n>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                claim_policy::pg::find_claim_label(&mut *pg_conn(p)?, claim_type, locale)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                claim_policy::sqlite::find_claim_label(&mut *sqlite_conn(p)?, claim_type, locale)
            }
        }
    }

    pub fn upsert_claim_label_i18n(&self, label: models::ClaimLabelI18n) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => claim_policy::pg::upsert_claim_label(&mut *pg_conn(p)?, label),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                claim_policy::sqlite::upsert_claim_label(&mut *sqlite_conn(p)?, label)
            }
        }
    }

    pub fn delete_claim_label_i18n(&self, claim_type: &str, locale: &str) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                claim_policy::pg::delete_claim_label(&mut *pg_conn(p)?, claim_type, locale)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                claim_policy::sqlite::delete_claim_label(&mut *sqlite_conn(p)?, claim_type, locale)
            }
        }
    }

    /// Resolve the human label + description to show for `claim_type` in
    /// `locale`, in order: this domain's own per-locale override (exact locale,
    /// then its language-only form, then its own `en-US` row) -> the built-in
    /// `liblinkkeys::i18n` catalog (`claim.<type>.label` / `.description`,
    /// which applies its own locale -> language -> en-US fallback) -> the base
    /// `ClaimTypePolicy.label`/`.description` this domain registered -> the
    /// raw claim_type as an absolute last resort (an unregistered type).
    pub fn resolved_label(&self, claim_type: &str, locale: &str) -> QueryResult<(String, String)> {
        let overrides = self.list_claim_labels_i18n(claim_type)?;
        let lang = locale.split(['-', '_']).next().unwrap_or(locale);
        let db_row = overrides
            .iter()
            .find(|l| l.locale.eq_ignore_ascii_case(locale))
            .or_else(|| {
                overrides
                    .iter()
                    .find(|l| l.locale.eq_ignore_ascii_case(lang))
            })
            .or_else(|| {
                overrides
                    .iter()
                    .find(|l| l.locale.eq_ignore_ascii_case(liblinkkeys::i18n::EN_US))
            });
        if let Some(row) = db_row {
            return Ok((
                row.label.clone(),
                row.description.clone().unwrap_or_default(),
            ));
        }

        let label_key = format!("claim.{claim_type}.label");
        let desc_key = format!("claim.{claim_type}.description");
        let builtin_label = liblinkkeys::i18n::t(locale, &label_key);
        if builtin_label != label_key {
            let desc = liblinkkeys::i18n::t(locale, &desc_key);
            let desc = if desc == desc_key { "" } else { desc };
            return Ok((builtin_label.to_string(), desc.to_string()));
        }

        match self.find_claim_policy(claim_type)? {
            Some(policy) => Ok((policy.label, policy.description)),
            None => Ok((claim_type.to_string(), String::new())),
        }
    }

    pub fn get_profile_pref(
        &self,
        profile_id: &str,
        claim_type: &str,
    ) -> QueryResult<Option<bool>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                claim_policy::pg::get_pref(&mut *pg_conn(p)?, profile_id, claim_type)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                claim_policy::sqlite::get_pref(&mut *sqlite_conn(p)?, profile_id, claim_type)
            }
        }
    }

    pub fn list_profile_prefs(
        &self,
        profile_id: &str,
    ) -> QueryResult<Vec<models::ProfileClaimPref>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                claim_policy::pg::list_prefs_for_profile(&mut *pg_conn(p)?, profile_id)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                claim_policy::sqlite::list_prefs_for_profile(&mut *sqlite_conn(p)?, profile_id)
            }
        }
    }

    pub fn upsert_profile_pref(
        &self,
        profile_id: &str,
        claim_type: &str,
        auto_sign: bool,
    ) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                claim_policy::pg::upsert_pref(&mut *pg_conn(p)?, profile_id, claim_type, auto_sign)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => claim_policy::sqlite::upsert_pref(
                &mut *sqlite_conn(p)?,
                profile_id,
                claim_type,
                auto_sign,
            ),
        }
    }

    pub fn list_trusted_issuers_for(&self, claim_type: &str) -> QueryResult<Vec<String>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                claim_policy::pg::list_trusted_issuers_for(&mut *pg_conn(p)?, claim_type)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                claim_policy::sqlite::list_trusted_issuers_for(&mut *sqlite_conn(p)?, claim_type)
            }
        }
    }

    pub fn list_all_trusted_issuers(&self) -> QueryResult<Vec<models::TrustedIssuer>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => claim_policy::pg::list_all_trusted_issuers(&mut *pg_conn(p)?),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                claim_policy::sqlite::list_all_trusted_issuers(&mut *sqlite_conn(p)?)
            }
        }
    }

    pub fn add_trusted_issuer(&self, claim_type: &str, issuer_domain: &str) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                claim_policy::pg::add_trusted_issuer(&mut *pg_conn(p)?, claim_type, issuer_domain)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => claim_policy::sqlite::add_trusted_issuer(
                &mut *sqlite_conn(p)?,
                claim_type,
                issuer_domain,
            ),
        }
    }

    pub fn remove_trusted_issuer(
        &self,
        claim_type: &str,
        issuer_domain: &str,
    ) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => claim_policy::pg::remove_trusted_issuer(
                &mut *pg_conn(p)?,
                claim_type,
                issuer_domain,
            ),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => claim_policy::sqlite::remove_trusted_issuer(
                &mut *sqlite_conn(p)?,
                claim_type,
                issuer_domain,
            ),
        }
    }

    pub fn list_release_policies(&self) -> QueryResult<Vec<models::ReleasePolicy>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => claim_policy::pg::list_release_policies(&mut *pg_conn(p)?),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => claim_policy::sqlite::list_release_policies(&mut *sqlite_conn(p)?),
        }
    }

    pub fn list_release_policies_for_audience(
        &self,
        audience: &str,
    ) -> QueryResult<Vec<models::ReleasePolicy>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                claim_policy::pg::list_release_policies_for_audience(&mut *pg_conn(p)?, audience)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => claim_policy::sqlite::list_release_policies_for_audience(
                &mut *sqlite_conn(p)?,
                audience,
            ),
        }
    }

    pub fn upsert_release_policy(
        &self,
        audience: &str,
        claim_type: &str,
        disposition: &str,
    ) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => claim_policy::pg::upsert_release_policy(
                &mut *pg_conn(p)?,
                audience,
                claim_type,
                disposition,
            ),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => claim_policy::sqlite::upsert_release_policy(
                &mut *sqlite_conn(p)?,
                audience,
                claim_type,
                disposition,
            ),
        }
    }

    pub fn delete_release_policy(&self, audience: &str, claim_type: &str) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                claim_policy::pg::delete_release_policy(&mut *pg_conn(p)?, audience, claim_type)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => claim_policy::sqlite::delete_release_policy(
                &mut *sqlite_conn(p)?,
                audience,
                claim_type,
            ),
        }
    }

    pub fn list_pending_approvals(&self) -> QueryResult<Vec<models::ClaimApproval>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => claim_policy::pg::list_pending_approvals(&mut *pg_conn(p)?),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                claim_policy::sqlite::list_pending_approvals(&mut *sqlite_conn(p)?)
            }
        }
    }

    pub fn find_approval(&self, id: &str) -> QueryResult<models::ClaimApproval> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let uid: uuid::Uuid = id.parse().map_err(|_| diesel::result::Error::NotFound)?;
                claim_policy::pg::find_approval(&mut *pg_conn(p)?, uid)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => claim_policy::sqlite::find_approval(&mut *sqlite_conn(p)?, id),
        }
    }

    pub fn enqueue_approval(
        &self,
        user_id: &str,
        claim_type: &str,
        claim_value: &[u8],
    ) -> QueryResult<String> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let id = uuid::Uuid::now_v7();
                let uid: uuid::Uuid = user_id
                    .parse()
                    .map_err(|_| diesel::result::Error::NotFound)?;
                claim_policy::pg::enqueue_approval(
                    &mut *pg_conn(p)?,
                    id,
                    uid,
                    claim_type,
                    claim_value,
                )?;
                Ok(id.to_string())
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                let id = uuid::Uuid::now_v7().to_string();
                claim_policy::sqlite::enqueue_approval(
                    &mut *sqlite_conn(p)?,
                    &id,
                    user_id,
                    claim_type,
                    claim_value,
                )?;
                Ok(id)
            }
        }
    }

    pub fn resolve_approval(
        &self,
        id: &str,
        status: &str,
        resolved_by: &str,
    ) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let uid: uuid::Uuid = id.parse().map_err(|_| diesel::result::Error::NotFound)?;
                claim_policy::pg::resolve_approval(&mut *pg_conn(p)?, uid, status, resolved_by)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => claim_policy::sqlite::resolve_approval(
                &mut *sqlite_conn(p)?,
                id,
                status,
                resolved_by,
            ),
        }
    }

    /// Enqueue a non-claim admin review item (e.g. a key-mismatch needing human
    /// review). Returns the new review id.
    pub fn enqueue_review(
        &self,
        kind: &str,
        subject: Option<&str>,
        detail: Option<&str>,
    ) -> QueryResult<String> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let id = uuid::Uuid::now_v7();
                claim_policy::pg::enqueue_review(&mut *pg_conn(p)?, id, kind, subject, detail)?;
                Ok(id.to_string())
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                let id = uuid::Uuid::now_v7().to_string();
                claim_policy::sqlite::enqueue_review(
                    &mut *sqlite_conn(p)?,
                    &id,
                    kind,
                    subject,
                    detail,
                )?;
                Ok(id)
            }
        }
    }

    pub fn list_pending_reviews(&self, kind: &str) -> QueryResult<Vec<models::AdminReview>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => claim_policy::pg::list_pending_reviews(&mut *pg_conn(p)?, kind),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                claim_policy::sqlite::list_pending_reviews(&mut *sqlite_conn(p)?, kind)
            }
        }
    }

    /// Append an audit-log event. Best-effort context; never carries secrets.
    pub fn write_audit(
        &self,
        event: &str,
        subject: Option<&str>,
        actor: Option<&str>,
        detail: Option<&str>,
    ) -> QueryResult<String> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let id = uuid::Uuid::now_v7();
                claim_policy::pg::write_audit(
                    &mut *pg_conn(p)?,
                    id,
                    event,
                    subject,
                    actor,
                    detail,
                )?;
                Ok(id.to_string())
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                let id = uuid::Uuid::now_v7().to_string();
                claim_policy::sqlite::write_audit(
                    &mut *sqlite_conn(p)?,
                    &id,
                    event,
                    subject,
                    actor,
                    detail,
                )?;
                Ok(id)
            }
        }
    }

    pub fn list_audit(&self, limit: i64) -> QueryResult<Vec<models::AuditEntry>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => claim_policy::pg::list_audit(&mut *pg_conn(p)?, limit),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => claim_policy::sqlite::list_audit(&mut *sqlite_conn(p)?, limit),
        }
    }

    // -- Domain fingerprint pins (SEC-01 TOFU) --

    pub fn find_domain_pin(&self, domain: &str) -> QueryResult<Option<models::DomainKeyPin>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => domain_pins::pg::find(&mut *pg_conn(p)?, domain),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => domain_pins::sqlite::find(&mut *sqlite_conn(p)?, domain),
        }
    }

    pub fn create_domain_pin(&self, domain: &str, fingerprints: &str) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => domain_pins::pg::create(&mut *pg_conn(p)?, domain, fingerprints),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                domain_pins::sqlite::create(&mut *sqlite_conn(p)?, domain, fingerprints)
            }
        }
    }

    pub fn rotate_domain_pin(&self, domain: &str, fingerprints: &str) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => domain_pins::pg::rotate(&mut *pg_conn(p)?, domain, fingerprints),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                domain_pins::sqlite::rotate(&mut *sqlite_conn(p)?, domain, fingerprints)
            }
        }
    }

    pub fn touch_domain_pin(&self, domain: &str) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => domain_pins::pg::touch(&mut *pg_conn(p)?, domain),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => domain_pins::sqlite::touch(&mut *sqlite_conn(p)?, domain),
        }
    }

    pub fn list_domain_pins(&self) -> QueryResult<Vec<models::DomainKeyPin>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => domain_pins::pg::list_all(&mut *pg_conn(p)?),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => domain_pins::sqlite::list_all(&mut *sqlite_conn(p)?),
        }
    }

    // -- Issued revocation certificates (SEC-08) --

    pub fn insert_issued_revocation(
        &self,
        target_key_id: &str,
        target_fingerprint: &str,
        revoked_at: time::OffsetDateTime,
        cert: &[u8],
    ) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => issued_revocations::pg::insert(
                &mut *pg_conn(p)?,
                target_key_id,
                target_fingerprint,
                revoked_at,
                cert,
            ),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => issued_revocations::sqlite::insert(
                &mut *sqlite_conn(p)?,
                target_key_id,
                target_fingerprint,
                revoked_at,
                cert,
            ),
        }
    }

    pub fn list_issued_revocations_since(
        &self,
        since: Option<time::OffsetDateTime>,
    ) -> QueryResult<Vec<models::IssuedRevocation>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => issued_revocations::pg::list_since(&mut *pg_conn(p)?, since),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                issued_revocations::sqlite::list_since(&mut *sqlite_conn(p)?, since)
            }
        }
    }

    pub fn has_issued_revocations_since(&self, since: time::OffsetDateTime) -> QueryResult<bool> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => issued_revocations::pg::exists_since(&mut *pg_conn(p)?, since),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                issued_revocations::sqlite::exists_since(&mut *sqlite_conn(p)?, since)
            }
        }
    }

    // -- Application keys (docs/application-keys.md) --

    pub fn upsert_application_instance(
        &self,
        subject_user_id: &str,
        application_id: &str,
        instance_id: &str,
        enrolled_at: time::OffsetDateTime,
    ) -> QueryResult<models::ApplicationInstance> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => application_keys::pg::upsert_instance(
                &mut *pg_conn(p)?,
                subject_user_id,
                application_id,
                instance_id,
                enrolled_at,
            ),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => application_keys::sqlite::upsert_instance(
                &mut *sqlite_conn(p)?,
                subject_user_id,
                application_id,
                instance_id,
                enrolled_at,
            ),
        }
    }

    pub fn find_application_instance(
        &self,
        subject_user_id: &str,
        application_id: &str,
        instance_id: &str,
    ) -> QueryResult<Option<models::ApplicationInstance>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => application_keys::pg::find_instance(
                &mut *pg_conn(p)?,
                subject_user_id,
                application_id,
                instance_id,
            ),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => application_keys::sqlite::find_instance(
                &mut *sqlite_conn(p)?,
                subject_user_id,
                application_id,
                instance_id,
            ),
        }
    }

    pub fn record_application_trust_reset(
        &self,
        instance_row_id: &str,
        at: time::OffsetDateTime,
    ) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                application_keys::pg::record_trust_reset(&mut *pg_conn(p)?, instance_row_id, at)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => application_keys::sqlite::record_trust_reset(
                &mut *sqlite_conn(p)?,
                instance_row_id,
                at,
            ),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn insert_application_key(
        &self,
        instance_row_id: &str,
        key_id: &str,
        key_usage: &str,
        algorithm: &str,
        public_key: &[u8],
        fingerprint: &str,
        created_at: time::OffsetDateTime,
        expires_at: time::OffsetDateTime,
    ) -> QueryResult<models::ApplicationKey> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => application_keys::pg::insert_key(
                &mut *pg_conn(p)?,
                instance_row_id,
                key_id,
                key_usage,
                algorithm,
                public_key,
                fingerprint,
                created_at,
                expires_at,
            ),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => application_keys::sqlite::insert_key(
                &mut *sqlite_conn(p)?,
                instance_row_id,
                key_id,
                key_usage,
                algorithm,
                public_key,
                fingerprint,
                created_at,
                expires_at,
            ),
        }
    }

    pub fn find_application_key(
        &self,
        instance_row_id: &str,
        key_id: &str,
    ) -> QueryResult<Option<models::ApplicationKey>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                application_keys::pg::find_key(&mut *pg_conn(p)?, instance_row_id, key_id)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                application_keys::sqlite::find_key(&mut *sqlite_conn(p)?, instance_row_id, key_id)
            }
        }
    }

    /// Every stored application-key attestation.
    pub fn list_all_application_key_attestations(
        &self,
    ) -> QueryResult<Vec<models::ApplicationKeyAttestationRecord>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => application_keys::pg::list_all_attestations(&mut *pg_conn(p)?),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                application_keys::sqlite::list_all_attestations(&mut *sqlite_conn(p)?)
            }
        }
    }

    pub fn find_application_key_by_row_id(
        &self,
        row_id: &str,
    ) -> QueryResult<Option<models::ApplicationKey>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                application_keys::pg::find_key_by_row_id(&mut *pg_conn(p)?, row_id)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                application_keys::sqlite::find_key_by_row_id(&mut *sqlite_conn(p)?, row_id)
            }
        }
    }

    pub fn list_application_keys(
        &self,
        instance_row_id: &str,
    ) -> QueryResult<Vec<models::ApplicationKey>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                application_keys::pg::list_keys(&mut *pg_conn(p)?, instance_row_id)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                application_keys::sqlite::list_keys(&mut *sqlite_conn(p)?, instance_row_id)
            }
        }
    }

    /// Counts only non-revoked keys.
    pub fn count_application_keys(&self, instance_row_id: &str) -> QueryResult<i64> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                application_keys::pg::count_keys(&mut *pg_conn(p)?, instance_row_id)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                application_keys::sqlite::count_keys(&mut *sqlite_conn(p)?, instance_row_id)
            }
        }
    }

    pub fn revoke_application_key(
        &self,
        instance_row_id: &str,
        key_id: &str,
        revoked_at: time::OffsetDateTime,
    ) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => application_keys::pg::revoke_key(
                &mut *pg_conn(p)?,
                instance_row_id,
                key_id,
                revoked_at,
            ),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => application_keys::sqlite::revoke_key(
                &mut *sqlite_conn(p)?,
                instance_row_id,
                key_id,
                revoked_at,
            ),
        }
    }

    /// On conflict on `application_key_row_id`, replaces the stored
    /// attestation bytes (renewal).
    pub fn upsert_application_key_attestation(
        &self,
        application_key_row_id: &str,
        signed_attestation: &[u8],
        attested_at: time::OffsetDateTime,
        expires_at: time::OffsetDateTime,
    ) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => application_keys::pg::upsert_attestation(
                &mut *pg_conn(p)?,
                application_key_row_id,
                signed_attestation,
                attested_at,
                expires_at,
            ),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => application_keys::sqlite::upsert_attestation(
                &mut *sqlite_conn(p)?,
                application_key_row_id,
                signed_attestation,
                attested_at,
                expires_at,
            ),
        }
    }

    pub fn get_application_key_attestation(
        &self,
        application_key_row_id: &str,
    ) -> QueryResult<Option<models::ApplicationKeyAttestationRecord>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                application_keys::pg::get_attestation(&mut *pg_conn(p)?, application_key_row_id)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => application_keys::sqlite::get_attestation(
                &mut *sqlite_conn(p)?,
                application_key_row_id,
            ),
        }
    }

    /// Permanent and idempotent (a repeat is a no-op).
    pub fn insert_application_key_revocation(
        &self,
        instance_row_id: &str,
        target_key_id: &str,
        target_fingerprint: &str,
        revoked_at: time::OffsetDateTime,
        record: &[u8],
    ) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => application_keys::pg::insert_revocation(
                &mut *pg_conn(p)?,
                instance_row_id,
                target_key_id,
                target_fingerprint,
                revoked_at,
                record,
            ),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => application_keys::sqlite::insert_revocation(
                &mut *sqlite_conn(p)?,
                instance_row_id,
                target_key_id,
                target_fingerprint,
                revoked_at,
                record,
            ),
        }
    }

    pub fn list_application_key_revocations_since(
        &self,
        instance_row_id: &str,
        since: Option<time::OffsetDateTime>,
    ) -> QueryResult<Vec<models::ApplicationKeyRevocationRecord>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => application_keys::pg::list_revocations_since(
                &mut *pg_conn(p)?,
                instance_row_id,
                since,
            ),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => application_keys::sqlite::list_revocations_since(
                &mut *sqlite_conn(p)?,
                instance_row_id,
                since,
            ),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn insert_application_key_challenge(
        &self,
        challenge_id: &str,
        subject_user_id: &str,
        application_id: &str,
        instance_id: &str,
        purpose: &str,
        key_usage: &str,
        algorithm: &str,
        public_key: &[u8],
        nonce: &[u8],
        expires_at: time::OffsetDateTime,
    ) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => application_keys::pg::insert_challenge(
                &mut *pg_conn(p)?,
                challenge_id,
                subject_user_id,
                application_id,
                instance_id,
                purpose,
                key_usage,
                algorithm,
                public_key,
                nonce,
                expires_at,
            ),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => application_keys::sqlite::insert_challenge(
                &mut *sqlite_conn(p)?,
                challenge_id,
                subject_user_id,
                application_id,
                instance_id,
                purpose,
                key_usage,
                algorithm,
                public_key,
                nonce,
                expires_at,
            ),
        }
    }

    /// Atomic single-use consumption; see `application_keys::{pg,sqlite}::consume_challenge`.
    pub fn consume_application_key_challenge(
        &self,
        challenge_id: &str,
        now: time::OffsetDateTime,
    ) -> QueryResult<Option<models::ApplicationKeyChallenge>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                application_keys::pg::consume_challenge(&mut *pg_conn(p)?, challenge_id, now)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => application_keys::sqlite::consume_challenge(
                &mut *sqlite_conn(p)?,
                challenge_id,
                now,
            ),
        }
    }

    pub fn delete_expired_application_key_challenges(
        &self,
        now: time::OffsetDateTime,
    ) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                application_keys::pg::delete_expired_challenges(&mut *pg_conn(p)?, now)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                application_keys::sqlite::delete_expired_challenges(&mut *sqlite_conn(p)?, now)
            }
        }
    }

    /// THE public-read projection: instance identifiers, non-revoked/
    /// non-expired keys' attestation bytes, and revocation record bytes at/
    /// after `revocation_since`. `Ok(None)` when the instance does not exist.
    pub fn load_application_public_records(
        &self,
        subject_user_id: &str,
        application_id: &str,
        instance_id: &str,
        revocation_since: Option<time::OffsetDateTime>,
    ) -> QueryResult<Option<models::ApplicationPublicRecords>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => application_keys::pg::load_public_records(
                &mut *pg_conn(p)?,
                subject_user_id,
                application_id,
                instance_id,
                revocation_since,
            ),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => application_keys::sqlite::load_public_records(
                &mut *sqlite_conn(p)?,
                subject_user_id,
                application_id,
                instance_id,
                revocation_since,
            ),
        }
    }

    /// Revoke a cached peer key by fingerprint (pin recheck retiring an old key).
    pub fn revoke_peer_key_by_fingerprint(
        &self,
        domain: &str,
        fingerprint: &str,
    ) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                peer_keys::pg::revoke_by_fingerprint(&mut *pg_conn(p)?, domain, fingerprint)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                peer_keys::sqlite::revoke_by_fingerprint(&mut *sqlite_conn(p)?, domain, fingerprint)
            }
        }
    }

    /// Revoke a cached peer key by (domain, key_id) at the domain's asserted
    /// timestamp from a verified revocation certificate (SEC-08).
    pub fn revoke_peer_key_by_key_id_at(
        &self,
        domain: &str,
        key_id: &str,
        revoked_at: &time::OffsetDateTime,
    ) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                peer_keys::pg::revoke_by_key_id_at(&mut *pg_conn(p)?, domain, key_id, revoked_at)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => peer_keys::sqlite::revoke_by_key_id_at(
                &mut *sqlite_conn(p)?,
                domain,
                key_id,
                revoked_at,
            ),
        }
    }

    pub fn revoke_active_claims_of_type(
        &self,
        user_id: &str,
        claim_type: &str,
    ) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                claims::pg::revoke_active_of_type(&mut *pg_conn(p)?, user_id, claim_type)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                claims::sqlite::revoke_active_of_type(&mut *sqlite_conn(p)?, user_id, claim_type)
            }
        }
    }

    /// Atomically revoke any active claims of this type for the user and insert
    /// the replacement claim. The caller supplies `claim_id` because signatures
    /// bind it into the signed payload.
    #[allow(clippy::too_many_arguments)]
    pub fn replace_active_claim_of_type(
        &self,
        claim_id: &str,
        user_id: &str,
        claim_type: &str,
        claim_value: &[u8],
        signatures: &[liblinkkeys::generated::types::ClaimSignature],
        expires_at: Option<time::OffsetDateTime>,
        attested_at: time::OffsetDateTime,
    ) -> QueryResult<models::ClaimRow> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                let id: uuid::Uuid = claim_id
                    .parse()
                    .map_err(|_| diesel::result::Error::NotFound)?;
                let uid: uuid::Uuid = user_id
                    .parse()
                    .map_err(|_| diesel::result::Error::NotFound)?;
                claims::pg::replace_active_of_type(
                    &mut conn,
                    id,
                    uid,
                    claim_type,
                    claim_value,
                    signatures,
                    expires_at,
                    attested_at,
                )
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                claims::sqlite::replace_active_of_type(
                    &mut conn,
                    claim_id,
                    user_id,
                    claim_type,
                    claim_value,
                    signatures,
                    expires_at.map(|e| e.to_db_text()).as_deref(),
                    &attested_at.to_db_text(),
                )
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_account_challenge_and_outbox(
        &self,
        user_id: &str,
        kind: &str,
        channel: &str,
        destination: &str,
        token_digest: &str,
        encrypted_payload: Vec<u8>,
        expires_at: time::OffsetDateTime,
        required_credential_id: Option<&str>,
    ) -> QueryResult<models::AccountChallenge> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => account_security::pg::create_challenge_and_outbox(
                &mut *pg_conn(p)?,
                user_id
                    .parse()
                    .map_err(|_| diesel::result::Error::NotFound)?,
                kind,
                channel,
                destination,
                token_digest,
                encrypted_payload,
                expires_at,
                required_credential_id
                    .map(str::parse)
                    .transpose()
                    .map_err(|_| diesel::result::Error::NotFound)?,
            ),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => account_security::sqlite::create_challenge_and_outbox(
                &mut *sqlite_conn(p)?,
                user_id,
                kind,
                channel,
                destination,
                token_digest,
                encrypted_payload,
                &expires_at.to_db_text(),
                required_credential_id,
            ),
        }
    }

    pub fn find_account_challenge(
        &self,
        token_digest: &str,
        kind: &str,
    ) -> QueryResult<Option<models::AccountChallenge>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                account_security::pg::find_challenge(&mut *pg_conn(p)?, token_digest, kind)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                account_security::sqlite::find_challenge(&mut *sqlite_conn(p)?, token_digest, kind)
            }
        }
    }

    pub fn confirm_contact_challenge(
        &self,
        challenge_id: &str,
        claims: &[models::PreparedClaim],
    ) -> QueryResult<models::VerifiedContactMethod> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                account_security::pg::confirm_contact(&mut *pg_conn(p)?, challenge_id, claims)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => account_security::sqlite::confirm_contact(
                &mut *sqlite_conn(p)?,
                challenge_id,
                claims,
            ),
        }
    }

    pub fn list_verified_contacts(
        &self,
        user_id: &str,
    ) -> QueryResult<Vec<models::VerifiedContactMethod>> {
        let mut contacts = self.list_recovery_contacts(user_id)?;
        contacts.retain(|contact| contact.verified_at.is_some());
        Ok(contacts)
    }

    pub(crate) fn list_recovery_contacts(
        &self,
        user_id: &str,
    ) -> QueryResult<Vec<models::VerifiedContactMethod>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => account_security::pg::list_contacts(
                &mut *pg_conn(p)?,
                user_id
                    .parse()
                    .map_err(|_| diesel::result::Error::NotFound)?,
            ),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                account_security::sqlite::list_contacts(&mut *sqlite_conn(p)?, user_id)
            }
        }
    }

    pub fn revoke_verified_contact(
        &self,
        user_id: &str,
        contact_id: &str,
        credential_id: &str,
    ) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => account_security::pg::revoke_contact(
                &mut *pg_conn(p)?,
                user_id
                    .parse()
                    .map_err(|_| diesel::result::Error::NotFound)?,
                contact_id
                    .parse()
                    .map_err(|_| diesel::result::Error::NotFound)?,
                credential_id
                    .parse()
                    .map_err(|_| diesel::result::Error::NotFound)?,
            ),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => account_security::sqlite::revoke_contact(
                &mut *sqlite_conn(p)?,
                user_id,
                contact_id,
                credential_id,
            ),
        }
    }

    pub fn find_recovery_contact(
        &self,
        destination: &str,
    ) -> QueryResult<Option<models::VerifiedContactMethod>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                account_security::pg::find_recovery_contact(&mut *pg_conn(p)?, destination)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                account_security::sqlite::find_recovery_contact(&mut *sqlite_conn(p)?, destination)
            }
        }
    }

    pub fn create_browser_session(
        &self,
        token_digest: &str,
        user_id: &str,
        issued_at: time::OffsetDateTime,
        authenticated_at: time::OffsetDateTime,
        methods: &str,
        expires_at: time::OffsetDateTime,
    ) -> QueryResult<models::BrowserSession> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => account_security::pg::create_session(
                &mut *pg_conn(p)?,
                models::pg::BrowserSessionRow {
                    token_digest: token_digest.to_string(),
                    user_id: user_id
                        .parse()
                        .map_err(|_| diesel::result::Error::NotFound)?,
                    issued_at,
                    last_seen_at: issued_at,
                    authenticated_at,
                    authentication_methods: methods.to_string(),
                    expires_at,
                    revoked_at: None,
                    created_at: issued_at,
                    updated_at: issued_at,
                },
            ),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => account_security::sqlite::create_session(
                &mut *sqlite_conn(p)?,
                models::sqlite::BrowserSessionRow {
                    token_digest: token_digest.to_string(),
                    user_id: user_id.to_string(),
                    issued_at: issued_at.to_db_text(),
                    last_seen_at: issued_at.to_db_text(),
                    authenticated_at: authenticated_at.to_db_text(),
                    authentication_methods: methods.to_string(),
                    expires_at: expires_at.to_db_text(),
                    revoked_at: None,
                    created_at: issued_at.to_db_text(),
                    updated_at: issued_at.to_db_text(),
                },
            ),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn create_browser_session_if_password_active(
        &self,
        token_digest: &str,
        user_id: &str,
        credential_id: &str,
        issued_at: time::OffsetDateTime,
        authenticated_at: time::OffsetDateTime,
        methods: &str,
        expires_at: time::OffsetDateTime,
    ) -> QueryResult<models::BrowserSession> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => account_security::pg::create_session_if_password_active(
                &mut *pg_conn(p)?,
                models::pg::BrowserSessionRow {
                    token_digest: token_digest.to_string(),
                    user_id: user_id
                        .parse()
                        .map_err(|_| diesel::result::Error::NotFound)?,
                    issued_at,
                    last_seen_at: issued_at,
                    authenticated_at,
                    authentication_methods: methods.to_string(),
                    expires_at,
                    revoked_at: None,
                    created_at: issued_at,
                    updated_at: issued_at,
                },
                credential_id
                    .parse()
                    .map_err(|_| diesel::result::Error::NotFound)?,
            ),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => account_security::sqlite::create_session_if_password_active(
                &mut *sqlite_conn(p)?,
                models::sqlite::BrowserSessionRow {
                    token_digest: token_digest.to_string(),
                    user_id: user_id.to_string(),
                    issued_at: issued_at.to_db_text(),
                    last_seen_at: issued_at.to_db_text(),
                    authenticated_at: authenticated_at.to_db_text(),
                    authentication_methods: methods.to_string(),
                    expires_at: expires_at.to_db_text(),
                    revoked_at: None,
                    created_at: issued_at.to_db_text(),
                    updated_at: issued_at.to_db_text(),
                },
                credential_id,
            ),
        }
    }

    pub fn find_browser_session(
        &self,
        digest: &str,
    ) -> QueryResult<Option<models::BrowserSession>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => account_security::pg::find_session(&mut *pg_conn(p)?, digest),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                account_security::sqlite::find_session(&mut *sqlite_conn(p)?, digest)
            }
        }
    }

    /// Record one successful authentication of `user_id` that used `methods`
    /// (`services::auth::METHOD_TYPE_*` labels). The stored method list
    /// changes only when this authentication is the newest one. The last
    /// interactive time moves forward only, and only when `methods` has a
    /// label other than `device`.
    pub fn record_user_authentication(
        &self,
        user_id: &str,
        authenticated_at: time::OffsetDateTime,
        methods: &[&str],
    ) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => account_security::pg::record_authentication(
                &mut *pg_conn(p)?,
                user_id
                    .parse()
                    .map_err(|_| diesel::result::Error::NotFound)?,
                authenticated_at,
                methods,
            ),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => account_security::sqlite::record_authentication(
                &mut *sqlite_conn(p)?,
                user_id,
                &authenticated_at.to_db_text(),
                methods,
            ),
        }
    }

    pub fn find_user_authentication_activity(
        &self,
        user_id: &str,
    ) -> QueryResult<Option<models::UserAuthenticationActivity>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => account_security::pg::find_authentication_activity(
                &mut *pg_conn(p)?,
                user_id
                    .parse()
                    .map_err(|_| diesel::result::Error::NotFound)?,
            ),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => account_security::sqlite::find_authentication_activity(
                &mut *sqlite_conn(p)?,
                user_id,
            ),
        }
    }

    pub fn count_active_browser_sessions(
        &self,
        user_id: &str,
        idle_ttl_seconds: i64,
    ) -> QueryResult<i64> {
        let now = liblinkkeys::timestamp::now_whole_milliseconds();
        let idle_cutoff = now - time::Duration::seconds(idle_ttl_seconds);
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => account_security::pg::count_active_sessions(
                &mut *pg_conn(p)?,
                user_id
                    .parse()
                    .map_err(|_| diesel::result::Error::NotFound)?,
                now,
                idle_cutoff,
            ),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => account_security::sqlite::count_active_sessions(
                &mut *sqlite_conn(p)?,
                user_id,
                &now.to_db_text(),
                &idle_cutoff.to_db_text(),
            ),
        }
    }

    pub fn backfill_user_authentication_activity(&self) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                account_security::pg::backfill_authentication_activity(&mut *pg_conn(p)?)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                account_security::sqlite::backfill_authentication_activity(&mut *sqlite_conn(p)?)
            }
        }
    }

    pub fn touch_browser_session(
        &self,
        digest: &str,
        at: time::OffsetDateTime,
    ) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                account_security::pg::touch_session(&mut *pg_conn(p)?, digest, at)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => account_security::sqlite::touch_session(
                &mut *sqlite_conn(p)?,
                digest,
                &at.to_db_text(),
            ),
        }
    }

    pub fn revoke_browser_session(&self, digest: &str) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => account_security::pg::revoke_session(&mut *pg_conn(p)?, digest),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                account_security::sqlite::revoke_session(&mut *sqlite_conn(p)?, digest)
            }
        }
    }

    pub fn complete_password_recovery(
        &self,
        challenge_id: &str,
        password_hash: &str,
    ) -> QueryResult<()> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => account_security::pg::complete_recovery(
                &mut *pg_conn(p)?,
                challenge_id
                    .parse()
                    .map_err(|_| diesel::result::Error::NotFound)?,
                password_hash,
            ),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => account_security::sqlite::complete_recovery(
                &mut *sqlite_conn(p)?,
                challenge_id,
                password_hash,
            ),
        }
    }

    pub fn replace_password(&self, user_id: &str, password_hash: &str) -> QueryResult<()> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => account_security::pg::replace_password(
                &mut *pg_conn(p)?,
                user_id
                    .parse()
                    .map_err(|_| diesel::result::Error::NotFound)?,
                password_hash,
            ),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => account_security::sqlite::replace_password(
                &mut *sqlite_conn(p)?,
                user_id,
                password_hash,
            ),
        }
    }

    pub fn replace_password_if_current(
        &self,
        user_id: &str,
        credential_id: &str,
        password_hash: &str,
    ) -> QueryResult<()> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => account_security::pg::replace_password_if_current(
                &mut *pg_conn(p)?,
                user_id
                    .parse()
                    .map_err(|_| diesel::result::Error::NotFound)?,
                credential_id
                    .parse()
                    .map_err(|_| diesel::result::Error::NotFound)?,
                password_hash,
            ),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => account_security::sqlite::replace_password_if_current(
                &mut *sqlite_conn(p)?,
                user_id,
                credential_id,
                password_hash,
            ),
        }
    }

    pub fn claim_notification_outbox(
        &self,
        channel: &str,
        worker_id: &str,
        lease_seconds: i64,
    ) -> QueryResult<Option<models::NotificationOutboxItem>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => account_security::pg::claim_outbox(
                &mut *pg_conn(p)?,
                channel,
                worker_id,
                lease_seconds,
            ),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => account_security::sqlite::claim_outbox(
                &mut *sqlite_conn(p)?,
                channel,
                worker_id,
                lease_seconds,
            ),
        }
    }

    pub fn finish_notification_outbox(
        &self,
        id: &str,
        worker_id: &str,
        state: &str,
        next_attempt_at: time::OffsetDateTime,
        error_category: Option<&str>,
        redact_payload: bool,
    ) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => account_security::pg::finish_outbox(
                &mut *pg_conn(p)?,
                id,
                worker_id,
                state,
                next_attempt_at,
                error_category,
                redact_payload,
            ),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => account_security::sqlite::finish_outbox(
                &mut *sqlite_conn(p)?,
                id,
                worker_id,
                state,
                &next_attempt_at.to_db_text(),
                error_category,
                redact_payload,
            ),
        }
    }

    pub fn expire_notification_outbox(&self) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => account_security::pg::expire_outbox(&mut *pg_conn(p)?),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => account_security::sqlite::expire_outbox(&mut *sqlite_conn(p)?),
        }
    }

    pub fn find_notification_outbox(
        &self,
        id: &str,
    ) -> QueryResult<Option<models::NotificationOutboxItem>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => account_security::pg::find_outbox(&mut *pg_conn(p)?, id),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => account_security::sqlite::find_outbox(&mut *sqlite_conn(p)?, id),
        }
    }

    pub fn find_latest_notification_outbox(
        &self,
        user_id: &str,
        purpose: &str,
    ) -> QueryResult<Option<models::NotificationOutboxItem>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => account_security::pg::latest_outbox(
                &mut *pg_conn(p)?,
                user_id
                    .parse()
                    .map_err(|_| diesel::result::Error::NotFound)?,
                purpose,
            ),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                account_security::sqlite::latest_outbox(&mut *sqlite_conn(p)?, user_id, purpose)
            }
        }
    }

    /// Append a peer domain's public key to the cache (no-op if already cached).
    pub fn cache_peer_key(&self, key: &models::PeerKey) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => peer_keys::pg::cache(&mut *pg_conn(p)?, key),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => peer_keys::sqlite::cache(&mut *sqlite_conn(p)?, key),
        }
    }

    /// All cached public keys for a peer domain (for verifying stored external
    /// signatures).
    pub fn list_peer_keys_for_domain(&self, domain: &str) -> QueryResult<Vec<models::PeerKey>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => peer_keys::pg::list_for_domain(&mut *pg_conn(p)?, domain),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => peer_keys::sqlite::list_for_domain(&mut *sqlite_conn(p)?, domain),
        }
    }

    pub fn add_user_release_pref(
        &self,
        user_id: &str,
        audience: &str,
        claim_type: &str,
    ) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let uid: uuid::Uuid = user_id
                    .parse()
                    .map_err(|_| diesel::result::Error::NotFound)?;
                user_release_prefs::pg::add(&mut *pg_conn(p)?, uid, audience, claim_type)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => user_release_prefs::sqlite::add(
                &mut *sqlite_conn(p)?,
                user_id,
                audience,
                claim_type,
            ),
        }
    }

    pub fn remove_user_release_pref(
        &self,
        user_id: &str,
        audience: &str,
        claim_type: &str,
    ) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let uid: uuid::Uuid = user_id
                    .parse()
                    .map_err(|_| diesel::result::Error::NotFound)?;
                user_release_prefs::pg::remove(&mut *pg_conn(p)?, uid, audience, claim_type)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => user_release_prefs::sqlite::remove(
                &mut *sqlite_conn(p)?,
                user_id,
                audience,
                claim_type,
            ),
        }
    }

    /// Claim types the user pre-allows for `audience` (plus their global `*`).
    pub fn list_user_release_allows(
        &self,
        user_id: &str,
        audience: &str,
    ) -> QueryResult<Vec<String>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let uid: uuid::Uuid = user_id
                    .parse()
                    .map_err(|_| diesel::result::Error::NotFound)?;
                user_release_prefs::pg::list_allows(&mut *pg_conn(p)?, uid, audience)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                user_release_prefs::sqlite::list_allows(&mut *sqlite_conn(p)?, user_id, audience)
            }
        }
    }

    /// All (audience, claim_type) standing prefs for the user.
    pub fn list_user_release_prefs(&self, user_id: &str) -> QueryResult<Vec<(String, String)>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let uid: uuid::Uuid = user_id
                    .parse()
                    .map_err(|_| diesel::result::Error::NotFound)?;
                user_release_prefs::pg::list_all(&mut *pg_conn(p)?, uid)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                user_release_prefs::sqlite::list_all(&mut *sqlite_conn(p)?, user_id)
            }
        }
    }

    /// Create a domain administrator account: a user with `is_admin_account`
    /// set, a password credential, and the `admin` relation on the domain — and
    /// crucially NO profiles, so it cannot be presented to a relying party. All
    /// in one transaction. This is the "admin that doesn't go elsewhere".
    pub fn create_admin_account(
        &self,
        username: &str,
        display_name: &str,
        password_hash: &str,
    ) -> QueryResult<models::User> {
        let domain = crate::conversions::get_domain_name();
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                conn.transaction(|conn| {
                    let mut user = users::pg::create(conn, username, display_name, None)?;
                    let uid: uuid::Uuid = user
                        .id
                        .parse()
                        .map_err(|_| diesel::result::Error::NotFound)?;
                    diesel::update(crate::schema::pg::users::table.find(uid))
                        .set(crate::schema::pg::users::is_admin_account.eq(true))
                        .execute(conn)?;
                    auth_credentials::pg::create(conn, uid, "password", password_hash, None, None)?;
                    relations::pg::create(conn, "user", &user.id, "admin", "domain", &domain)?;
                    user.is_admin_account = true;
                    Ok(user)
                })
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                conn.transaction(|conn| {
                    let mut user = users::sqlite::create(conn, username, display_name, None)?;
                    diesel::update(crate::schema::sqlite::users::table.find(user.id.as_str()))
                        .set(crate::schema::sqlite::users::is_admin_account.eq(1))
                        .execute(conn)?;
                    auth_credentials::sqlite::create(
                        conn,
                        &user.id,
                        "password",
                        password_hash,
                        None,
                        None,
                    )?;
                    relations::sqlite::create(conn, "user", &user.id, "admin", "domain", &domain)?;
                    user.is_admin_account = true;
                    Ok(user)
                })
            }
        }
    }

    pub fn list_app_access_policies(&self) -> QueryResult<Vec<models::AppAccessPolicy>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => app_access::pg::list(&mut *pg_conn(p)?),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => app_access::sqlite::list(&mut *sqlite_conn(p)?),
        }
    }

    /// Create or replace a policy, with all of its patterns and targets.
    pub fn save_app_access_policy(&self, policy: &models::AppAccessPolicy) -> QueryResult<()> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => app_access::pg::save(&mut *pg_conn(p)?, policy),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => app_access::sqlite::save(&mut *sqlite_conn(p)?, policy),
        }
    }

    pub fn delete_app_access_policy(&self, id: &str) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => app_access::pg::delete(&mut *pg_conn(p)?, id),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => app_access::sqlite::delete(&mut *sqlite_conn(p)?, id),
        }
    }

    pub fn set_password_locked(&self, user_id: &str, locked: bool) -> QueryResult<models::User> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                users::pg::set_password_locked(&mut *pg_conn(p)?, user_id, locked)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                users::sqlite::set_password_locked(&mut *sqlite_conn(p)?, user_id, locked)
            }
        }
    }

    pub fn update_display_name(
        &self,
        user_id: &str,
        new_display_name: &str,
    ) -> QueryResult<models::User> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                users::pg::update_display_name(&mut conn, user_id, new_display_name)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                users::sqlite::update_display_name(&mut conn, user_id, new_display_name)
            }
        }
    }

    pub fn create_auth_credential(
        &self,
        user_id: &str,
        credential_type: &str,
        credential_hash: &str,
    ) -> QueryResult<models::AuthCredential> {
        self.create_named_auth_credential(user_id, credential_type, credential_hash, None, None)
    }

    /// Store a credential with an owner-chosen name and a non-secret hint
    /// (API keys).
    pub fn create_named_auth_credential(
        &self,
        user_id: &str,
        credential_type: &str,
        credential_hash: &str,
        name: Option<&str>,
        hint: Option<&str>,
    ) -> QueryResult<models::AuthCredential> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                let uid: uuid::Uuid = user_id
                    .parse()
                    .map_err(|_| diesel::result::Error::NotFound)?;
                auth_credentials::pg::create(
                    &mut conn,
                    uid,
                    credential_type,
                    credential_hash,
                    name,
                    hint,
                )
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                auth_credentials::sqlite::create(
                    &mut conn,
                    user_id,
                    credential_type,
                    credential_hash,
                    name,
                    hint,
                )
            }
        }
    }

    /// Replace a credential's stored hash in place. Used to transparently
    /// upgrade a legacy bcrypt password hash to Argon2id after a successful
    /// login, without changing the credential's identity or timestamps beyond
    /// `updated_at`.
    pub fn update_credential_hash(
        &self,
        credential_id: &str,
        new_hash: &str,
    ) -> QueryResult<models::AuthCredential> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                auth_credentials::pg::update_hash(&mut conn, credential_id, new_hash)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                auth_credentials::sqlite::update_hash(&mut conn, credential_id, new_hash)
            }
        }
    }

    pub fn create_user_key(
        &self,
        user_id: &str,
        public_key: &[u8],
        private_key_encrypted: &[u8],
        fingerprint: &str,
        algorithm: &str,
        expires_at: time::OffsetDateTime,
    ) -> QueryResult<models::UserKey> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                let uid: uuid::Uuid = user_id
                    .parse()
                    .map_err(|_| diesel::result::Error::NotFound)?;
                user_keys::pg::create(
                    &mut conn,
                    uid,
                    public_key,
                    private_key_encrypted,
                    fingerprint,
                    algorithm,
                    expires_at,
                )
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                user_keys::sqlite::create(
                    &mut conn,
                    user_id,
                    public_key,
                    private_key_encrypted,
                    fingerprint,
                    algorithm,
                    &expires_at.to_db_text(),
                )
            }
        }
    }

    /// Persist a claim under a caller-supplied `claim_id`. The id MUST be the
    /// same one bound into the claim's signed payload (the signature covers
    /// claim_id), otherwise the stored claim won't verify — so the signer owns
    /// the id rather than letting the DB mint one.
    #[allow(clippy::too_many_arguments)]
    pub fn create_claim(
        &self,
        claim_id: &str,
        user_id: &str,
        claim_type: &str,
        claim_value: &[u8],
        signatures: &[liblinkkeys::generated::types::ClaimSignature],
        expires_at: Option<time::OffsetDateTime>,
        attested_at: time::OffsetDateTime,
    ) -> QueryResult<models::ClaimRow> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                let id: uuid::Uuid = claim_id
                    .parse()
                    .map_err(|_| diesel::result::Error::NotFound)?;
                let uid: uuid::Uuid = user_id
                    .parse()
                    .map_err(|_| diesel::result::Error::NotFound)?;
                claims::pg::create(
                    &mut conn,
                    id,
                    uid,
                    claim_type,
                    claim_value,
                    signatures,
                    expires_at,
                    attested_at,
                )
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                claims::sqlite::create(
                    &mut conn,
                    claim_id,
                    user_id,
                    claim_type,
                    claim_value,
                    signatures,
                    expires_at.map(|e| e.to_db_text()).as_deref(),
                    &attested_at.to_db_text(),
                )
            }
        }
    }

    /// Store a consent grant, replacing any prior grant for the same
    /// (user, audience, application). The stored grant has the new id
    /// `grant_id`. Only a new decision of the user stores with this function;
    /// a sign-in from the saved approval uses [`Self::renew_consent_grant`].
    /// `application` is the audience's application (`None`: the grant covers
    /// requests with no application). `claim_types`/`requested_types` are
    /// persisted as JSON arrays; `signed_grant` is CBOR(SignedConsentGrant).
    #[allow(clippy::too_many_arguments)]
    pub fn upsert_consent_grant(
        &self,
        grant_id: &str,
        user_id: &str,
        subject_domain: &str,
        audience: &str,
        application: Option<&liblinkkeys::generated::types::ApplicationRef>,
        claim_types: &[String],
        requested_types: &[String],
        signed_grant: &[u8],
        offered_claims: Option<&[u8]>,
        issued_at: time::OffsetDateTime,
        expires_at: time::OffsetDateTime,
    ) -> QueryResult<()> {
        let claim_types_json = serde_json::to_string(claim_types)
            .map_err(|_| diesel::result::Error::RollbackTransaction)?;
        let requested_types_json = serde_json::to_string(requested_types)
            .map_err(|_| diesel::result::Error::RollbackTransaction)?;
        let app = grant_app(application);
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let id: uuid::Uuid = grant_id
                    .parse()
                    .map_err(|_| diesel::result::Error::NotFound)?;
                let uid: uuid::Uuid = user_id
                    .parse()
                    .map_err(|_| diesel::result::Error::NotFound)?;
                consent_grants::pg::upsert(
                    &mut *pg_conn(p)?,
                    id,
                    uid,
                    subject_domain,
                    audience,
                    app,
                    &claim_types_json,
                    &requested_types_json,
                    signed_grant,
                    offered_claims,
                    issued_at,
                    expires_at,
                )
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => consent_grants::sqlite::upsert(
                &mut *sqlite_conn(p)?,
                grant_id,
                user_id,
                subject_domain,
                audience,
                app,
                &claim_types_json,
                &requested_types_json,
                signed_grant,
                offered_claims,
                &db_time::store(&issued_at),
                &db_time::store(&expires_at),
            ),
        }
    }

    /// Renew grant `grant_id` of `user_id` in place: the claim lists, the
    /// offered terms, a new signed grant (signed over these lists and
    /// `grant_id`), issue time and expiry. The id stays. A compare-and-swap:
    /// the write happens only when the grant is not revoked, not expired,
    /// and its stored signed grant is still `expected_signed_grant` (the
    /// bytes the sign-in read). `Ok(false)`: nothing changed. So a narrowing
    /// that another sign-in wrote after the read is never undone. A browser
    /// sign-in from the saved
    /// approval that asks for claims (the `FromRequest` renewal) uses this
    /// function; a sign-in that keeps the stored lists (`KeepStored`) uses
    /// [`DbPool::renew_consent_grant_signature`]. Thus a revocation made
    /// during the sign-in is kept, and an id that a list gave before the
    /// renewal still revokes the grant after it.
    #[allow(clippy::too_many_arguments)]
    pub fn renew_consent_grant(
        &self,
        grant_id: &str,
        user_id: &str,
        claim_types: &[String],
        requested_types: &[String],
        signed_grant: &[u8],
        offered_claims: Option<&[u8]>,
        issued_at: time::OffsetDateTime,
        expires_at: time::OffsetDateTime,
        expected_signed_grant: &[u8],
    ) -> QueryResult<bool> {
        let now = liblinkkeys::timestamp::now_whole_milliseconds();
        let claim_types_json = serde_json::to_string(claim_types)
            .map_err(|_| diesel::result::Error::RollbackTransaction)?;
        let requested_types_json = serde_json::to_string(requested_types)
            .map_err(|_| diesel::result::Error::RollbackTransaction)?;
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let (Ok(id), Ok(uid)) = (
                    grant_id.parse::<uuid::Uuid>(),
                    user_id.parse::<uuid::Uuid>(),
                ) else {
                    return Ok(false);
                };
                consent_grants::pg::renew(
                    &mut *pg_conn(p)?,
                    id,
                    uid,
                    &claim_types_json,
                    &requested_types_json,
                    signed_grant,
                    offered_claims,
                    issued_at,
                    expires_at,
                    now,
                    expected_signed_grant,
                )
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => consent_grants::sqlite::renew(
                &mut *sqlite_conn(p)?,
                grant_id,
                user_id,
                &claim_types_json,
                &requested_types_json,
                signed_grant,
                offered_claims,
                &db_time::store(&issued_at),
                &db_time::store(&expires_at),
                &now.to_db_text(),
                expected_signed_grant,
            ),
        }
    }

    /// Give grant `grant_id` of `user_id` a new signed grant, issue time and
    /// expiry, and nothing else: the claim lists and the offered terms stay.
    /// A compare-and-swap: the write happens only when the grant is not
    /// revoked, not expired, and its stored signed grant is still
    /// `expected_signed_grant` (the bytes the caller read). The same signed
    /// grant means the same claim lists, so `signed_grant`, signed over the
    /// lists that were read, matches the stored lists. `Ok(false)`: nothing
    /// changed; another renewal, a revocation or an expiry came first.
    pub fn renew_consent_grant_signature(
        &self,
        grant_id: &str,
        user_id: &str,
        signed_grant: &[u8],
        issued_at: time::OffsetDateTime,
        expires_at: time::OffsetDateTime,
        expected_signed_grant: &[u8],
    ) -> QueryResult<bool> {
        let now = liblinkkeys::timestamp::now_whole_milliseconds();
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let (Ok(id), Ok(uid)) = (
                    grant_id.parse::<uuid::Uuid>(),
                    user_id.parse::<uuid::Uuid>(),
                ) else {
                    return Ok(false);
                };
                consent_grants::pg::renew_signature(
                    &mut *pg_conn(p)?,
                    id,
                    uid,
                    signed_grant,
                    issued_at,
                    expires_at,
                    now,
                    expected_signed_grant,
                )
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => consent_grants::sqlite::renew_signature(
                &mut *sqlite_conn(p)?,
                grant_id,
                user_id,
                signed_grant,
                &db_time::store(&issued_at),
                &db_time::store(&expires_at),
                &now.to_db_text(),
                expected_signed_grant,
            ),
        }
    }

    /// The current valid consent grant for (user, audience, application), if
    /// any (not revoked, not expired). `application: None` finds only a grant
    /// that covers requests with no application.
    pub fn find_active_consent_grant(
        &self,
        user_id: &str,
        audience: &str,
        application: Option<&liblinkkeys::generated::types::ApplicationRef>,
    ) -> QueryResult<Option<models::ConsentGrantRow>> {
        let now = liblinkkeys::timestamp::now_whole_milliseconds();
        let app = grant_app(application);
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                let uid: uuid::Uuid = user_id
                    .parse()
                    .map_err(|_| diesel::result::Error::NotFound)?;
                consent_grants::pg::find_active(&mut conn, uid, audience, app, now)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                consent_grants::sqlite::find_active(
                    &mut conn,
                    user_id,
                    audience,
                    app,
                    &now.to_db_text(),
                )
            }
        }
    }

    /// True when the user has any current consent grant for `audience`, for any
    /// of its applications or none.
    pub fn has_active_consent_grant_for_audience(
        &self,
        user_id: &str,
        audience: &str,
    ) -> QueryResult<bool> {
        let now = liblinkkeys::timestamp::now_whole_milliseconds();
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let Ok(uid) = user_id.parse::<uuid::Uuid>() else {
                    return Ok(false);
                };
                consent_grants::pg::any_active(&mut *pg_conn(p)?, uid, audience, now)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => consent_grants::sqlite::any_active(
                &mut *sqlite_conn(p)?,
                user_id,
                audience,
                &now.to_db_text(),
            ),
        }
    }

    /// Claims that have no signature rows — legacy claims the claim_signatures
    /// migration left unsigned. Used by the pre-alpha re-sign backfill.
    pub fn list_claims_missing_signatures(&self) -> QueryResult<Vec<models::ClaimRow>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                claims::pg::list_missing_signatures(&mut conn)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                claims::sqlite::list_missing_signatures(&mut conn)
            }
        }
    }

    /// Replace every signature on a claim. Used by the pre-alpha re-sign backfill.
    pub fn replace_claim_signatures(
        &self,
        claim_id: &str,
        signatures: &[liblinkkeys::generated::types::ClaimSignature],
    ) -> QueryResult<()> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                let id: uuid::Uuid = claim_id
                    .parse()
                    .map_err(|_| diesel::result::Error::NotFound)?;
                claims::pg::replace_signatures(&mut conn, id, signatures)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                claims::sqlite::replace_signatures(&mut conn, claim_id, signatures)
            }
        }
    }

    // -- Signature-format upgrade (services::signature_upgrade) --

    /// Every claim, with its signatures, oldest first.
    pub fn list_all_claims(&self) -> QueryResult<Vec<models::ClaimRow>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => claims::pg::list_all(&mut *pg_conn(p)?),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => claims::sqlite::list_all(&mut *sqlite_conn(p)?),
        }
    }

    /// Replace a claim's signatures with a re-signed set and, when
    /// `attested_at` is given (RFC3339), set a new attestation time, in one
    /// transaction.
    pub fn resign_claim(
        &self,
        claim_id: &str,
        attested_at: Option<time::OffsetDateTime>,
        expires_at: Option<time::OffsetDateTime>,
        signatures: &[liblinkkeys::generated::types::ClaimSignature],
    ) -> QueryResult<()> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let id: uuid::Uuid = claim_id
                    .parse()
                    .map_err(|_| diesel::result::Error::NotFound)?;
                claims::pg::resign(&mut *pg_conn(p)?, id, attested_at, expires_at, signatures)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => claims::sqlite::resign(
                &mut *sqlite_conn(p)?,
                claim_id,
                attested_at,
                expires_at,
                signatures,
            ),
        }
    }

    /// Every current consent grant of every user.
    pub fn list_all_active_consent_grants(&self) -> QueryResult<Vec<models::ConsentGrantRow>> {
        let now = liblinkkeys::timestamp::now_whole_milliseconds();
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => consent_grants::pg::list_active_all(&mut *pg_conn(p)?, now),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                consent_grants::sqlite::list_active_all(&mut *sqlite_conn(p)?, &now.to_db_text())
            }
        }
    }

    /// Replace the stored `CBOR(SignedConsentGrant)` of one grant, only when
    /// it still holds `expected`, the bytes that the caller read. Returns
    /// false when the grant holds other bytes (a sign-in stored a newer
    /// signature) or is gone. Thus a re-sign at startup never writes over a
    /// renewal that a serving replica made.
    pub fn update_consent_grant_signature(
        &self,
        id: &str,
        signed_grant: &[u8],
        expected: &[u8],
    ) -> QueryResult<bool> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let Ok(id) = id.parse::<uuid::Uuid>() else {
                    return Ok(false);
                };
                consent_grants::pg::update_signed_grant(
                    &mut *pg_conn(p)?,
                    id,
                    signed_grant,
                    expected,
                )
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => consent_grants::sqlite::update_signed_grant(
                &mut *sqlite_conn(p)?,
                id,
                signed_grant,
                expected,
            ),
        }
    }

    /// Replace the stored certificate of one issued revocation.
    pub fn update_issued_revocation_cert(&self, id: &str, cert: &[u8]) -> QueryResult<()> {
        let updated = match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let id: uuid::Uuid = id.parse().map_err(|_| diesel::result::Error::NotFound)?;
                issued_revocations::pg::update_cert(&mut *pg_conn(p)?, id, cert)?
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                issued_revocations::sqlite::update_cert(&mut *sqlite_conn(p)?, id, cert)?
            }
        };
        if updated == 0 {
            return Err(diesel::result::Error::NotFound);
        }
        Ok(())
    }

    /// Record a nonce as used (durable, shared replay protection).
    /// Returns Ok(true) on first use, Ok(false) if already used (replay).
    pub fn record_nonce(&self, nonce: &str, ttl: std::time::Duration) -> QueryResult<bool> {
        let expires_at = liblinkkeys::timestamp::now_whole_milliseconds()
            + time::Duration::try_from(ttl).unwrap_or_else(|_| time::Duration::seconds(300));
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                nonces::pg::record(&mut conn, nonce, expires_at)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                nonces::sqlite::record(&mut conn, nonce, &expires_at.to_db_text())
            }
        }
    }

    /// True when (request_id, claim_type) already gave a stored deposited
    /// claim. A peek only: [`DbPool::store_claim_for_signing_request`] is the
    /// guard.
    pub fn signing_request_claim_type_used(
        &self,
        request_id: &str,
        claim_type: &str,
    ) -> QueryResult<bool> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                used_signing_requests::pg::is_used(&mut conn, request_id, claim_type)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                used_signing_requests::sqlite::is_used(&mut conn, request_id, claim_type)
            }
        }
    }

    /// Store a deposited claim and mark (request_id, claim type) as used, in
    /// one transaction. See [`used_signing_requests::DepositStore`] for the
    /// results. `request_expires_at` is the expiry of the signing request: an
    /// expired request stores nothing, and rows that expired more than
    /// [`used_signing_requests::USED_ROW_GRACE`] ago are deleted here.
    pub fn store_claim_for_signing_request(
        &self,
        request_id: &str,
        request_expires_at: time::OffsetDateTime,
        claim: &liblinkkeys::generated::types::Claim,
    ) -> QueryResult<used_signing_requests::DepositStore> {
        self.store_claim_for_signing_request_at(
            request_id,
            request_expires_at,
            claim,
            liblinkkeys::timestamp::now_whole_milliseconds(),
        )
    }

    /// [`DbPool::store_claim_for_signing_request`] as of `now`. Tests use it
    /// to store at another time; production code calls the function above.
    pub fn store_claim_for_signing_request_at(
        &self,
        request_id: &str,
        request_expires_at: time::OffsetDateTime,
        claim: &liblinkkeys::generated::types::Claim,
        now: time::OffsetDateTime,
    ) -> QueryResult<used_signing_requests::DepositStore> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                let id: uuid::Uuid = claim
                    .claim_id
                    .parse()
                    .map_err(|_| diesel::result::Error::NotFound)?;
                let uid: uuid::Uuid = claim
                    .user_id
                    .parse()
                    .map_err(|_| diesel::result::Error::NotFound)?;
                used_signing_requests::pg::record_and_create_claim(
                    &mut conn,
                    request_id,
                    request_expires_at,
                    id,
                    uid,
                    claim,
                    now,
                )
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                used_signing_requests::sqlite::record_and_create_claim(
                    &mut conn,
                    request_id,
                    request_expires_at,
                    claim,
                    now,
                )
            }
        }
    }

    pub fn find_user_by_username(&self, username: &str) -> QueryResult<models::User> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                users::pg::find_by_username(&mut conn, username)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                users::sqlite::find_by_username(&mut conn, username)
            }
        }
    }

    pub fn guestbook_create(&self, name: &str) -> QueryResult<models::GuestbookEntry> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                guestbook::pg::create(&mut conn, name)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                guestbook::sqlite::create(&mut conn, name)
            }
        }
    }

    pub fn guestbook_list(
        &self,
        offset: Option<i64>,
        limit: Option<i64>,
    ) -> QueryResult<Vec<models::GuestbookEntry>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                guestbook::pg::list(&mut conn, offset, limit)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                guestbook::sqlite::list(&mut conn, offset, limit)
            }
        }
    }

    pub fn guestbook_update(
        &self,
        entry_id: &str,
        new_name: &str,
    ) -> QueryResult<models::GuestbookEntry> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                guestbook::pg::update(&mut conn, entry_id, new_name)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                guestbook::sqlite::update(&mut conn, entry_id, new_name)
            }
        }
    }

    pub fn guestbook_delete(&self, entry_id: &str) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                guestbook::pg::delete(&mut conn, entry_id)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                guestbook::sqlite::delete(&mut conn, entry_id)
            }
        }
    }

    pub fn create_domain_key(
        &self,
        public_key: &[u8],
        private_key_encrypted: &[u8],
        fingerprint: &str,
        algorithm: &str,
        expires_at: time::OffsetDateTime,
    ) -> QueryResult<models::DomainKey> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                domain_keys::pg::create(
                    &mut conn,
                    public_key,
                    private_key_encrypted,
                    fingerprint,
                    algorithm,
                    expires_at,
                )
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                domain_keys::sqlite::create(
                    &mut conn,
                    public_key,
                    private_key_encrypted,
                    fingerprint,
                    algorithm,
                    &expires_at.to_db_text(),
                )
            }
        }
    }

    /// Create an X-Wing encryption domain key vouched for by a signing key.
    #[allow(clippy::too_many_arguments)]
    pub fn create_domain_encryption_key(
        &self,
        public_key: &[u8],
        private_key_encrypted: &[u8],
        fingerprint: &str,
        signed_by_key_id: &str,
        key_signature: &[u8],
        expires_at: time::OffsetDateTime,
    ) -> QueryResult<models::DomainKey> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                domain_keys::pg::create_encryption_key(
                    &mut conn,
                    public_key,
                    private_key_encrypted,
                    fingerprint,
                    signed_by_key_id,
                    key_signature,
                    expires_at,
                )
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                domain_keys::sqlite::create_encryption_key(
                    &mut conn,
                    public_key,
                    private_key_encrypted,
                    fingerprint,
                    signed_by_key_id,
                    key_signature,
                    &expires_at.to_db_text(),
                )
            }
        }
    }

    /// Set expires_at on a credential (test utility for testing expired credential filtering).
    pub fn set_credential_expires_at(
        &self,
        credential_id: &str,
        expires_at: &str,
    ) -> QueryResult<()> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                use crate::schema::pg::auth_credentials;
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                let id: uuid::Uuid = credential_id
                    .parse()
                    .map_err(|_| diesel::result::Error::NotFound)?;
                let dt = liblinkkeys::timestamp::parse_rfc3339(expires_at)
                    .map_err(|_| diesel::result::Error::NotFound)?;
                diesel::update(auth_credentials::table.find(id))
                    .set(auth_credentials::expires_at.eq(Some(dt)))
                    .execute(&mut *conn)?;
                Ok(())
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                use crate::schema::sqlite::auth_credentials;
                let mut conn = p.get().map_err(|e| {
                    diesel::result::Error::DatabaseError(
                        diesel::result::DatabaseErrorKind::Unknown,
                        Box::new(e.to_string()),
                    )
                })?;
                diesel::update(auth_credentials::table.find(credential_id))
                    .set(auth_credentials::expires_at.eq(Some(expires_at)))
                    .execute(&mut *conn)?;
                Ok(())
            }
        }
    }

    // -- Sign-in policy --

    /// This domain's stored sign-in length in hours, if an admin set one.
    pub fn get_sign_in_hours(&self, domain: &str) -> QueryResult<Option<i32>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => sign_in_policy::pg::get(&mut *pg_conn(p)?, domain),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => sign_in_policy::sqlite::get(&mut *sqlite_conn(p)?, domain),
        }
    }

    /// Store this domain's sign-in length in hours. The caller validates the
    /// range; the column's CHECK constraint is the backstop.
    pub fn set_sign_in_hours(&self, domain: &str, hours: i32) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => sign_in_policy::pg::set(&mut *pg_conn(p)?, domain, hours),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => sign_in_policy::sqlite::set(&mut *sqlite_conn(p)?, domain, hours),
        }
    }

    // -- Local RP (DNS-less local RP identity) -- pure storage; the
    // pending-queue guard, drift detection, and status-transition matrix live
    // in `crate::services::local_rp`.

    /// This domain's stored local-RP admission policy, if one has been set.
    pub fn get_local_rp_domain_policy(
        &self,
        domain: &str,
    ) -> QueryResult<Option<models::LocalRpDomainPolicy>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => local_rp::pg::get_domain_policy(&mut *pg_conn(p)?, domain),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => local_rp::sqlite::get_domain_policy(&mut *sqlite_conn(p)?, domain),
        }
    }

    /// This domain's effective local-RP admission policy: the stored value,
    /// or `local_rp::DEFAULT_POLICY` (admin approval required) if unset.
    pub fn effective_local_rp_policy(
        &self,
    ) -> QueryResult<liblinkkeys::generated::types::LocalRpPolicy> {
        let domain = crate::conversions::get_domain_name();
        Ok(self
            .get_local_rp_domain_policy(&domain)?
            .map(|p| local_rp::stored_policy(&p.policy))
            .unwrap_or(local_rp::DEFAULT_POLICY))
    }

    /// Set this domain's local-RP admission policy. Stores the CSIL label.
    pub fn set_local_rp_domain_policy(
        &self,
        policy: &liblinkkeys::generated::types::LocalRpPolicy,
    ) -> Result<usize, String> {
        let policy = policy.as_str();
        let domain = crate::conversions::get_domain_name();
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => local_rp::pg::set_domain_policy(
                &mut *pg_conn(p).map_err(|e| e.to_string())?,
                &domain,
                policy,
            )
            .map_err(|e| e.to_string()),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => local_rp::sqlite::set_domain_policy(
                &mut *sqlite_conn(p).map_err(|e| e.to_string())?,
                &domain,
                policy,
            )
            .map_err(|e| e.to_string()),
        }
    }

    pub fn find_local_rp(&self, fingerprint: &str) -> QueryResult<Option<models::LocalRp>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                local_rp::pg::find_by_fingerprint(&mut *pg_conn(p)?, fingerprint)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                local_rp::sqlite::find_by_fingerprint(&mut *sqlite_conn(p)?, fingerprint)
            }
        }
    }

    /// List local RPs, optionally filtered to one `status`, oldest first.
    pub fn list_local_rps(&self, status: Option<&str>) -> QueryResult<Vec<models::LocalRp>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => local_rp::pg::list_by_status(&mut *pg_conn(p)?, status),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => local_rp::sqlite::list_by_status(&mut *sqlite_conn(p)?, status),
        }
    }

    pub fn count_local_rps_by_status(&self, status: &str) -> QueryResult<i64> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => local_rp::pg::count_by_status(&mut *pg_conn(p)?, status),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => local_rp::sqlite::count_by_status(&mut *sqlite_conn(p)?, status),
        }
    }

    /// Insert a brand-new local RP registry row (any starting `status` — the
    /// pending-queue guard in `crate::services::local_rp` always inserts
    /// `pending`; test factories may insert any status directly).
    #[allow(clippy::too_many_arguments)]
    pub fn insert_local_rp(
        &self,
        fingerprint: &str,
        signing_public_key: &[u8],
        encryption_public_key: &[u8],
        app_name: &str,
        local_domain_hint: Option<&str>,
        status: &str,
        expires_at: Option<time::OffsetDateTime>,
    ) -> QueryResult<models::LocalRp> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => local_rp::pg::insert(
                &mut *pg_conn(p)?,
                fingerprint,
                signing_public_key,
                encryption_public_key,
                app_name,
                local_domain_hint,
                status,
                expires_at,
            ),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => local_rp::sqlite::insert(
                &mut *sqlite_conn(p)?,
                fingerprint,
                signing_public_key,
                encryption_public_key,
                app_name,
                local_domain_hint,
                status,
                expires_at.map(|d| d.to_db_text()).as_deref(),
            ),
        }
    }

    /// Atomically check the global and per-user pending-queue caps and
    /// insert a new `pending` local RP row, all inside one DB transaction
    /// (SEC M3: `crate::services::local_rp::record_login_attempt`'s previous
    /// separate count-then-insert calls raced under concurrent attempts, and
    /// enforced only a global cap — one authenticated user could occupy the
    /// whole queue). `first_seen_by_user_id` must already be a validated,
    /// active user id (the caller has authenticated them).
    #[allow(clippy::too_many_arguments)]
    pub fn insert_pending_local_rp_with_caps(
        &self,
        fingerprint: &str,
        signing_public_key: &[u8],
        encryption_public_key: &[u8],
        app_name: &str,
        local_domain_hint: Option<&str>,
        first_seen_by_user_id: &str,
        global_cap: i64,
        per_user_cap: i64,
    ) -> QueryResult<local_rp::PendingInsertOutcome> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let uid: uuid::Uuid = first_seen_by_user_id
                    .parse()
                    .map_err(|_| diesel::result::Error::NotFound)?;
                local_rp::pg::insert_pending_with_caps(
                    &mut *pg_conn(p)?,
                    fingerprint,
                    signing_public_key,
                    encryption_public_key,
                    app_name,
                    local_domain_hint,
                    uid,
                    global_cap,
                    per_user_cap,
                )
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => local_rp::sqlite::insert_pending_with_caps(
                &mut *sqlite_conn(p)?,
                fingerprint,
                signing_public_key,
                encryption_public_key,
                app_name,
                local_domain_hint,
                first_seen_by_user_id,
                global_cap,
                per_user_cap,
            ),
        }
    }

    /// Refresh `last_seen_at` and the reported display/audit metadata for an
    /// already-known fingerprint. Drift detection (old vs. new metadata) is
    /// `crate::services::local_rp`'s job.
    pub fn touch_local_rp_last_seen(
        &self,
        fingerprint: &str,
        app_name: &str,
        local_domain_hint: Option<&str>,
    ) -> QueryResult<models::LocalRp> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => local_rp::pg::touch_last_seen(
                &mut *pg_conn(p)?,
                fingerprint,
                app_name,
                local_domain_hint,
            ),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => local_rp::sqlite::touch_last_seen(
                &mut *sqlite_conn(p)?,
                fingerprint,
                app_name,
                local_domain_hint,
            ),
        }
    }

    /// Guarded local-RP status update: only applies if the row's current
    /// status is still `expected_from`. Returns rows affected (0 = not found,
    /// or raced/changed since the caller's read). The transition-validity
    /// matrix itself lives in `crate::services::local_rp::transition_status`.
    pub fn set_local_rp_status(
        &self,
        fingerprint: &str,
        expected_from: &str,
        to: &str,
        admin_notes: Option<&str>,
    ) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => local_rp::pg::set_status(
                &mut *pg_conn(p)?,
                fingerprint,
                expected_from,
                to,
                admin_notes,
            ),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => local_rp::sqlite::set_status(
                &mut *sqlite_conn(p)?,
                fingerprint,
                expected_from,
                to,
                admin_notes,
            ),
        }
    }

    /// Store a claim-get ticket: only its SHA-256 hex (`ticket_hash`) plus
    /// bindings, never the raw ticket bytes.
    #[allow(clippy::too_many_arguments)]
    pub fn issue_local_rp_claim_ticket(
        &self,
        ticket_hash: &str,
        fingerprint: &str,
        user_id: &str,
        user_domain: &str,
        granted_claims_json: &str,
        expires_at: time::OffsetDateTime,
    ) -> QueryResult<models::LocalRpClaimTicket> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let uid: uuid::Uuid = user_id
                    .parse()
                    .map_err(|_| diesel::result::Error::NotFound)?;
                local_rp::pg::insert_ticket(
                    &mut *pg_conn(p)?,
                    ticket_hash,
                    fingerprint,
                    uid,
                    user_domain,
                    granted_claims_json,
                    expires_at,
                )
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => local_rp::sqlite::insert_ticket(
                &mut *sqlite_conn(p)?,
                ticket_hash,
                fingerprint,
                user_id,
                user_domain,
                granted_claims_json,
                &expires_at.to_db_text(),
            ),
        }
    }

    pub fn find_local_rp_claim_ticket(
        &self,
        ticket_hash: &str,
    ) -> QueryResult<Option<models::LocalRpClaimTicket>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => local_rp::pg::find_ticket(&mut *pg_conn(p)?, ticket_hash),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => local_rp::sqlite::find_ticket(&mut *sqlite_conn(p)?, ticket_hash),
        }
    }

    /// Delete every claim ticket that has expired at or before `now`. Returns
    /// rows deleted.
    pub fn purge_expired_local_rp_claim_tickets(
        &self,
        now: time::OffsetDateTime,
    ) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => local_rp::pg::delete_expired_tickets(&mut *pg_conn(p)?, now),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                local_rp::sqlite::delete_expired_tickets(&mut *sqlite_conn(p)?, &now.to_db_text())
            }
        }
    }

    /// Delete every outstanding claim ticket bound to `fingerprint`. Called by
    /// `crate::services::local_rp::transition_status` when a local RP is
    /// revoked — cheap-and-unambiguous cleanup on top of the approval-status
    /// check `redeem_ticket` already enforces at redemption time.
    pub fn delete_local_rp_claim_tickets_by_fingerprint(
        &self,
        fingerprint: &str,
    ) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                local_rp::pg::delete_tickets_by_fingerprint(&mut *pg_conn(p)?, fingerprint)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                local_rp::sqlite::delete_tickets_by_fingerprint(&mut *sqlite_conn(p)?, fingerprint)
            }
        }
    }

    /// Delete every outstanding claim ticket issued to `user_id`. Called by
    /// `purge_user_tombstone`: purge minimizes the `users` row rather than
    /// deleting it, so the ticket's foreign key never cascades away on its
    /// own (design doc / Phase 4 finding).
    pub fn delete_local_rp_claim_tickets_by_user_id(&self, user_id: &str) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                let uid: uuid::Uuid = user_id
                    .parse()
                    .map_err(|_| diesel::result::Error::NotFound)?;
                local_rp::pg::delete_tickets_by_user_id(&mut *pg_conn(p)?, uid)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                local_rp::sqlite::delete_tickets_by_user_id(&mut *sqlite_conn(p)?, user_id)
            }
        }
    }

    // -- RP cache (docs/application-keys.md) --

    /// Freshness record for our cache of `domain`'s signing keys. The key
    /// material itself lives in `peer_keys` / `list_active_domain_keys`.
    pub fn get_rp_domain_key_cache_meta(
        &self,
        domain: &str,
    ) -> QueryResult<Option<models::RpDomainKeyCacheMeta>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => rp_cache::pg::get_domain_meta(&mut *pg_conn(p)?, domain),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => rp_cache::sqlite::get_domain_meta(&mut *sqlite_conn(p)?, domain),
        }
    }

    pub fn upsert_rp_domain_key_cache_meta(
        &self,
        domain: &str,
        fetched_at: time::OffsetDateTime,
        revocations_checked_at: time::OffsetDateTime,
        now: time::OffsetDateTime,
    ) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => rp_cache::pg::upsert_domain_meta(
                &mut *pg_conn(p)?,
                domain,
                fetched_at,
                revocations_checked_at,
                now,
            ),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => rp_cache::sqlite::upsert_domain_meta(
                &mut *sqlite_conn(p)?,
                domain,
                fetched_at,
                revocations_checked_at,
                now,
            ),
        }
    }

    pub fn touch_rp_domain_key_cache_meta(
        &self,
        domain: &str,
        now: time::OffsetDateTime,
    ) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => rp_cache::pg::touch_domain_meta(&mut *pg_conn(p)?, domain, now),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                rp_cache::sqlite::touch_domain_meta(&mut *sqlite_conn(p)?, domain, now)
            }
        }
    }

    /// Bounded eviction: drop the least-recently-used domain freshness
    /// records beyond `max_entries` (`RP_CACHE_MAX_ENTRIES`).
    pub fn evict_oldest_rp_domain_key_cache(&self, max_entries: i64) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                rp_cache::pg::evict_oldest_domain_meta(&mut *pg_conn(p)?, max_entries)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                rp_cache::sqlite::evict_oldest_domain_meta(&mut *sqlite_conn(p)?, max_entries)
            }
        }
    }

    /// Find the RP's cache entry for one remote application instance, keyed
    /// on the canonical (subject_user_id, subject_domain, application_id,
    /// instance_id) tuple — never a handle.
    pub fn find_rp_application_key_cache_entry(
        &self,
        subject_user_id: &str,
        subject_domain: &str,
        application_id: &str,
        instance_id: &str,
    ) -> QueryResult<Option<models::RpApplicationKeyCacheEntry>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => rp_cache::pg::find_entry(
                &mut *pg_conn(p)?,
                subject_user_id,
                subject_domain,
                application_id,
                instance_id,
            ),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => rp_cache::sqlite::find_entry(
                &mut *sqlite_conn(p)?,
                subject_user_id,
                subject_domain,
                application_id,
                instance_id,
            ),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_rp_application_key_cache_entry(
        &self,
        subject_user_id: &str,
        subject_domain: &str,
        application_id: &str,
        instance_id: &str,
        fetched_at: time::OffsetDateTime,
        revocations_checked_at: time::OffsetDateTime,
        now: time::OffsetDateTime,
    ) -> QueryResult<models::RpApplicationKeyCacheEntry> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => rp_cache::pg::upsert_entry(
                &mut *pg_conn(p)?,
                subject_user_id,
                subject_domain,
                application_id,
                instance_id,
                fetched_at,
                revocations_checked_at,
                now,
            ),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => rp_cache::sqlite::upsert_entry(
                &mut *sqlite_conn(p)?,
                subject_user_id,
                subject_domain,
                application_id,
                instance_id,
                fetched_at,
                revocations_checked_at,
                now,
            ),
        }
    }

    pub fn touch_rp_application_key_cache_entry(
        &self,
        entry_id: &str,
        now: time::OffsetDateTime,
    ) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => rp_cache::pg::touch_entry(&mut *pg_conn(p)?, entry_id, now),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                rp_cache::sqlite::touch_entry(&mut *sqlite_conn(p)?, entry_id, now)
            }
        }
    }

    /// Bounded eviction: drop the least-recently-used application-key cache
    /// entries (and their attestation/revocation rows) beyond `max_entries`
    /// (`RP_CACHE_MAX_ENTRIES`).
    pub fn evict_oldest_rp_application_key_cache_entries(
        &self,
        max_entries: i64,
    ) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                rp_cache::pg::evict_oldest_entries(&mut *pg_conn(p)?, max_entries)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                rp_cache::sqlite::evict_oldest_entries(&mut *sqlite_conn(p)?, max_entries)
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_rp_application_key_attestation(
        &self,
        cache_entry_id: &str,
        key_id: &str,
        signed_attestation: &[u8],
        attestation_expires_at: time::OffsetDateTime,
        verified_by_key_ids: &str,
        now: time::OffsetDateTime,
    ) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => rp_cache::pg::upsert_attestation(
                &mut *pg_conn(p)?,
                cache_entry_id,
                key_id,
                signed_attestation,
                attestation_expires_at,
                verified_by_key_ids,
                now,
            ),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => rp_cache::sqlite::upsert_attestation(
                &mut *sqlite_conn(p)?,
                cache_entry_id,
                key_id,
                signed_attestation,
                attestation_expires_at,
                verified_by_key_ids,
                now,
            ),
        }
    }

    pub fn list_rp_application_key_attestations(
        &self,
        cache_entry_id: &str,
    ) -> QueryResult<Vec<models::RpApplicationKeyAttestationCache>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                rp_cache::pg::list_attestations(&mut *pg_conn(p)?, cache_entry_id)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                rp_cache::sqlite::list_attestations(&mut *sqlite_conn(p)?, cache_entry_id)
            }
        }
    }

    pub fn upsert_rp_application_key_revocation(
        &self,
        cache_entry_id: &str,
        target_key_id: &str,
        revocation: &[u8],
        revoked_at: time::OffsetDateTime,
    ) -> QueryResult<usize> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => rp_cache::pg::upsert_revocation(
                &mut *pg_conn(p)?,
                cache_entry_id,
                target_key_id,
                revocation,
                revoked_at,
            ),
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => rp_cache::sqlite::upsert_revocation(
                &mut *sqlite_conn(p)?,
                cache_entry_id,
                target_key_id,
                revocation,
                revoked_at,
            ),
        }
    }

    pub fn list_rp_application_key_revocations(
        &self,
        cache_entry_id: &str,
    ) -> QueryResult<Vec<models::RpApplicationKeyRevocationCache>> {
        match self {
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                rp_cache::pg::list_revocations(&mut *pg_conn(p)?, cache_entry_id)
            }
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                rp_cache::sqlite::list_revocations(&mut *sqlite_conn(p)?, cache_entry_id)
            }
        }
    }
}

/// The stored application key of a consent grant. `subject_domain` is not
/// stored: it always equals the grant's audience.
fn grant_app(
    application: Option<&liblinkkeys::generated::types::ApplicationRef>,
) -> consent_grants::GrantApp<'_> {
    application.map(|a| (a.subject_user_id.as_str(), a.application_id.as_str()))
}
