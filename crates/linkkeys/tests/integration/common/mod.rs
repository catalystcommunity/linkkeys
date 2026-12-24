// Shared test helpers of the `integration` test binary. Some helpers are used
// only by tests that a feature turns off, so unused items are expected.
#![allow(dead_code)]

pub mod data_factory;
pub mod device_factory;
pub mod net;

use diesel::prelude::*;
use diesel::r2d2::{self, ConnectionManager};
use linkkeys::db::DbPool;

/// Stop when the tests share one process.
///
/// Many tests set process-wide environment variables (for example
/// `DOMAIN_NAME`, with different values in different files) and use
/// process-wide caches. That is safe only when each test has its own process,
/// which `cargo nextest run` gives. `cargo test` runs the tests of this binary on
/// threads of one process, where they change each other's state.
pub fn require_process_per_test() {
    if std::env::var_os("NEXTEST").is_none() {
        panic!(
            "run the linkkeys integration tests with `cargo nextest run`, which gives each \
             test its own process (see crates/linkkeys/tests/integration/main.rs)"
        );
    }
}

/// Create a test DbPool backed by a single connection in a test transaction.
///
/// The pool has `max_size=1` and `test_on_check_out=false` so the same
/// physical connection (with its test transaction) is reused for every
/// `pool.get()` call. When the pool is dropped at the end of the test,
/// the connection is dropped and the transaction rolls back automatically.
///
/// On PostgreSQL each nextest slot has its own database
/// ([`postgres_slot_url`]).
pub fn create_test_pool() -> DbPool {
    require_process_per_test();
    let backend = std::env::var("TEST_DATABASE_BACKEND").unwrap_or_else(|_| "postgres".to_string());
    let url = std::env::var("TEST_DATABASE_URL").unwrap_or_else(|_| default_test_url(&backend));

    match backend.as_str() {
        #[cfg(feature = "postgres")]
        "postgres" => {
            let url = postgres_slot_url(&url);
            // Run migrations exactly once per process (handles in-process parallelism),
            // with an advisory lock (handles cross-process parallelism from multiple
            // test binaries hitting the same Postgres database).
            use std::sync::Once;
            static PG_MIGRATE: Once = Once::new();
            PG_MIGRATE.call_once(|| {
                let mut migration_conn = diesel::PgConnection::establish(&url)
                    .expect("Failed to connect for migrations");
                const LOCK_KEY: i64 = 0x6c6b5f74657374; // "lk_test"
                diesel::sql_query(format!("SELECT pg_advisory_lock({})", LOCK_KEY))
                    .execute(&mut migration_conn)
                    .expect("Failed to acquire advisory lock");
                linkkeys::db::migrate_pg(&mut migration_conn)
                    .expect("Failed to run test migrations");
                diesel::sql_query(format!("SELECT pg_advisory_unlock({})", LOCK_KEY))
                    .execute(&mut migration_conn)
                    .expect("Failed to release advisory lock");
            });

            let manager = ConnectionManager::<diesel::PgConnection>::new(&url);
            let pool = r2d2::Pool::builder()
                .max_size(1)
                .test_on_check_out(false)
                .build(manager)
                .expect("Failed to create test pool");

            {
                let mut conn = pool.get().expect("Failed to get test connection");
                conn.begin_test_transaction()
                    .expect("Failed to begin test transaction");
            }

            DbPool::Postgres(pool)
        }
        #[cfg(feature = "sqlite")]
        "sqlite" => {
            // SQLite :memory: databases are per-connection, so no race.
            // Migrations and test transaction can happen on the same connection.
            let manager = ConnectionManager::<diesel::SqliteConnection>::new(&url);
            let pool = r2d2::Pool::builder()
                .max_size(1)
                .test_on_check_out(false)
                .build(manager)
                .expect("Failed to create test pool");

            {
                let mut conn = pool.get().expect("Failed to get test connection");
                use diesel::connection::SimpleConnection;
                conn.batch_execute("PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000;")
                    .expect("Failed to configure SQLite test connection");
                linkkeys::db::migrate_sqlite(&mut conn).expect("Failed to run test migrations");
                conn.begin_test_transaction()
                    .expect("Failed to begin test transaction");
            }

            DbPool::Sqlite(pool)
        }
        other => panic!(
            "Unsupported TEST_DATABASE_BACKEND: '{}'. Use 'postgres' or 'sqlite'.",
            other
        ),
    }
}

/// The PostgreSQL database of this test: one for each nextest slot.
///
/// nextest gives each running test a slot number (`NEXTEST_TEST_GLOBAL_SLOT`,
/// from 0 to the thread count minus 1). Two tests that run at the same time
/// never have the same slot. In one shared database, a test that inserts a
/// row with a unique key waits until every other open test transaction with
/// the same key rolls back (the default seed rows, fixed user names): about
/// half of the time of a PostgreSQL run was that wait. With one database for
/// each slot, concurrent tests do not share a database, and each test still
/// rolls back its own transaction.
///
/// The database is `<name>_slot_<n>` on the server of `base_url`. The first
/// test of a slot makes it. Without a slot (an older nextest), the tests use
/// `base_url`.
#[cfg(feature = "postgres")]
fn postgres_slot_url(base_url: &str) -> String {
    let Ok(slot) = std::env::var("NEXTEST_TEST_GLOBAL_SLOT") else {
        return base_url.to_string();
    };
    assert!(
        !slot.is_empty() && slot.bytes().all(|b| b.is_ascii_digit()),
        "NEXTEST_TEST_GLOBAL_SLOT is not a number: {slot:?}"
    );
    let (address, query) = match base_url.split_once('?') {
        Some((address, query)) => (address, Some(query)),
        None => (base_url, None),
    };
    let (server, database) = address
        .rsplit_once('/')
        .expect("TEST_DATABASE_URL names a database");
    let name = format!("{database}_slot_{slot}");
    assert!(
        name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
        "test database name must be letters, digits and '_': {name}"
    );
    let slot_url = match query {
        Some(query) => format!("{server}/{name}?{query}"),
        None => format!("{server}/{name}"),
    };

    if diesel::PgConnection::establish(&slot_url).is_ok() {
        return slot_url;
    }
    let mut administrator = diesel::PgConnection::establish(base_url)
        .expect("connect to TEST_DATABASE_URL to make the database of this test slot");
    // Another run of the suite (on the same server) can make the same
    // database at the same time, and PostgreSQL refuses to copy the template
    // database while another CREATE DATABASE reads it. Both are temporary.
    for _ in 0..100 {
        match diesel::sql_query(format!("CREATE DATABASE \"{name}\"")).execute(&mut administrator) {
            Ok(_) => return slot_url,
            Err(error) => {
                let message = error.to_string();
                if message.contains("already exists") || message.contains("duplicate key") {
                    return slot_url;
                }
                if !message.contains("is being accessed by other users") {
                    panic!("make test database {name}: {message}");
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        }
    }
    panic!("make test database {name}: the template database stayed busy");
}

fn default_test_url(backend: &str) -> String {
    match backend {
        "postgres" => "postgres://devuser:devpass@localhost/linkkeys_test".to_string(),
        _ => ":memory:".to_string(),
    }
}

/// An application of the test relying party `rp.test`.
pub fn test_app_ref() -> liblinkkeys::generated::types::ApplicationRef {
    liblinkkeys::generated::types::ApplicationRef {
        subject_user_id: "app-account".to_string(),
        subject_domain: "rp.test".to_string(),
        application_id: "app".to_string(),
    }
}

/// [`test_app_ref`] with its display name, as an auth request carries it.
pub fn test_rp_app() -> liblinkkeys::generated::types::RelyingPartyApplication {
    liblinkkeys::generated::types::RelyingPartyApplication {
        application: test_app_ref(),
        display_name: "Test App".to_string(),
    }
}
