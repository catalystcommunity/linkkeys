// Encrypted backup/restore feature tests. v1 targets the SQLite backend, so
// these skip cleanly when the suite runs against Postgres (the pool won't be
// the Sqlite variant).

mod common;

use common::data_factory::{create_domain_key, create_user, DataMap};
use linkkeys::backup::{
    create_backup, excluded_ephemeral_table_names, key_from_hex, restore_backup,
    snapshot_table_names, BackupOptions, RestoreOptions,
};
use linkkeys::db::DbPool;

const PASS: &str = "test-passphrase";

/// Build a test pool; return None (skip) unless it's the SQLite backend.
fn sqlite_pool() -> Option<DbPool> {
    let pool = common::create_test_pool();
    match &pool {
        DbPool::Sqlite(_) => Some(pool),
        #[allow(unreachable_patterns)]
        _ => None,
    }
}

fn signing_fingerprints(pool: &DbPool) -> Vec<String> {
    let mut fps: Vec<String> = pool
        .list_active_domain_keys()
        .expect("list domain keys")
        .into_iter()
        .filter(|k| k.key_usage == "sign")
        .map(|k| k.fingerprint)
        .collect();
    fps.sort();
    fps
}

#[test]
fn backup_restore_round_trip_replaces_state() {
    let Some(pool) = sqlite_pool() else { return };

    // Seed a domain (signing key) + a user that should survive the round-trip.
    let dk = create_domain_key(&pool);
    let user_a = create_user(&pool, &DataMap::new());
    let fps_before = signing_fingerprints(&pool);
    assert!(fps_before.contains(&dk.fingerprint));
    let (session_token, _) = linkkeys::services::browser_session::create(
        &pool,
        &user_a.id,
        &linkkeys::services::auth::AuthenticationEvidence::single("password"),
    )
    .expect("create pre-backup session");
    let activity_before = pool
        .find_user_authentication_activity(&user_a.id)
        .expect("find pre-backup authentication activity")
        .expect("pre-backup authentication activity exists");
    let action_token = "pre-backup-action-token";
    pool.create_account_challenge_and_outbox(
        &user_a.id,
        "verify_contact",
        "email",
        "person@example.test",
        &linkkeys::services::verification::token_digest(action_token),
        vec![1, 2, 3],
        liblinkkeys::timestamp::now_whole_milliseconds() + time::Duration::hours(1),
        None,
    )
    .expect("create pre-backup action");

    // Back up the current state.
    let backup = create_backup(
        &pool,
        PASS,
        BackupOptions {
            rotate: false,
            include_passphrase: true,
        },
    )
    .expect("backup");
    let key = backup.new_key.expect("first backup generates a key");

    // Mutate AFTER the backup: a user that must NOT survive the restore.
    let user_b = create_user(&pool, &DataMap::new());
    assert!(pool
        .list_all_users()
        .unwrap()
        .iter()
        .any(|u| u.id == user_b.id));

    // Restore replaces live state with the snapshot.
    let result = restore_backup(
        &pool,
        &backup.ciphertext,
        RestoreOptions { key, force: true },
    )
    .expect("restore");

    let users = pool.list_all_users().unwrap();
    assert!(users.iter().any(|u| u.id == user_a.id), "user A restored");
    assert!(
        !users.iter().any(|u| u.id == user_b.id),
        "post-backup user B is gone after restore"
    );
    assert_eq!(
        signing_fingerprints(&pool),
        fps_before,
        "domain signing fingerprints are byte-identical after restore"
    );
    assert!(result.fingerprints.contains(&dk.fingerprint));
    assert_eq!(result.passphrase_in_bundle.as_deref(), Some(PASS));
    assert!(
        linkkeys::services::browser_session::get(&pool, &session_token, false)
            .unwrap()
            .is_none()
    );
    assert!(pool
        .find_account_challenge(
            &linkkeys::services::verification::token_digest(action_token),
            "verify_contact",
        )
        .unwrap()
        .is_none());
    assert!(pool
        .find_latest_notification_outbox(&user_a.id, "verify_contact")
        .unwrap()
        .is_none());
    let activity_after = pool
        .find_user_authentication_activity(&user_a.id)
        .expect("find restored authentication activity")
        .expect("authentication activity survives restore");
    assert_eq!(
        activity_after.last_authenticated_at,
        activity_before.last_authenticated_at
    );
    assert_eq!(activity_after.last_seen_at, activity_before.last_seen_at);
    assert_eq!(
        activity_after.successful_authentication_count,
        activity_before.successful_authentication_count
    );
    assert_eq!(
        activity_after.last_authentication_methods,
        vec!["password".to_string()]
    );
    assert_eq!(
        activity_after.last_interactive_authenticated_at,
        activity_before.last_interactive_authenticated_at
    );
    assert!(activity_after.last_interactive_authenticated_at.is_some());
}

#[test]
fn restore_keeps_the_application_claim_type_seed_marker() {
    let Some(pool) = sqlite_pool() else { return };
    create_domain_key(&pool);
    use linkkeys::services::application_claims as app_claims;
    assert_eq!(app_claims::seed_default_claim_types(&pool).unwrap(), 4);
    for entry in app_claims::list_claim_types(&pool).unwrap().claim_types {
        app_claims::remove_claim_type(
            &pool,
            liblinkkeys::generated::types::RemoveApplicationClaimTypeRequest {
                claim_type: entry.claim_type,
            },
        )
        .unwrap();
    }
    let backup = create_backup(
        &pool,
        PASS,
        BackupOptions {
            rotate: false,
            include_passphrase: false,
        },
    )
    .expect("backup");
    let key = backup.new_key.expect("first backup generates a key");
    restore_backup(
        &pool,
        &backup.ciphertext,
        RestoreOptions { key, force: true },
    )
    .expect("restore");
    // The restored database records the seed, so the next start does not
    // bring back the types that the administrator removed.
    assert_eq!(app_claims::seed_default_claim_types(&pool).unwrap(), 0);
    assert!(app_claims::list_claim_types(&pool)
        .unwrap()
        .claim_types
        .is_empty());
}

#[test]
fn backup_key_generated_once_then_reused() {
    let Some(pool) = sqlite_pool() else { return };
    create_domain_key(&pool);

    let first = create_backup(
        &pool,
        PASS,
        BackupOptions {
            rotate: false,
            include_passphrase: true,
        },
    )
    .expect("first backup");
    let k1 = first.new_key.expect("first backup generates a key");

    let second = create_backup(
        &pool,
        PASS,
        BackupOptions {
            rotate: false,
            include_passphrase: true,
        },
    )
    .expect("second backup");
    assert!(
        second.new_key.is_none(),
        "second backup reuses the stored key silently"
    );

    // The reused key still decrypts the second artifact.
    restore_backup(
        &pool,
        &second.ciphertext,
        RestoreOptions {
            key: k1,
            force: true,
        },
    )
    .expect("restore second backup with original key");
}

#[test]
fn rotation_changes_the_key() {
    let Some(pool) = sqlite_pool() else { return };
    create_domain_key(&pool);

    let first = create_backup(
        &pool,
        PASS,
        BackupOptions {
            rotate: false,
            include_passphrase: true,
        },
    )
    .expect("first backup");
    let k1 = first.new_key.unwrap();

    let rotated = create_backup(
        &pool,
        PASS,
        BackupOptions {
            rotate: true,
            include_passphrase: true,
        },
    )
    .expect("rotated backup");
    let k2 = rotated.new_key.expect("rotation yields a new key");
    assert_ne!(k1, k2, "rotation produces a different key");

    // The old key cannot decrypt the rotated backup; the new one can.
    assert!(restore_backup(
        &pool,
        &rotated.ciphertext,
        RestoreOptions {
            key: k1,
            force: true,
        },
    )
    .is_err());
    restore_backup(
        &pool,
        &rotated.ciphertext,
        RestoreOptions {
            key: k2,
            force: true,
        },
    )
    .expect("new key decrypts rotated backup");
}

#[test]
fn restore_with_wrong_key_fails() {
    let Some(pool) = sqlite_pool() else { return };
    create_domain_key(&pool);
    let backup = create_backup(
        &pool,
        PASS,
        BackupOptions {
            rotate: false,
            include_passphrase: true,
        },
    )
    .expect("backup");

    let wrong = key_from_hex(&"ab".repeat(32)).unwrap();
    assert!(restore_backup(
        &pool,
        &backup.ciphertext,
        RestoreOptions {
            key: wrong,
            force: true,
        },
    )
    .is_err());
}

#[test]
fn restore_refuses_nonempty_db_without_force() {
    let Some(pool) = sqlite_pool() else { return };
    create_domain_key(&pool);
    create_user(&pool, &DataMap::new());
    let backup = create_backup(
        &pool,
        PASS,
        BackupOptions {
            rotate: false,
            include_passphrase: true,
        },
    )
    .expect("backup");
    let key = backup.new_key.unwrap();

    // DB still has the user → restore without --force must refuse.
    assert!(restore_backup(
        &pool,
        &backup.ciphertext,
        RestoreOptions { key, force: false },
    )
    .is_err());
}

fn sqlite_count(pool: &DbPool, sql: &str) -> i64 {
    use diesel::prelude::*;
    #[derive(diesel::QueryableByName)]
    struct RowCount {
        #[diesel(sql_type = diesel::sql_types::BigInt)]
        n: i64,
    }
    let DbPool::Sqlite(p) = pool else {
        unreachable!("sqlite only")
    };
    let mut conn = p.get().unwrap();
    diesel::sql_query(sql)
        .get_result::<RowCount>(&mut conn)
        .expect("count query")
        .n
}

/// Rows of foreign keys that point at nothing. The test transaction never
/// commits, so a deferred violation does not fail the restore here; this
/// check finds the rows that would make the real commit fail.
fn foreign_key_violations(pool: &DbPool) -> i64 {
    use diesel::prelude::*;
    #[derive(diesel::QueryableByName)]
    struct Violation {
        #[diesel(sql_type = diesel::sql_types::Text)]
        table: String,
    }
    let DbPool::Sqlite(p) = pool else {
        unreachable!("sqlite only")
    };
    let mut conn = p.get().unwrap();
    let rows: Vec<Violation> = diesel::sql_query("PRAGMA foreign_key_check")
        .load(&mut conn)
        .expect("foreign key check");
    for row in &rows {
        eprintln!("foreign key violation in {}", row.table);
    }
    rows.len() as i64
}

fn add_ephemeral_rows(pool: &DbPool, user_id: &str, tag: u8) {
    let now = liblinkkeys::timestamp::now_whole_milliseconds();
    let outcome = pool
        .insert_device_enrollment_token_within_limits(
            user_id,
            &[tag; 32],
            Some("restore test"),
            None,
            now,
            now + time::Duration::minutes(10),
            linkkeys::db::devices::TokenLimits {
                max_unused_tokens: 10,
                max_live_devices: 10,
            },
        )
        .expect("insert enrollment token");
    assert!(
        matches!(
            outcome,
            linkkeys::db::devices::TokenInsertOutcome::Stored(_)
        ),
        "token stored"
    );
    pool.insert_rp_login_nonce(user_id, &[tag; 16], now + time::Duration::hours(1))
        .expect("insert login nonce");
}

/// A forced restore removes every ephemeral row: the rows of an account that
/// the backup holds (they must not survive) and the rows of an account that
/// the backup does not hold (they would point at a removed account).
#[test]
fn restore_removes_every_ephemeral_row() {
    let Some(pool) = sqlite_pool() else { return };
    create_domain_key(&pool);
    let in_backup = create_user(&pool, &DataMap::new());
    let backup = create_backup(
        &pool,
        PASS,
        BackupOptions {
            rotate: false,
            include_passphrase: false,
        },
    )
    .expect("backup");
    let key = backup.new_key.expect("first backup generates a key");

    let not_in_backup = create_user(&pool, &DataMap::new());
    add_ephemeral_rows(&pool, &in_backup.id, 1);
    add_ephemeral_rows(&pool, &not_in_backup.id, 2);
    assert_eq!(
        sqlite_count(&pool, "SELECT COUNT(*) AS n FROM device_enrollment_tokens"),
        2
    );
    assert_eq!(
        sqlite_count(&pool, "SELECT COUNT(*) AS n FROM rp_login_nonces"),
        2
    );

    restore_backup(
        &pool,
        &backup.ciphertext,
        RestoreOptions { key, force: true },
    )
    .expect("restore");

    for table in excluded_ephemeral_table_names() {
        assert_eq!(
            sqlite_count(&pool, &format!("SELECT COUNT(*) AS n FROM {table}")),
            0,
            "{table} is empty after a restore"
        );
    }
    assert_eq!(
        foreign_key_violations(&pool),
        0,
        "no row points at an account that the restore removed"
    );
}

/// An ephemeral row alone makes the database not empty, so a restore without
/// --force refuses.
#[test]
fn ephemeral_rows_alone_make_the_database_not_empty() {
    use diesel::prelude::*;
    let Some(source) = sqlite_pool() else { return };
    create_domain_key(&source);
    let backup = create_backup(
        &source,
        PASS,
        BackupOptions {
            rotate: false,
            include_passphrase: false,
        },
    )
    .expect("backup");
    let key = backup.new_key.expect("first backup generates a key");

    // A second in-memory database that holds one login nonce and nothing
    // else. The nonce names no account row, so the foreign key check waits
    // for a commit that the test transaction never makes.
    let Some(target) = sqlite_pool() else { return };
    {
        let DbPool::Sqlite(p) = &target else {
            unreachable!()
        };
        let mut conn = p.get().unwrap();
        diesel::sql_query("PRAGMA defer_foreign_keys = ON")
            .execute(&mut conn)
            .unwrap();
    }
    target
        .insert_rp_login_nonce(
            &uuid::Uuid::now_v7().to_string(),
            &[9; 16],
            liblinkkeys::timestamp::now_whole_milliseconds() + time::Duration::hours(1),
        )
        .expect("insert login nonce");

    let Err(err) = restore_backup(
        &target,
        &backup.ciphertext,
        RestoreOptions { key, force: false },
    ) else {
        panic!("a database with a login nonce is not empty");
    };
    assert!(
        err.to_string().contains("not empty"),
        "refused as not empty: {err}"
    );
}

/// Drift guard: every application table in the database must be covered by the
/// snapshot registry, or a future table would be silently omitted from backups.
#[test]
fn snapshot_covers_every_table() {
    use diesel::prelude::*;
    let Some(pool) = sqlite_pool() else { return };

    #[derive(diesel::QueryableByName)]
    struct TableName {
        #[diesel(sql_type = diesel::sql_types::Text)]
        name: String,
    }

    let DbPool::Sqlite(p) = &pool else {
        return;
    };
    let mut conn = p.get().unwrap();
    let rows: Vec<TableName> = diesel::sql_query(
        "SELECT name FROM sqlite_master WHERE type='table' \
         AND name NOT LIKE 'sqlite_%' AND name != '__diesel_schema_migrations'",
    )
    .load(&mut conn)
    .expect("list tables");

    let covered: std::collections::BTreeSet<&str> = snapshot_table_names()
        .iter()
        .chain(excluded_ephemeral_table_names())
        .copied()
        .collect();
    let missing: Vec<String> = rows
        .into_iter()
        .map(|r| r.name)
        .filter(|name| !covered.contains(name.as_str()))
        .collect();
    assert!(
        missing.is_empty(),
        "tables present in the DB but missing from the backup snapshot registry: {missing:?}"
    );
}
