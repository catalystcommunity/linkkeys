//! Usernames and unique claim values compare by their folded form
//! (`liblinkkeys::fold`): `Tod`, `tod`, and `TOD` are one name. The value as
//! typed stays as it is.

use crate::common::{create_test_pool, data_factory};
use liblinkkeys::generated::types::{CreateUserRequest, RenameUserRequest};

#[test]
fn a_username_matches_in_any_case() {
    let pool = create_test_pool();
    let tod = pool.create_user("Tod", "Tod").unwrap();
    for typed in ["Tod", "tod", "TOD"] {
        let found = pool.find_user_by_username(typed).unwrap();
        assert_eq!(found.id, tod.id, "{typed}");
        assert_eq!(found.username, "Tod", "the name stays as typed");
    }
    assert!(pool.find_user_by_username("todd").is_err());
}

#[test]
fn two_usernames_cannot_differ_only_in_case() {
    std::env::set_var("DOMAIN_KEY_PASSPHRASE", "test-passphrase");
    let pool = create_test_pool();
    data_factory::create_domain_key(&pool);
    pool.create_user("Tod", "Tod").unwrap();
    // On PostgreSQL the test transaction ends at the first refused write, so
    // each test makes only one, last.
    let err = linkkeys::services::admin::create_user(
        &pool,
        CreateUserRequest {
            username: "TOD".into(),
            display_name: "Other".into(),
            password: Some("a long enough password 1".into()),
            application_id: None,
        },
    )
    .unwrap_err();
    assert_eq!(err.code, 409, "{}", err.message);
}

#[test]
fn a_rename_compares_by_fold() {
    let pool = create_test_pool();
    let tod = pool.create_user("tod", "Tod").unwrap();
    let bob = pool.create_user("bob", "Bob").unwrap();
    let rename = |user_id: &str, username: &str| {
        linkkeys::services::applications::rename_user(
            &pool,
            RenameUserRequest {
                user_id: user_id.into(),
                username: username.into(),
            },
        )
    };
    // A change of case only is a rename of the same account.
    assert_eq!(rename(&tod.id, "Tod").unwrap().user.username, "Tod");
    assert_eq!(pool.find_user_by_username("tod").unwrap().id, tod.id);
    let err = rename(&bob.id, "TOD").unwrap_err();
    assert_eq!(err.code, 400, "{}", err.message);
}

#[test]
fn a_new_account_cannot_take_a_name_in_another_case() {
    let pool = create_test_pool();
    pool.create_user("Tod", "Tod").unwrap();
    assert!(pool.create_user("tOD", "Other").is_err());
}

#[test]
fn a_unique_claim_value_compares_by_fold() {
    let pool = create_test_pool();
    let a = pool.create_user("first", "First").unwrap();
    let b = pool.create_user("second", "Second").unwrap();
    let mut policy = data_factory::create_claim_policy(
        &pool,
        &[
            ("claim_type".into(), "contact_name".into()),
            ("unique_value".into(), true.into()),
        ]
        .into(),
    );
    let insert = |user: &str, value: &[u8]| {
        pool.create_claim(
            &uuid::Uuid::now_v7().to_string(),
            user,
            "contact_name",
            value,
            &[],
            None,
            liblinkkeys::timestamp::now_whole_seconds(),
        )
    };
    let first = insert(&a.id, b"Alice@Example.com").unwrap();
    let err = insert(&b.id, b"alice@EXAMPLE.com").unwrap_err();
    assert!(
        err.to_string().contains("Claim value already in use"),
        "{err}"
    );
    // The signed value stays as typed.
    assert_eq!(first.claim_value, b"Alice@Example.com");
    // The same account can hold another case of its own value.
    insert(&a.id, b"ALICE@example.com").unwrap();

    // Bytes that are not text compare exactly.
    insert(&a.id, &[0xff, b'A']).unwrap();
    insert(&b.id, &[0xff, b'a']).unwrap();

    // A policy cannot turn uniqueness on over values that differ only in case.
    policy.unique_value = false;
    pool.upsert_claim_policy(policy.clone()).unwrap();
    pool.remove_claim(&first.id).unwrap();
    for claim in pool.list_active_claims(&a.id).unwrap() {
        pool.remove_claim(&claim.id).unwrap();
    }
    insert(&a.id, b"Carol").unwrap();
    insert(&b.id, b"carol").unwrap();
    policy.unique_value = true;
    assert!(pool.upsert_claim_policy(policy).is_err());
}

/// SQLite migrations up to, but not including, the comparison keys.
#[cfg(feature = "sqlite")]
fn before_comparison_keys() -> diesel::SqliteConnection {
    use diesel::prelude::*;
    use diesel_migrations::MigrationHarness;

    let mut conn = diesel::SqliteConnection::establish(":memory:").unwrap();
    diesel::sql_query("PRAGMA foreign_keys = ON")
        .execute(&mut conn)
        .unwrap();
    loop {
        let pending = conn
            .pending_migrations(linkkeys::db::sqlite_migrations())
            .unwrap();
        let Some(next) = pending.first() else {
            panic!("the comparison keys migration was not found");
        };
        if next
            .name()
            .version()
            .to_string()
            .starts_with("20261230000001")
        {
            return conn;
        }
        conn.run_next_migration(linkkeys::db::sqlite_migrations())
            .unwrap();
    }
}

#[cfg(feature = "sqlite")]
fn insert_user(conn: &mut diesel::SqliteConnection, id: &str, name: &str) {
    use diesel::prelude::*;
    diesel::sql_query(format!(
        "INSERT INTO users (id, username, display_name) VALUES ('{id}', '{name}', '{name}')"
    ))
    .execute(conn)
    .unwrap();
}

/// The upgrade fills the keys of the rows that exist.
#[cfg(feature = "sqlite")]
#[test]
fn the_upgrade_fills_the_keys_of_existing_rows() {
    use diesel::prelude::*;
    use linkkeys::schema::sqlite::{claims, users, verified_contact_methods};

    let mut conn = before_comparison_keys();
    insert_user(&mut conn, "u-tod", "Tod");
    diesel::sql_query(
        "INSERT INTO claims (id, user_id, claim_type, claim_value, attested_at) \
         VALUES ('c-1', 'u-tod', 'email', CAST('Tod@Example.COM' AS BLOB), '2026-12-01T00:00:00Z')",
    )
    .execute(&mut conn)
    .unwrap();
    diesel::sql_query(
        "INSERT INTO verified_contact_methods (id, user_id, channel, destination, purposes) \
         VALUES ('v-1', 'u-tod', 'email', 'stra\u{df}e@example.com', 'reset_password')",
    )
    .execute(&mut conn)
    .unwrap();

    linkkeys::db::migrate_sqlite(&mut conn).unwrap();

    let key: Option<String> = users::table
        .find("u-tod")
        .select(users::username_key)
        .first(&mut conn)
        .unwrap();
    assert_eq!(key.as_deref(), Some("tod"));
    let (value, key): (Vec<u8>, Option<Vec<u8>>) = claims::table
        .find("c-1")
        .select((claims::claim_value, claims::unique_key))
        .first(&mut conn)
        .unwrap();
    assert_eq!(value, b"Tod@Example.COM", "the value stays as typed");
    assert_eq!(key.as_deref(), Some(&b"tod@example.com"[..]));
    let destination: String = verified_contact_methods::table
        .find("v-1")
        .select(verified_contact_methods::destination)
        .first(&mut conn)
        .unwrap();
    assert_eq!(destination, "strasse@example.com");

    // A second pass changes nothing.
    assert_eq!(linkkeys::db::migrate_sqlite(&mut conn).unwrap(), 0);
}

/// Two accounts whose usernames differ only in case stop the upgrade, and the
/// error names an account.
#[cfg(feature = "sqlite")]
#[test]
fn usernames_that_differ_only_in_case_stop_the_upgrade() {
    let mut conn = before_comparison_keys();
    insert_user(&mut conn, "u-upper", "Tod");
    insert_user(&mut conn, "u-lower", "tod");
    let err = linkkeys::db::migrate_sqlite(&mut conn).unwrap_err();
    assert!(err.contains("account u-"), "{err}");
}
