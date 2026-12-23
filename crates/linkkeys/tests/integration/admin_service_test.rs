use crate::common;

use common::data_factory::{
    create_auth_credential, create_domain_key, create_relation, create_user, DataMap,
};
use diesel::prelude::*;
use liblinkkeys::generated::types::*;
use liblinkkeys::timestamp::Rfc3339 as _;
use linkkeys::services::{admin, auth};
use serde_json::Value;

fn seed_claim_policies(pool: &linkkeys::db::DbPool) {
    pool.seed_default_policies()
        .expect("seed default claim policies");
}

// -- User Management via Service Layer --

#[test]
fn test_service_list_users() {
    let pool = common::create_test_pool();
    create_user(
        &pool,
        &DataMap::from([("username".into(), Value::String("svc-list-user".into()))]),
    );

    let req = ListUsersRequest {
        offset: None,
        limit: None,
        include_purged: None,
    };
    let resp = admin::list_users(&pool, req).unwrap();
    assert!(resp.users.iter().any(|u| u.username == "svc-list-user"));
}

#[test]
fn test_service_list_users_excludes_purged_by_default() {
    let pool = common::create_test_pool();
    let keep = create_user(
        &pool,
        &DataMap::from([("username".into(), Value::String("svc-keep".into()))]),
    );
    let purge_me = create_user(
        &pool,
        &DataMap::from([("username".into(), Value::String("svc-purge-me".into()))]),
    );
    admin::purge_user(
        &pool,
        PurgeUserRequest {
            user_id: purge_me.id.clone(),
            reason: Some("test cleanup".to_string()),
        },
    )
    .unwrap();

    let req = ListUsersRequest {
        offset: None,
        limit: None,
        include_purged: None,
    };
    let resp = admin::list_users(&pool, req).unwrap();
    assert!(resp.users.iter().any(|u| u.id == keep.id));
    assert!(
        !resp.users.iter().any(|u| u.id == purge_me.id),
        "a purged user must not appear by default"
    );

    let req = ListUsersRequest {
        offset: None,
        limit: None,
        include_purged: Some(true),
    };
    let resp = admin::list_users(&pool, req).unwrap();
    let purged_row = resp
        .users
        .iter()
        .find(|u| u.id == purge_me.id)
        .expect("include_purged=true must return the purged user");
    assert!(purged_row.purged_at.is_some());
    assert_eq!(purged_row.purge_reason.as_deref(), Some("test cleanup"));
}

#[test]
fn test_service_list_users_offset_and_limit() {
    let pool = common::create_test_pool();
    for i in 0..5 {
        create_user(
            &pool,
            &DataMap::from([("username".into(), Value::String(format!("svc-page-{i}")))]),
        );
    }

    let req = ListUsersRequest {
        offset: None,
        limit: Some(2),
        include_purged: Some(true),
    };
    let first_page = admin::list_users(&pool, req).unwrap();
    assert_eq!(first_page.users.len(), 2);

    let req = ListUsersRequest {
        offset: Some(2),
        limit: Some(2),
        include_purged: Some(true),
    };
    let second_page = admin::list_users(&pool, req).unwrap();
    assert_eq!(second_page.users.len(), 2);
    assert_ne!(first_page.users[0].id, second_page.users[0].id);
}

#[test]
fn test_service_get_user() {
    let pool = common::create_test_pool();
    let user = create_user(&pool, &DataMap::new());

    let req = GetUserRequest {
        user_id: user.id.clone(),
    };
    let resp = admin::get_user(&pool, req).unwrap();
    assert_eq!(resp.user.id, user.id);
    assert_eq!(resp.user.username, user.username);
    assert!(resp.user.is_active);
}

#[test]
fn test_user_authentication_activity_survives_session_removal() {
    let pool = common::create_test_pool();
    let user = create_user(&pool, &DataMap::new());
    let empty = admin::get_user_authentication_activity(
        &pool,
        GetUserAuthenticationActivityRequest {
            user_id: user.id.clone(),
        },
    )
    .unwrap()
    .activity;
    assert_eq!(empty.user_id, user.id);
    assert_eq!(empty.last_authenticated_at, None);
    assert_eq!(empty.last_seen_at, None);
    assert_eq!(empty.successful_authentication_count, 0);
    assert_eq!(empty.active_browser_session_count, 0);

    let (_, first) = linkkeys::services::browser_session::create(
        &pool,
        &user.id,
        &auth::AuthenticationEvidence::single("password"),
    )
    .unwrap();
    let (_, _second) = linkkeys::services::browser_session::create(
        &pool,
        &user.id,
        &auth::AuthenticationEvidence::single("password"),
    )
    .unwrap();
    pool.revoke_browser_session(&first.token_digest).unwrap();

    let current = admin::get_user_authentication_activity(
        &pool,
        GetUserAuthenticationActivityRequest {
            user_id: user.id.clone(),
        },
    )
    .unwrap()
    .activity;
    assert!(current.last_authenticated_at.is_some());
    assert!(current.last_seen_at.is_some());
    assert_eq!(current.successful_authentication_count, 2);
    assert_eq!(current.active_browser_session_count, 1);

    let earlier = liblinkkeys::timestamp::now_whole_milliseconds() - time::Duration::days(1);
    pool.record_user_authentication(&user.id, earlier, &[auth::METHOD_TYPE_DEVICE])
        .unwrap();
    let after_earlier_record = pool
        .find_user_authentication_activity(&user.id)
        .unwrap()
        .unwrap();
    assert_eq!(
        Some(after_earlier_record.last_authenticated_at),
        current.last_authenticated_at
    );
    assert_eq!(
        Some(after_earlier_record.last_seen_at),
        current.last_seen_at
    );
    assert_eq!(after_earlier_record.successful_authentication_count, 3);
    // An older authentication does not replace the methods of the newest one.
    assert_eq!(
        after_earlier_record.last_authentication_methods,
        vec![auth::METHOD_TYPE_PASSWORD.to_string()]
    );

    match &pool {
        #[cfg(feature = "postgres")]
        linkkeys::db::DbPool::Postgres(inner) => {
            let mut conn = inner.get().unwrap();
            let user_id: uuid::Uuid = user.id.parse().unwrap();
            diesel::delete(
                linkkeys::schema::pg::user_authentication_activity::table.filter(
                    linkkeys::schema::pg::user_authentication_activity::user_id.eq(user_id),
                ),
            )
            .execute(&mut conn)
            .unwrap();
        }
        #[cfg(feature = "sqlite")]
        linkkeys::db::DbPool::Sqlite(inner) => {
            let mut conn = inner.get().unwrap();
            diesel::delete(
                linkkeys::schema::sqlite::user_authentication_activity::table.filter(
                    linkkeys::schema::sqlite::user_authentication_activity::user_id.eq(&user.id),
                ),
            )
            .execute(&mut conn)
            .unwrap();
        }
    }
    assert_eq!(pool.backfill_user_authentication_activity().unwrap(), 1);
    let backfilled = admin::get_user_authentication_activity(
        &pool,
        GetUserAuthenticationActivityRequest {
            user_id: user.id.clone(),
        },
    )
    .unwrap()
    .activity;
    assert_eq!(backfilled.successful_authentication_count, 2);
    assert_eq!(backfilled.active_browser_session_count, 1);

    match &pool {
        #[cfg(feature = "postgres")]
        linkkeys::db::DbPool::Postgres(inner) => {
            let mut conn = inner.get().unwrap();
            let user_id: uuid::Uuid = user.id.parse().unwrap();
            diesel::delete(
                linkkeys::schema::pg::browser_sessions::table
                    .filter(linkkeys::schema::pg::browser_sessions::user_id.eq(user_id)),
            )
            .execute(&mut conn)
            .unwrap();
        }
        #[cfg(feature = "sqlite")]
        linkkeys::db::DbPool::Sqlite(inner) => {
            let mut conn = inner.get().unwrap();
            diesel::delete(
                linkkeys::schema::sqlite::browser_sessions::table
                    .filter(linkkeys::schema::sqlite::browser_sessions::user_id.eq(&user.id)),
            )
            .execute(&mut conn)
            .unwrap();
        }
    }

    let retained = admin::get_user_authentication_activity(
        &pool,
        GetUserAuthenticationActivityRequest {
            user_id: user.id.clone(),
        },
    )
    .unwrap()
    .activity;
    assert_eq!(
        retained.last_authenticated_at,
        backfilled.last_authenticated_at
    );
    assert_eq!(retained.last_seen_at, backfilled.last_seen_at);
    assert_eq!(retained.successful_authentication_count, 2);
    assert_eq!(retained.active_browser_session_count, 0);
}

#[test]
fn test_rpc_user_authentication_activity_requires_manage_users() {
    let pool = common::create_test_pool();
    std::env::set_var("DOMAIN_NAME", "test.com");
    let caller = create_user(&pool, &DataMap::new());
    let target = create_user(&pool, &DataMap::new());
    let (api_key, hash) = auth::generate_api_key(&caller.id);
    create_auth_credential(&pool, &caller.id, auth::CREDENTIAL_TYPE_API_KEY, &hash);
    linkkeys::services::browser_session::create(
        &pool,
        &target.id,
        &auth::AuthenticationEvidence::single("password"),
    )
    .unwrap();
    let payload = liblinkkeys::generated::encode_get_user_authentication_activity_request(
        &GetUserAuthenticationActivityRequest {
            user_id: target.id.clone(),
        },
    )
    .unwrap();

    let (status, _) = linkkeys::tcp::dispatch_for_test_authed(
        "Admin",
        "get-user-authentication-activity",
        payload.clone(),
        Some(&api_key),
        &pool,
        None,
    );
    assert_ne!(status, 0);

    create_relation(
        &pool,
        "user",
        &caller.id,
        "manage_users",
        "domain",
        "test.com",
    );
    let (status, body) = linkkeys::tcp::dispatch_for_test_authed(
        "Admin",
        "get-user-authentication-activity",
        payload,
        Some(&api_key),
        &pool,
        None,
    );
    assert_eq!(status, 0);
    let response =
        liblinkkeys::generated::decode_get_user_authentication_activity_response(&body).unwrap();
    assert_eq!(response.activity.user_id, target.id);
    assert_eq!(response.activity.successful_authentication_count, 1);
    assert_eq!(response.activity.active_browser_session_count, 1);
}

#[test]
fn test_admin_authenticate_records_only_successful_authentication() {
    let pool = common::create_test_pool();
    let username = format!("admin-auth-{}", uuid::Uuid::now_v7());
    let user = create_user(
        &pool,
        &DataMap::from([("username".into(), Value::String(username.clone()))]),
    );
    let password = "correct-admin-auth-password";
    let hash = linkkeys::services::password::hash_for_storage(password).unwrap();
    create_auth_credential(&pool, &user.id, auth::CREDENTIAL_TYPE_PASSWORD, &hash);

    assert!(admin::authenticate(
        &pool,
        AuthenticateRequest {
            username: username.clone(),
            password: "wrong-password".to_string(),
        },
    )
    .is_err());
    let before = admin::get_user_authentication_activity(
        &pool,
        GetUserAuthenticationActivityRequest {
            user_id: user.id.clone(),
        },
    )
    .unwrap()
    .activity;
    assert_eq!(before.successful_authentication_count, 0);

    admin::authenticate(
        &pool,
        AuthenticateRequest {
            username,
            password: password.to_string(),
        },
    )
    .unwrap();
    let after = admin::get_user_authentication_activity(
        &pool,
        GetUserAuthenticationActivityRequest { user_id: user.id },
    )
    .unwrap()
    .activity;
    assert!(after.last_authenticated_at.is_some());
    assert_eq!(after.successful_authentication_count, 1);
    assert_eq!(after.active_browser_session_count, 0);
}

#[test]
fn test_service_display_name_is_cleaned_and_limited() {
    let pool = common::create_test_pool();
    std::env::set_var("DOMAIN_KEY_PASSPHRASE", "test-passphrase");
    create_domain_key(&pool);

    let created = admin::create_user(
        &pool,
        CreateUserRequest {
            username: "svc-display-clean".to_string(),
            display_name: " Home\u{202E}Grafana\u{0007} ".to_string(),
            password: None,
            application_id: None,
        },
    )
    .unwrap();
    assert_eq!(created.user.display_name, "HomeGrafana");

    let too_long = "x".repeat(liblinkkeys::display_text::DEFAULT_MAX_DISPLAY_NAME_CHARS + 1);
    let refused = admin::create_user(
        &pool,
        CreateUserRequest {
            username: "svc-display-long".to_string(),
            display_name: too_long.clone(),
            password: None,
            application_id: None,
        },
    )
    .unwrap_err();
    assert_eq!(refused.code, 400);

    let refused = admin::update_user(
        &pool,
        UpdateUserRequest {
            user_id: created.user.id.clone(),
            display_name: Some(too_long),
        },
    )
    .unwrap_err();
    assert_eq!(refused.code, 400);

    let updated = admin::update_user(
        &pool,
        UpdateUserRequest {
            user_id: created.user.id,
            display_name: Some("Grafana\u{2066} (home)".to_string()),
        },
    )
    .unwrap();
    assert_eq!(updated.user.display_name, "Grafana (home)");
}

#[test]
fn test_service_create_user_with_password() {
    let pool = common::create_test_pool();
    std::env::set_var("DOMAIN_KEY_PASSPHRASE", "test-passphrase");
    create_domain_key(&pool);

    let req = CreateUserRequest {
        username: "svc-created".to_string(),
        display_name: "Service Created".to_string(),
        password: Some("password123".to_string()),
        application_id: None,
    };
    let resp = admin::create_user(&pool, req).unwrap();
    assert_eq!(resp.user.username, "svc-created");
    assert!(resp.api_key.is_none());
    assert!(resp.user.is_active);

    // Verify password credential was stored as Argon2id
    let creds = pool
        .find_credentials_for_user(&resp.user.id, auth::CREDENTIAL_TYPE_PASSWORD)
        .unwrap();
    assert_eq!(creds.len(), 1);
    assert!(creds[0].credential_hash.starts_with("$argon2"));
    assert!(liblinkkeys::crypto::verify_password(
        "password123",
        &creds[0].credential_hash
    ));
}

#[test]
fn test_service_create_user_with_api_key() {
    let pool = common::create_test_pool();
    std::env::set_var("DOMAIN_KEY_PASSPHRASE", "test-passphrase");
    create_domain_key(&pool);

    let req = CreateUserRequest {
        username: "svc-apikey".to_string(),
        display_name: "API Key User".to_string(),
        password: None,
        application_id: None,
    };
    let resp = admin::create_user(&pool, req).unwrap();
    assert!(
        resp.api_key.is_some(),
        "Should return an API key when no password provided"
    );
    let api_key = resp.api_key.unwrap();
    assert!(
        api_key.contains('.'),
        "API key should have prefix.secret format"
    );
}

#[test]
fn test_service_update_user() {
    let pool = common::create_test_pool();
    let user = create_user(&pool, &DataMap::new());

    let req = UpdateUserRequest {
        user_id: user.id.clone(),
        display_name: Some("Updated Name".to_string()),
    };
    let resp = admin::update_user(&pool, req).unwrap();
    assert_eq!(resp.user.display_name, "Updated Name");
}

#[test]
fn test_service_deactivate_user() {
    let pool = common::create_test_pool();
    let user = create_user(&pool, &DataMap::new());
    let hash = bcrypt::hash("password", 4).unwrap();
    create_auth_credential(&pool, &user.id, auth::CREDENTIAL_TYPE_PASSWORD, &hash);

    let req = DeactivateUserRequest {
        user_id: user.id.clone(),
    };
    let resp = admin::deactivate_user(&pool, req).unwrap();
    assert!(!resp.user.is_active);

    // Service should have revoked credentials too
    let creds = pool
        .find_credentials_for_user(&user.id, auth::CREDENTIAL_TYPE_PASSWORD)
        .unwrap();
    assert!(
        creds.is_empty(),
        "Credentials should be revoked after deactivation"
    );
}

#[test]
fn test_service_activate_user() {
    let pool = common::create_test_pool();
    let user = create_user(&pool, &DataMap::new());
    pool.deactivate_user(&user.id).unwrap();

    let resp = admin::activate_user(&pool, &user.id).unwrap();
    assert!(resp.is_active);
}

// -- Password Management via Service Layer --

#[test]
fn test_service_reset_password() {
    let pool = common::create_test_pool();
    let user = create_user(&pool, &DataMap::new());
    let old_hash = bcrypt::hash("old-password", 4).unwrap();
    create_auth_credential(&pool, &user.id, auth::CREDENTIAL_TYPE_PASSWORD, &old_hash);

    let req = ResetPasswordRequest {
        user_id: user.id.clone(),
        new_password: "new-password-123".to_string(),
    };
    let resp = admin::reset_password(&pool, req).unwrap();
    assert!(resp.success);

    // Verify the reset credential is Argon2id: old password no longer works,
    // new password does.
    let creds = pool
        .find_credentials_for_user(&user.id, auth::CREDENTIAL_TYPE_PASSWORD)
        .unwrap();
    assert_eq!(creds.len(), 1);
    assert!(creds[0].credential_hash.starts_with("$argon2"));
    assert!(!liblinkkeys::crypto::verify_password(
        "old-password",
        &creds[0].credential_hash
    ));
    assert!(liblinkkeys::crypto::verify_password(
        "new-password-123",
        &creds[0].credential_hash
    ));
}

#[test]
fn test_service_reset_password_rejects_short() {
    let pool = common::create_test_pool();
    let user = create_user(&pool, &DataMap::new());

    let req = ResetPasswordRequest {
        user_id: user.id.clone(),
        new_password: "short".to_string(),
    };
    let result = admin::reset_password(&pool, req);
    assert!(result.is_err(), "Short password should be rejected");
}

// -- Credential Management via Service Layer --

#[test]
fn test_service_remove_credential() {
    let pool = common::create_test_pool();
    let user = create_user(&pool, &DataMap::new());
    let hash = bcrypt::hash("pw", 4).unwrap();
    let cred = create_auth_credential(&pool, &user.id, auth::CREDENTIAL_TYPE_PASSWORD, &hash);

    let req = RemoveCredentialRequest {
        credential_id: cred.id.clone(),
    };
    let resp = admin::remove_credential(&pool, req).unwrap();
    assert!(resp.success);

    let remaining = pool
        .find_credentials_for_user(&user.id, auth::CREDENTIAL_TYPE_PASSWORD)
        .unwrap();
    assert!(remaining.is_empty());
}

#[test]
fn test_service_remove_credential_not_found() {
    let pool = common::create_test_pool();

    let req = RemoveCredentialRequest {
        credential_id: "nonexistent-id".to_string(),
    };
    let result = admin::remove_credential(&pool, req);
    assert!(result.is_err(), "Should fail for nonexistent credential");
}

// -- Claim Management via Service Layer --

#[test]
fn test_service_set_claim() {
    let pool = common::create_test_pool();
    std::env::set_var("DOMAIN_KEY_PASSPHRASE", "test-passphrase");
    let user = create_user(&pool, &DataMap::new());
    create_domain_key(&pool);

    let req = SetClaimRequest {
        user_id: user.id.clone(),
        claim_type: "email".to_string(),
        claim_value: "alice@example.com".to_string(),
        expires_at: None,
    };
    let resp = admin::set_claim(&pool, req).unwrap();
    assert_eq!(resp.claim.claim_type, "email");
    assert_eq!(resp.claim.user_id, user.id);
}

#[test]
fn test_service_set_claim_replaces_active_value() {
    let pool = common::create_test_pool();
    std::env::set_var("DOMAIN_KEY_PASSPHRASE", "test-passphrase");
    std::env::set_var("DOMAIN_NAME", "test.com");
    let user = create_user(&pool, &DataMap::new());
    create_domain_key(&pool);
    seed_claim_policies(&pool);

    for value in ["first@example.com", "second@example.com"] {
        admin::set_claim(
            &pool,
            SetClaimRequest {
                user_id: user.id.clone(),
                claim_type: "email".to_string(),
                claim_value: value.to_string(),
                expires_at: None,
            },
        )
        .unwrap();
    }

    let active: Vec<_> = pool
        .list_active_claims(&user.id)
        .unwrap()
        .into_iter()
        .filter(|c| c.claim_type == "email")
        .collect();
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].claim_value, b"second@example.com");
}

#[test]
fn test_claim_signature_roundtrips_through_storage() {
    // db-02 invariant: the claim's signed payload includes expires_at, so the
    // value must round-trip byte-identically from sign -> store -> read ->
    // verify on BOTH backends (Postgres timestamptz vs SQLite text). The
    // whole-second normalization in set_claim is what makes this hold; this
    // test locks it end-to-end (verify_claim has no other server call site).
    let pool = common::create_test_pool();
    std::env::set_var("DOMAIN_KEY_PASSPHRASE", "test-passphrase");
    std::env::set_var("DOMAIN_NAME", "test.com");
    let user = create_user(&pool, &DataMap::new());
    create_domain_key(&pool);

    // Sub-second precision deliberately exercises the normalization path.
    let req = SetClaimRequest {
        user_id: user.id.clone(),
        claim_type: "over-21".to_string(),
        claim_value: "true".to_string(),
        expires_at: Some(
            liblinkkeys::timestamp::parse_rfc3339("2099-01-02T03:04:05.123456789Z").unwrap(),
        ),
    };
    let resp = admin::set_claim(&pool, req).unwrap();
    // set_claim signs with all active domain keys; assert the quorum is recorded.
    assert!(
        !resp.claim.signatures.is_empty(),
        "claim must carry at least one signature"
    );

    // Re-read the STORED claim (exercises the store->read path) and verify its
    // signature against the domain's published public keys, grouped by domain.
    let stored = pool.find_claim_by_id(&resp.claim.claim_id).unwrap();
    let claim: liblinkkeys::generated::types::Claim = (&stored).into();

    let domain_keys = pool.list_active_domain_keys().unwrap();
    let domain = linkkeys::conversions::get_domain_name();
    let key_sets = vec![liblinkkeys::claims::DomainKeySet {
        domain: domain.clone(),
        keys: domain_keys.iter().map(Into::into).collect(),
    }];

    liblinkkeys::claims::verify_claim(&claim, &domain, &key_sets)
        .expect("stored claim signature must verify after store+read round-trip");
}

#[test]
fn test_resign_backfill_query_methods() {
    // Exercises the pre-alpha re-sign backfill primitives: a fully-signed claim
    // is not "missing signatures"; stripping its signatures makes it appear;
    // re-attaching signatures clears it again.
    let pool = common::create_test_pool();
    std::env::set_var("DOMAIN_KEY_PASSPHRASE", "test-passphrase");
    std::env::set_var("DOMAIN_NAME", "test.com");
    let user = create_user(&pool, &DataMap::new());
    create_domain_key(&pool);

    let req = SetClaimRequest {
        user_id: user.id.clone(),
        claim_type: "email".to_string(),
        claim_value: "a@b.com".to_string(),
        expires_at: None,
    };
    let claim_id = admin::set_claim(&pool, req).unwrap().claim.claim_id;

    // Freshly-created claims carry signatures, so none are missing.
    assert!(pool
        .list_claims_missing_signatures()
        .unwrap()
        .iter()
        .all(|c| c.id != claim_id));

    // Strip signatures -> the claim now needs re-signing.
    pool.replace_claim_signatures(&claim_id, &[]).unwrap();
    let missing = pool.list_claims_missing_signatures().unwrap();
    assert!(missing.iter().any(|c| c.id == claim_id));
    assert!(
        missing
            .iter()
            .find(|c| c.id == claim_id)
            .unwrap()
            .signatures
            .is_empty(),
        "claims missing signatures are returned with an empty signature set"
    );

    // Re-attach a signature -> the claim is no longer missing.
    let resigned = ClaimSignature {
        domain: "test.com".to_string(),
        signed_by_key_id: pool.list_active_domain_keys().unwrap()[0].id.clone(),
        signature: vec![1, 2, 3],
    };
    pool.replace_claim_signatures(&claim_id, std::slice::from_ref(&resigned))
        .unwrap();
    assert!(pool
        .list_claims_missing_signatures()
        .unwrap()
        .iter()
        .all(|c| c.id != claim_id));

    // And the re-attached signature is what's read back.
    let stored = pool.find_claim_by_id(&claim_id).unwrap();
    assert_eq!(stored.signatures.len(), 1);
    assert_eq!(stored.signatures[0].domain, "test.com");
}

#[test]
fn test_service_remove_claim() {
    let pool = common::create_test_pool();
    std::env::set_var("DOMAIN_KEY_PASSPHRASE", "test-passphrase");
    let user = create_user(&pool, &DataMap::new());
    let dk = create_domain_key(&pool);

    // Create a claim through the DB to get a claim_id
    let sk_bytes =
        liblinkkeys::crypto::decrypt_private_key(&dk.private_key_encrypted, b"test-passphrase")
            .unwrap();
    let algorithm = linkkeys::conversions::stored_signing_algorithm(&dk.algorithm).unwrap();
    let claim_id = uuid::Uuid::now_v7().to_string();
    let signed = liblinkkeys::claims::sign_claim(
        &liblinkkeys::claims::ClaimSpec {
            claim_id: &claim_id,
            claim_type: "role",
            claim_value: b"admin",
            user_id: &user.id,
            subject_domain: "test.com",
            expires_at: None,
            attested_at: liblinkkeys::timestamp::parse_rfc3339("2026-07-01T00:00:00+00:00")
                .unwrap(),
        },
        &[liblinkkeys::claims::ClaimSigner {
            domain: "test.com",
            key_id: &dk.id,
            algorithm,
            private_key_bytes: &sk_bytes,
        }],
    )
    .unwrap();
    let stored = pool
        .create_claim(
            &claim_id,
            &user.id,
            "role",
            b"admin",
            &signed.signatures,
            None,
            liblinkkeys::timestamp::parse_rfc3339("2026-07-01T00:00:00+00:00").unwrap(),
        )
        .unwrap();

    let req = RemoveClaimRequest {
        claim_id: stored.id.clone(),
    };
    let resp = admin::remove_claim(&pool, req).unwrap();
    assert!(resp.success);

    let active = pool.list_active_claims(&user.id).unwrap();
    assert!(active.is_empty());
}

#[test]
fn test_service_list_user_claims_returns_active_types_only() {
    let pool = common::create_test_pool();
    std::env::set_var("DOMAIN_KEY_PASSPHRASE", "test-passphrase");
    std::env::set_var("DOMAIN_NAME", "test.com");
    let user = create_user(&pool, &DataMap::new());
    create_domain_key(&pool);

    admin::set_claim(
        &pool,
        SetClaimRequest {
            user_id: user.id.clone(),
            claim_type: "email".to_string(),
            claim_value: "alice@example.com".to_string(),
            expires_at: None,
        },
    )
    .unwrap();
    admin::set_claim(
        &pool,
        SetClaimRequest {
            user_id: user.id.clone(),
            claim_type: "display_name".to_string(),
            claim_value: "Alice".to_string(),
            expires_at: None,
        },
    )
    .unwrap();
    admin::set_claim(
        &pool,
        SetClaimRequest {
            user_id: user.id.clone(),
            claim_type: "expired_claim".to_string(),
            claim_value: "old".to_string(),
            expires_at: Some(
                liblinkkeys::timestamp::parse_rfc3339("2000-01-01T00:00:00Z").unwrap(),
            ),
        },
    )
    .unwrap();

    let resp = admin::list_user_claims(
        &pool,
        ListUserClaimsRequest {
            user_id: user.id.clone(),
        },
    )
    .unwrap();
    assert_eq!(
        resp.claim_types,
        vec!["display_name".to_string(), "email".to_string()]
    );
}

#[test]
fn test_rpc_list_user_claims_requires_manage_claims() {
    let pool = common::create_test_pool();
    std::env::set_var("DOMAIN_KEY_PASSPHRASE", "test-passphrase");
    std::env::set_var("DOMAIN_NAME", "test.com");
    create_domain_key(&pool);

    let service = create_user(&pool, &DataMap::new());
    let target = create_user(&pool, &DataMap::new());
    let (api_key, hash) = auth::generate_api_key(&service.id);
    create_auth_credential(&pool, &service.id, auth::CREDENTIAL_TYPE_API_KEY, &hash);

    admin::set_claim(
        &pool,
        SetClaimRequest {
            user_id: target.id.clone(),
            claim_type: "handle".to_string(),
            claim_value: "alice".to_string(),
            expires_at: None,
        },
    )
    .unwrap();
    let payload = liblinkkeys::generated::encode_list_user_claims_request(&ListUserClaimsRequest {
        user_id: target.id.clone(),
    })
    .unwrap();

    let (status, _) = linkkeys::tcp::dispatch_for_test_authed(
        "Admin",
        "list-user-claims",
        payload.clone(),
        Some(&api_key),
        &pool,
        None,
    );
    assert_ne!(status, 0, "list-user-claims must require manage_claims");

    create_relation(
        &pool,
        "user",
        &service.id,
        "manage_claims",
        "domain",
        "test.com",
    );
    let (status, body) = linkkeys::tcp::dispatch_for_test_authed(
        "Admin",
        "list-user-claims",
        payload,
        Some(&api_key),
        &pool,
        None,
    );
    assert_eq!(status, 0);
    let resp = liblinkkeys::generated::decode_list_user_claims_response(&body).unwrap();
    assert_eq!(resp.claim_types, vec!["handle".to_string()]);
}

#[test]
fn test_service_get_user_claims_returns_values_and_signatures() {
    let pool = common::create_test_pool();
    std::env::set_var("DOMAIN_KEY_PASSPHRASE", "test-passphrase");
    std::env::set_var("DOMAIN_NAME", "test.com");
    create_domain_key(&pool);
    let user = create_user(&pool, &DataMap::new());

    admin::set_claim(
        &pool,
        SetClaimRequest {
            user_id: user.id.clone(),
            claim_type: "email".to_string(),
            claim_value: "alice@example.com".to_string(),
            expires_at: None,
        },
    )
    .unwrap();

    let resp = admin::get_user_claims(
        &pool,
        AdminUserClaimsRequest {
            user_id: user.id.clone(),
        },
    )
    .unwrap();

    assert_eq!(resp.claims.len(), 1);
    let claim = &resp.claims[0];
    assert_eq!(claim.claim_type, "email");
    assert_eq!(claim.claim_value, b"alice@example.com");
    assert!(
        !claim.signatures.is_empty(),
        "set-claim signs with every active domain key"
    );
}

#[test]
fn test_service_get_user_claims_unknown_user_is_404() {
    let pool = common::create_test_pool();
    let err = admin::get_user_claims(
        &pool,
        AdminUserClaimsRequest {
            user_id: "does-not-exist".to_string(),
        },
    )
    .unwrap_err();
    assert_eq!(err.code, 404);
}

#[test]
fn test_rpc_get_user_claims_requires_manage_claims() {
    let pool = common::create_test_pool();
    std::env::set_var("DOMAIN_KEY_PASSPHRASE", "test-passphrase");
    std::env::set_var("DOMAIN_NAME", "test.com");
    create_domain_key(&pool);

    let service = create_user(&pool, &DataMap::new());
    let target = create_user(&pool, &DataMap::new());
    let (api_key, hash) = auth::generate_api_key(&service.id);
    create_auth_credential(&pool, &service.id, auth::CREDENTIAL_TYPE_API_KEY, &hash);

    admin::set_claim(
        &pool,
        SetClaimRequest {
            user_id: target.id.clone(),
            claim_type: "handle".to_string(),
            claim_value: "alice".to_string(),
            expires_at: None,
        },
    )
    .unwrap();
    let payload =
        liblinkkeys::generated::encode_admin_user_claims_request(&AdminUserClaimsRequest {
            user_id: target.id.clone(),
        })
        .unwrap();

    let (status, _) = linkkeys::tcp::dispatch_for_test_authed(
        "Admin",
        "get-user-claims",
        payload.clone(),
        Some(&api_key),
        &pool,
        None,
    );
    assert_ne!(status, 0, "get-user-claims must require manage_claims");

    create_relation(
        &pool,
        "user",
        &service.id,
        "manage_claims",
        "domain",
        "test.com",
    );
    let (status, body) = linkkeys::tcp::dispatch_for_test_authed(
        "Admin",
        "get-user-claims",
        payload,
        Some(&api_key),
        &pool,
        None,
    );
    assert_eq!(status, 0);
    let resp = liblinkkeys::generated::decode_admin_user_claims_response(&body).unwrap();
    assert_eq!(resp.claims.len(), 1);
    assert_eq!(resp.claims[0].claim_type, "handle");
    assert_eq!(resp.claims[0].claim_value, b"alice");
}

#[test]
fn test_service_set_user_claim_uses_user_policy() {
    let pool = common::create_test_pool();
    std::env::set_var("DOMAIN_KEY_PASSPHRASE", "test-passphrase");
    std::env::set_var("DOMAIN_NAME", "test.com");
    let user = create_user(&pool, &DataMap::new());
    create_domain_key(&pool);
    seed_claim_policies(&pool);

    let signed = admin::set_user_claim(
        &pool,
        SetUserClaimRequest {
            user_id: user.id.clone(),
            claim_type: "display_name".to_string(),
            claim_value: "Alice".to_string(),
        },
    )
    .unwrap();
    assert_eq!(signed.outcome.as_str(), "signed");
    let claim = signed.claim.expect("signed outcome returns live claim");
    assert_eq!(claim.claim_type, "display_name");
    assert_eq!(claim.user_id, user.id);
    assert_eq!(claim.claim_value, b"Alice");
    assert!(
        !claim.signatures.is_empty(),
        "self-signed policy should store domain signatures"
    );

    let verified = admin::set_user_claim(
        &pool,
        SetUserClaimRequest {
            user_id: user.id.clone(),
            claim_type: "email".to_string(),
            claim_value: "alice@example.com".to_string(),
        },
    )
    .unwrap();
    assert_eq!(verified.outcome.as_str(), "verification_required");
    assert!(verified.claim.is_none());
    assert!(
        pool.list_active_claims(&user.id)
            .unwrap()
            .iter()
            .all(|c| c.claim_type != "email"),
        "verified-lane values must not be signed/stored through this op"
    );
}

#[test]
fn test_service_set_user_claim_returns_queued_for_approval_policy() {
    let pool = common::create_test_pool();
    let user = create_user(&pool, &DataMap::new());
    seed_claim_policies(&pool);
    let mut policy = pool.find_claim_policy("display_name").unwrap().unwrap();
    policy.requires_approval = true;
    pool.upsert_claim_policy(policy).unwrap();

    let resp = admin::set_user_claim(
        &pool,
        SetUserClaimRequest {
            user_id: user.id.clone(),
            claim_type: "display_name".to_string(),
            claim_value: "Alice".to_string(),
        },
    )
    .unwrap();
    assert_eq!(resp.outcome.as_str(), "queued");
    assert!(resp.claim.is_none());
    assert!(
        pool.list_active_claims(&user.id).unwrap().is_empty(),
        "queued values are not live claims"
    );
}

#[test]
fn test_service_list_settable_policies_returns_user_fillable_rows() {
    let pool = common::create_test_pool();
    seed_claim_policies(&pool);

    let resp =
        admin::list_settable_policies(&pool, EmptyRequest {}).expect("list settable policies");
    let claim_types: Vec<_> = resp
        .policies
        .iter()
        .map(|p| p.claim_type.as_str())
        .collect();

    assert!(claim_types.contains(&"display_name"));
    assert!(claim_types.contains(&"email"));
    assert!(!claim_types.contains(&"email_verified"));
    assert!(!claim_types.contains(&"legal_name"));
    assert!(resp
        .policies
        .iter()
        .all(|p| matches!(p.set_rule.as_str(), "user_self" | "idp_on_request")));

    let email = resp
        .policies
        .iter()
        .find(|p| p.claim_type == "email")
        .unwrap();
    assert_eq!(email.datatype.as_str(), "email");
    assert_eq!(email.signing_rule.as_str(), "verified");
}

#[test]
fn test_rpc_set_user_claim_requires_manage_claims() {
    let pool = common::create_test_pool();
    std::env::set_var("DOMAIN_KEY_PASSPHRASE", "test-passphrase");
    std::env::set_var("DOMAIN_NAME", "test.com");
    create_domain_key(&pool);
    seed_claim_policies(&pool);

    let service = create_user(&pool, &DataMap::new());
    let target = create_user(&pool, &DataMap::new());
    let (api_key, hash) = auth::generate_api_key(&service.id);
    create_auth_credential(&pool, &service.id, auth::CREDENTIAL_TYPE_API_KEY, &hash);

    let payload = liblinkkeys::generated::encode_set_user_claim_request(&SetUserClaimRequest {
        user_id: target.id.clone(),
        claim_type: "display_name".to_string(),
        claim_value: "Alice".to_string(),
    })
    .unwrap();

    let (status, _) = linkkeys::tcp::dispatch_for_test_authed(
        "Admin",
        "set-user-claim",
        payload.clone(),
        Some(&api_key),
        &pool,
        None,
    );
    assert_ne!(status, 0, "set-user-claim must require manage_claims");

    create_relation(
        &pool,
        "user",
        &service.id,
        "manage_claims",
        "domain",
        "test.com",
    );
    let (status, body) = linkkeys::tcp::dispatch_for_test_authed(
        "Admin",
        "set-user-claim",
        payload,
        Some(&api_key),
        &pool,
        None,
    );
    assert_eq!(status, 0);
    let resp = liblinkkeys::generated::decode_set_user_claim_response(&body).unwrap();
    assert_eq!(resp.outcome.as_str(), "signed");
    assert!(resp.claim.is_some());
}

#[test]
fn test_rpc_list_settable_policies_requires_manage_claims() {
    let pool = common::create_test_pool();
    std::env::set_var("DOMAIN_NAME", "test.com");
    seed_claim_policies(&pool);

    let service = create_user(&pool, &DataMap::new());
    let (api_key, hash) = auth::generate_api_key(&service.id);
    create_auth_credential(&pool, &service.id, auth::CREDENTIAL_TYPE_API_KEY, &hash);
    let payload = liblinkkeys::generated::encode_empty_request(&EmptyRequest {}).unwrap();

    let (status, _) = linkkeys::tcp::dispatch_for_test_authed(
        "Admin",
        "list-settable-policies",
        payload.clone(),
        Some(&api_key),
        &pool,
        None,
    );
    assert_ne!(
        status, 0,
        "list-settable-policies must require manage_claims"
    );

    create_relation(
        &pool,
        "user",
        &service.id,
        "manage_claims",
        "domain",
        "test.com",
    );
    let (status, body) = linkkeys::tcp::dispatch_for_test_authed(
        "Admin",
        "list-settable-policies",
        payload,
        Some(&api_key),
        &pool,
        None,
    );
    assert_eq!(status, 0);
    let resp = liblinkkeys::generated::decode_list_settable_policies_response(&body).unwrap();
    assert!(resp.policies.iter().any(|p| p.claim_type == "display_name"));
}

// -- Relation Management via Service Layer --

#[test]
fn test_service_grant_relation() {
    let pool = common::create_test_pool();
    let user = create_user(&pool, &DataMap::new());

    let req = GrantRelationRequest {
        subject_type: "user".to_string(),
        subject_id: user.id.clone(),
        relation: "admin".to_string(),
        object_type: "domain".to_string(),
        object_id: "test.com".to_string(),
    };
    let resp = admin::grant_relation(&pool, req).unwrap();
    assert_eq!(resp.relation.relation, "admin");
    assert_eq!(resp.relation.subject_id, user.id);
}

#[test]
fn test_service_grant_relation_rejects_invalid_relation() {
    let pool = common::create_test_pool();
    let user = create_user(&pool, &DataMap::new());

    let req = GrantRelationRequest {
        subject_type: "user".to_string(),
        subject_id: user.id.clone(),
        relation: "superadmin".to_string(), // not in allowlist
        object_type: "domain".to_string(),
        object_id: "test.com".to_string(),
    };
    let result = admin::grant_relation(&pool, req);
    assert!(result.is_err(), "Invalid relation type should be rejected");
}

#[test]
fn test_service_remove_relation() {
    let pool = common::create_test_pool();
    let user = create_user(&pool, &DataMap::new());
    let rel = create_relation(&pool, "user", &user.id, "admin", "domain", "test.com");

    let req = RemoveRelationRequest {
        relation_id: rel.id.clone(),
    };
    let resp = admin::remove_relation(&pool, req).unwrap();
    assert!(resp.success);
}

#[test]
fn test_service_list_relations() {
    let pool = common::create_test_pool();
    let user = create_user(&pool, &DataMap::new());
    create_relation(&pool, "user", &user.id, "admin", "domain", "test.com");

    let req = ListRelationsRequest {
        subject_type: Some("user".to_string()),
        subject_id: Some(user.id.clone()),
        object_type: None,
        object_id: None,
    };
    let resp = admin::list_relations(&pool, req).unwrap();
    assert_eq!(resp.relations.len(), 1);
}

#[test]
fn test_service_check_permission() {
    let pool = common::create_test_pool();
    let user = create_user(&pool, &DataMap::new());
    create_relation(&pool, "user", &user.id, "admin", "domain", "test.com");

    let req = CheckPermissionRequest {
        user_id: user.id.clone(),
        relation: "manage_users".to_string(),
        object_type: "domain".to_string(),
        object_id: "test.com".to_string(),
    };
    let resp = admin::check_permission_handler(&pool, req).unwrap();
    assert!(resp.allowed, "Admin should imply manage_users");
}

// -- Expired Credential Filtering --

#[test]
fn test_expired_credential_filtered_by_find_for_user() {
    let pool = common::create_test_pool();
    let user = create_user(&pool, &DataMap::new());
    let hash = bcrypt::hash("pw-exp", 4).unwrap();
    let cred = create_auth_credential(&pool, &user.id, auth::CREDENTIAL_TYPE_PASSWORD, &hash);

    let past =
        (liblinkkeys::timestamp::now_whole_milliseconds() - time::Duration::hours(1)).to_rfc3339();
    pool.set_credential_expires_at(&cred.id, &past).unwrap();

    let active = pool
        .find_credentials_for_user(&user.id, auth::CREDENTIAL_TYPE_PASSWORD)
        .unwrap();
    assert!(
        active.is_empty(),
        "Expired credentials should not be returned"
    );
}

// -- Duplicate Relation Prevention --

#[test]
fn test_duplicate_active_relation_rejected() {
    let pool = common::create_test_pool();
    let user = create_user(&pool, &DataMap::new());

    pool.create_relation("user", &user.id, "admin", "domain", "dup.com")
        .unwrap();
    let result = pool.create_relation("user", &user.id, "admin", "domain", "dup.com");
    assert!(
        result.is_err(),
        "Duplicate active relation should be rejected"
    );
}

#[test]
fn test_removed_relation_allows_re_grant() {
    let pool = common::create_test_pool();
    let user = create_user(&pool, &DataMap::new());

    let rel = create_relation(&pool, "user", &user.id, "admin", "domain", "regrant.com");
    pool.remove_relation(&rel.id).unwrap();

    let new_rel = pool
        .create_relation("user", &user.id, "admin", "domain", "regrant.com")
        .unwrap();
    assert_ne!(new_rel.id, rel.id);
}

// -- SEC-01: admin recheck-pins op gating --

/// recheck-pins is admin-gated and requires the TCP carrier (outbound DNS). A
/// non-admin is forbidden; an admin gets past authz to the carrier check.
#[test]
fn recheck_pins_requires_admin_and_tcp_carrier() {
    std::env::set_var("DOMAIN_NAME", "test.com");
    let pool = common::create_test_pool();
    let domain = "test.com";
    let payload =
        liblinkkeys::generated::encode_recheck_pins_request(&RecheckPinsRequest { domain: None })
            .unwrap();

    // Non-admin (manage_users only) -> forbidden.
    let nonadmin = create_user(&pool, &DataMap::new());
    create_relation(
        &pool,
        "user",
        &nonadmin.id,
        "manage_users",
        "domain",
        domain,
    );
    let (k1, h1) = auth::generate_api_key(&nonadmin.id);
    create_auth_credential(&pool, &nonadmin.id, auth::CREDENTIAL_TYPE_API_KEY, &h1);
    let (s_forbidden, _) = linkkeys::tcp::dispatch_for_test_authed(
        "Admin",
        "recheck-pins",
        payload.clone(),
        Some(&k1),
        &pool,
        None,
    );
    assert_ne!(s_forbidden, 0, "non-admin must be rejected");

    // Admin passes authz but the test carrier provides no outbound DNS.
    let admin = create_user(&pool, &DataMap::new());
    create_relation(&pool, "user", &admin.id, "admin", "domain", domain);
    let (k2, h2) = auth::generate_api_key(&admin.id);
    create_auth_credential(&pool, &admin.id, auth::CREDENTIAL_TYPE_API_KEY, &h2);
    let (s_carrier, _) = linkkeys::tcp::dispatch_for_test_authed(
        "Admin",
        "recheck-pins",
        payload,
        Some(&k2),
        &pool,
        None,
    );
    assert_ne!(s_carrier, 0, "recheck-pins needs the TCP carrier");
    assert_ne!(
        s_forbidden, s_carrier,
        "forbidden (authz) and carrier-missing are distinct outcomes"
    );
}

// -- SEC-08: key revocation --

/// Revoking a domain key removes it from the active set and is idempotent
/// (preserving the original revocation timestamp).
#[test]
fn sec08_revoke_domain_key_removes_from_active_and_is_idempotent() {
    let pool = common::create_test_pool();
    let k = create_domain_key(&pool);
    assert!(
        pool.list_active_domain_keys()
            .unwrap()
            .iter()
            .any(|x| x.id == k.id),
        "key is active before revocation"
    );

    let revoked = pool.revoke_domain_key(&k.id).unwrap();
    assert!(revoked.revoked_at.is_some(), "revoked_at is set");
    assert!(
        !pool
            .list_active_domain_keys()
            .unwrap()
            .iter()
            .any(|x| x.id == k.id),
        "revoked key no longer appears in the active set"
    );

    // Idempotent: a second revoke keeps the original timestamp.
    let again = pool.revoke_domain_key(&k.id).unwrap();
    assert_eq!(
        again.revoked_at, revoked.revoked_at,
        "re-revoking preserves the original revocation time"
    );
}

// -- SEC-04: protected admin accounts --

/// A manage_users-only operator must not reset a protected admin account's
/// password via the TCP Admin dispatch, but a full admin may. Exercises the
/// `admin_op_protected_target` + `caller_may_manage_target` guard.
#[test]
fn sec04_manage_users_cannot_reset_admin_account_password() {
    std::env::set_var("DOMAIN_NAME", "test.com");
    std::env::set_var("DOMAIN_KEY_PASSPHRASE", "test-passphrase");
    let pool = common::create_test_pool();
    let domain = "test.com";

    // Target holds the admin relation -> protected.
    let target = create_user(&pool, &DataMap::new());
    create_relation(&pool, "user", &target.id, "admin", "domain", domain);

    // Caller has manage_users only, authenticated by API key.
    let caller = create_user(&pool, &DataMap::new());
    create_relation(&pool, "user", &caller.id, "manage_users", "domain", domain);
    let (api_key, hash) = auth::generate_api_key(&caller.id);
    create_auth_credential(&pool, &caller.id, auth::CREDENTIAL_TYPE_API_KEY, &hash);

    let payload = liblinkkeys::generated::encode_reset_password_request(&ResetPasswordRequest {
        user_id: target.id.clone(),
        new_password: "new-strong-password".to_string(),
    })
    .unwrap();

    let (status, _) = linkkeys::tcp::dispatch_for_test_authed(
        "Admin",
        "reset-password",
        payload.clone(),
        Some(&api_key),
        &pool,
        None,
    );
    assert_ne!(
        status, 0,
        "manage_users must not reset a protected admin account's password"
    );

    // Elevate the caller to admin; the same op now succeeds.
    create_relation(&pool, "user", &caller.id, "admin", "domain", domain);
    let (status2, _) = linkkeys::tcp::dispatch_for_test_authed(
        "Admin",
        "reset-password",
        payload,
        Some(&api_key),
        &pool,
        None,
    );
    assert_eq!(
        status2, 0,
        "a full admin may reset a protected admin account's password"
    );
}

/// Password reset always needs full admin authority because it can take over
/// the target account. This also avoids a race with an admin grant.
#[test]
fn sec04_manage_users_cannot_reset_ordinary_user() {
    std::env::set_var("DOMAIN_NAME", "test.com");
    std::env::set_var("DOMAIN_KEY_PASSPHRASE", "test-passphrase");
    let pool = common::create_test_pool();
    let domain = "test.com";

    let target = create_user(&pool, &DataMap::new());
    let caller = create_user(&pool, &DataMap::new());
    create_relation(&pool, "user", &caller.id, "manage_users", "domain", domain);
    let (api_key, hash) = auth::generate_api_key(&caller.id);
    create_auth_credential(&pool, &caller.id, auth::CREDENTIAL_TYPE_API_KEY, &hash);

    let payload = liblinkkeys::generated::encode_reset_password_request(&ResetPasswordRequest {
        user_id: target.id.clone(),
        new_password: "new-strong-password".to_string(),
    })
    .unwrap();
    let (status, _) = linkkeys::tcp::dispatch_for_test_authed(
        "Admin",
        "reset-password",
        payload,
        Some(&api_key),
        &pool,
        None,
    );
    assert_ne!(status, 0, "manage_users must not reset a password");
}

#[test]
fn test_authentication_activity_records_methods_and_interactive_time() {
    let pool = common::create_test_pool();
    let user = create_user(&pool, &DataMap::new());
    let activity = |pool: &linkkeys::db::DbPool| {
        admin::get_user_authentication_activity(
            pool,
            GetUserAuthenticationActivityRequest {
                user_id: user.id.clone(),
            },
        )
        .unwrap()
        .activity
    };

    let empty = activity(&pool);
    assert_eq!(empty.last_authentication_methods, None);
    assert_eq!(empty.last_interactive_authenticated_at, None);

    let signed_in = liblinkkeys::timestamp::now_whole_milliseconds() - time::Duration::hours(2);
    pool.record_user_authentication(&user.id, signed_in, &[auth::METHOD_TYPE_PASSWORD])
        .unwrap();
    let after_password = activity(&pool);
    assert_eq!(
        after_password.last_authentication_methods,
        Some(vec![AuthenticationMethod::Password])
    );
    assert_eq!(
        after_password.last_interactive_authenticated_at,
        Some(signed_in)
    );
    assert_eq!(after_password.last_authenticated_at, Some(signed_in));

    let device_at = signed_in + time::Duration::hours(1);
    pool.record_user_authentication(&user.id, device_at, &[auth::METHOD_TYPE_DEVICE])
        .unwrap();
    let after_device = activity(&pool);
    assert_eq!(
        after_device.last_authentication_methods,
        Some(vec![AuthenticationMethod::Device])
    );
    assert_eq!(after_device.last_authenticated_at, Some(device_at));
    // A device sign-in does not move the interactive time.
    assert_eq!(
        after_device.last_interactive_authenticated_at,
        Some(signed_in)
    );
    assert_eq!(after_device.successful_authentication_count, 2);

    // One authentication with more than one method keeps all of them, and a
    // label that the CSIL enum does not name is not returned.
    let both_at = device_at + time::Duration::minutes(5);
    pool.record_user_authentication(
        &user.id,
        both_at,
        &[
            auth::METHOD_TYPE_DEVICE,
            "future_method",
            auth::METHOD_TYPE_PASSWORD,
        ],
    )
    .unwrap();
    let after_both = activity(&pool);
    assert_eq!(
        after_both.last_authentication_methods,
        Some(vec![
            AuthenticationMethod::Device,
            AuthenticationMethod::Password
        ])
    );
    assert_eq!(after_both.last_interactive_authenticated_at, Some(both_at));

    // An older interactive authentication does not move the time back.
    pool.record_user_authentication(&user.id, signed_in, &[auth::METHOD_TYPE_PASSWORD])
        .unwrap();
    let after_older = activity(&pool);
    assert_eq!(after_older.last_interactive_authenticated_at, Some(both_at));
    assert_eq!(after_older.last_authenticated_at, Some(both_at));
}

#[test]
fn test_browser_session_records_its_methods_as_interactive() {
    let pool = common::create_test_pool();
    let user = create_user(&pool, &DataMap::new());
    let (_, session) = linkkeys::services::browser_session::create(
        &pool,
        &user.id,
        &auth::AuthenticationEvidence::single(auth::METHOD_TYPE_PASSWORD),
    )
    .unwrap();
    let stored = pool
        .find_user_authentication_activity(&user.id)
        .unwrap()
        .unwrap();
    assert_eq!(
        stored.last_authentication_methods,
        vec![auth::METHOD_TYPE_PASSWORD.to_string()]
    );
    assert_eq!(
        stored.last_interactive_authenticated_at,
        Some(session.authenticated_at)
    );
}
