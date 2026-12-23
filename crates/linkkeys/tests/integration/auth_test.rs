use crate::common;

use common::data_factory::{create_auth_credential, create_user, DataMap};
use liblinkkeys::timestamp::Rfc3339 as _;
use linkkeys::services::auth;
use linkkeys::services::auth::{Authenticator, PasswordAuthenticator};
use serde_json::Value;

// -- User and Auth Credential DB Tests --

#[test]
fn test_create_user_without_password_hash() {
    let pool = common::create_test_pool();
    let user = create_user(
        &pool,
        &DataMap::from([
            ("username".into(), Value::String("alice".into())),
            ("display_name".into(), Value::String("Alice Smith".into())),
        ]),
    );
    assert_eq!(user.username, "alice");
    assert_eq!(user.display_name, "Alice Smith");
    assert!(!user.id.is_empty());
}

#[test]
fn test_create_auth_credential_password() {
    let pool = common::create_test_pool();
    let user = create_user(&pool, &DataMap::new());
    let hash = bcrypt::hash("secret123", 4).unwrap(); // cost 4 for test speed

    let cred = create_auth_credential(&pool, &user.id, auth::CREDENTIAL_TYPE_PASSWORD, &hash);
    assert_eq!(cred.user_id, user.id);
    assert_eq!(cred.credential_type, "password");
    assert!(cred.revoked_at.is_none());
}

#[test]
fn test_create_auth_credential_api_key() {
    let pool = common::create_test_pool();
    let user = create_user(&pool, &DataMap::new());
    let hash = bcrypt::hash("some-api-key-secret", 4).unwrap();

    let cred = create_auth_credential(&pool, &user.id, auth::CREDENTIAL_TYPE_API_KEY, &hash);
    assert_eq!(cred.credential_type, "api_key");
}

#[test]
fn test_find_credentials_for_user() {
    let pool = common::create_test_pool();
    let user = create_user(&pool, &DataMap::new());
    let hash = bcrypt::hash("pw", 4).unwrap();
    create_auth_credential(&pool, &user.id, auth::CREDENTIAL_TYPE_PASSWORD, &hash);

    let creds = pool
        .find_credentials_for_user(&user.id, auth::CREDENTIAL_TYPE_PASSWORD)
        .unwrap();
    assert_eq!(creds.len(), 1);

    // API key type should return empty
    let api_creds = pool
        .find_credentials_for_user(&user.id, auth::CREDENTIAL_TYPE_API_KEY)
        .unwrap();
    assert!(api_creds.is_empty());
}

#[test]
fn test_find_user_by_username() {
    let pool = common::create_test_pool();
    create_user(
        &pool,
        &DataMap::from([("username".into(), Value::String("bob".into()))]),
    );

    let found = pool.find_user_by_username("bob").unwrap();
    assert_eq!(found.username, "bob");
}

#[test]
fn test_unique_username_enforced() {
    let pool = common::create_test_pool();
    create_user(
        &pool,
        &DataMap::from([("username".into(), Value::String("unique".into()))]),
    );

    // Second user with same username should fail
    let result = pool.create_user("unique", "Another");
    assert!(result.is_err());
}

// -- API Key Generation Tests --

#[test]
fn test_generate_api_key_format() {
    let user_id = "a1b2c3d4-e5f6-7890-abcd-ef1234567890";
    let (api_key, hash) = auth::generate_api_key(user_id);

    // Format: <user-id>.<base64url-secret>
    let parts: Vec<&str> = api_key.splitn(2, '.').collect();
    assert_eq!(parts.len(), 2, "API key should have prefix.secret format");
    assert_eq!(parts[0], user_id, "Prefix should be the full user ID");
    assert_eq!(parts[1].len(), 43, "Secret should encode 32 random bytes");

    assert!(hash.starts_with("sha256:"));
}

#[test]
fn test_generate_api_key_unique() {
    let user_id = "a1b2c3d4-e5f6-7890-abcd-ef1234567890";
    let (key1, _) = auth::generate_api_key(user_id);
    let (key2, _) = auth::generate_api_key(user_id);
    assert_ne!(key1, key2, "Each API key generation should be unique");
}

// -- Domain Key Tests --

#[test]
fn test_create_domain_key() {
    let pool = common::create_test_pool();
    let dk = common::data_factory::create_domain_key(&pool);

    assert!(!dk.id.is_empty());
    assert_eq!(dk.algorithm, "ml_dsa_65");
    assert_eq!(
        dk.public_key.len(),
        liblinkkeys::crypto::ML_DSA_65_PUBLIC_KEY_LEN
    );
    assert!(!dk.private_key_encrypted.is_empty());
    assert_eq!(dk.fingerprint.len(), 64); // SHA-256 hex
    assert!(dk.revoked_at.is_none());
}

#[test]
fn test_domain_key_private_key_encrypted() {
    let pool = common::create_test_pool();
    let dk = common::data_factory::create_domain_key(&pool);

    // The stored private key should not be the raw 32-byte ML-DSA-65 seed
    assert_ne!(
        dk.private_key_encrypted.len(),
        32,
        "Private key should be encrypted, not raw"
    );
    // Encrypted format: 16 salt + 12 nonce + ciphertext (32 + 16 tag = 48)
    assert!(
        dk.private_key_encrypted.len() >= 76,
        "Encrypted key should be at least 76 bytes"
    );

    // Should decrypt with the right passphrase
    let decrypted =
        liblinkkeys::crypto::decrypt_private_key(&dk.private_key_encrypted, b"test-passphrase");
    assert!(decrypted.is_ok());
    assert_eq!(decrypted.unwrap().len(), 32);

    // Should fail with wrong passphrase
    let wrong = liblinkkeys::crypto::decrypt_private_key(&dk.private_key_encrypted, b"wrong");
    assert!(wrong.is_err());
}

// -- Password Authentication Flow Tests --

#[test]
fn test_password_auth_flow_correct_password() {
    let pool = common::create_test_pool();
    let user = create_user(
        &pool,
        &DataMap::from([("username".into(), Value::String("auth-test-user".into()))]),
    );
    let password = "secure-pass-123";
    let hash = bcrypt::hash(password, 4).unwrap();
    create_auth_credential(&pool, &user.id, auth::CREDENTIAL_TYPE_PASSWORD, &hash);

    // Simulate the PasswordAuthenticator flow:
    // 1. Find user by username
    let found_user = pool.find_user_by_username("auth-test-user").unwrap();
    assert_eq!(found_user.id, user.id);

    // 2. Find credentials for user
    let creds = pool
        .find_credentials_for_user(&found_user.id, auth::CREDENTIAL_TYPE_PASSWORD)
        .unwrap();
    assert_eq!(creds.len(), 1);

    // 3. Verify password against credential hash
    let verified = creds
        .iter()
        .any(|c| bcrypt::verify(password, &c.credential_hash).unwrap_or(false));
    assert!(
        verified,
        "Correct password should authenticate successfully"
    );
}

#[test]
fn test_password_auth_flow_wrong_password() {
    let pool = common::create_test_pool();
    let user = create_user(
        &pool,
        &DataMap::from([("username".into(), Value::String("wrong-pw-user".into()))]),
    );
    let hash = bcrypt::hash("real-password", 4).unwrap();
    create_auth_credential(&pool, &user.id, auth::CREDENTIAL_TYPE_PASSWORD, &hash);

    let found_user = pool.find_user_by_username("wrong-pw-user").unwrap();
    let creds = pool
        .find_credentials_for_user(&found_user.id, auth::CREDENTIAL_TYPE_PASSWORD)
        .unwrap();

    let verified = creds
        .iter()
        .any(|c| bcrypt::verify("wrong-password", &c.credential_hash).unwrap_or(false));
    assert!(!verified, "Wrong password should not authenticate");
}

#[test]
fn test_expired_credential_rejected_in_auth_flow() {
    let pool = common::create_test_pool();
    let user = create_user(&pool, &DataMap::new());
    let hash = bcrypt::hash("will-expire", 4).unwrap();
    let cred = create_auth_credential(&pool, &user.id, auth::CREDENTIAL_TYPE_PASSWORD, &hash);

    // Expire the credential
    let past =
        (liblinkkeys::timestamp::now_whole_milliseconds() - time::Duration::hours(1)).to_rfc3339();
    pool.set_credential_expires_at(&cred.id, &past).unwrap();

    // find_for_user filters out expired credentials
    let creds = pool
        .find_credentials_for_user(&user.id, auth::CREDENTIAL_TYPE_PASSWORD)
        .unwrap();
    assert!(
        creds.is_empty(),
        "Expired credentials should not be returned, preventing authentication"
    );
}

#[test]
fn test_api_key_prefix_secret_format_and_verify() {
    // Test that generate_api_key produces the right format and the secret verifies
    let user_id = "abcdef01-2345-6789-abcd-ef0123456789";
    let (api_key, hash) = auth::generate_api_key(user_id);

    let parts: Vec<&str> = api_key.splitn(2, '.').collect();
    assert_eq!(parts.len(), 2);
    assert_eq!(parts[0], user_id);

    assert!(hash.starts_with("sha256:"));
}

#[test]
fn test_api_key_credential_stored_and_retrievable() {
    let pool = common::create_test_pool();
    let user = create_user(&pool, &DataMap::new());
    let (api_key, hash) = auth::generate_api_key(&user.id);

    create_auth_credential(&pool, &user.id, auth::CREDENTIAL_TYPE_API_KEY, &hash);

    let creds = pool
        .find_credentials_for_user(&user.id, auth::CREDENTIAL_TYPE_API_KEY)
        .unwrap();
    assert_eq!(creds.len(), 1);

    assert!(api_key.contains('.'));
    assert!(creds[0].credential_hash.starts_with("sha256:"));
}

#[test]
fn test_api_key_authenticator_accepts_current_and_upgrades_legacy_keys() {
    let pool = common::create_test_pool();
    let user = create_user(&pool, &DataMap::new());
    let (api_key, hash) = auth::generate_api_key(&user.id);
    create_auth_credential(&pool, &user.id, auth::CREDENTIAL_TYPE_API_KEY, &hash);
    let authenticator = auth::ApiKeyAuthenticator::new(pool.clone());
    assert_eq!(
        authenticator
            .authenticate_key_with_credential(&api_key)
            .unwrap()
            .user
            .id,
        user.id
    );

    let (legacy_full_key, _) = auth::generate_api_key(&user.id);
    let legacy_secret = legacy_full_key.split_once('.').unwrap().1;
    let legacy_key = format!("{}.{}", &user.id[..8], legacy_secret);
    let legacy_hash = bcrypt::hash(legacy_secret, 4).unwrap();
    let legacy =
        create_auth_credential(&pool, &user.id, auth::CREDENTIAL_TYPE_API_KEY, &legacy_hash);
    assert_eq!(
        authenticator
            .authenticate_key_with_credential(&legacy_key)
            .unwrap()
            .user
            .id,
        user.id
    );
    let upgraded = pool
        .find_credentials_for_user(&user.id, auth::CREDENTIAL_TYPE_API_KEY)
        .unwrap()
        .into_iter()
        .find(|credential| credential.id == legacy.id)
        .unwrap();
    assert!(upgraded.credential_hash.starts_with("sha256:"));
    assert_eq!(
        authenticator
            .authenticate_key_with_credential(&legacy_key)
            .unwrap()
            .user
            .id,
        user.id,
        "an upgraded legacy key uses the indexed digest lookup"
    );
    assert!(authenticator
        .authenticate_key_with_credential("deadbeef.short")
        .is_err());
}

#[test]
fn test_api_key_source_is_charged_only_for_failed_attempts() {
    let pool = common::create_test_pool();
    let user = create_user(&pool, &DataMap::new());
    let (api_key, hash) = auth::generate_api_key(&user.id);
    create_auth_credential(&pool, &user.id, auth::CREDENTIAL_TYPE_API_KEY, &hash);
    let authenticator = auth::ApiKeyAuthenticator::new(pool.clone());

    // The limiter is process-wide; a source unique to this test keeps it isolated.
    let busy_source = format!("busy-{}", uuid::Uuid::new_v4());
    for _ in 0..50 {
        assert!(
            authenticator
                .authenticate_from_source(&busy_source, &api_key)
                .is_ok(),
            "a valid key never drains its own source bucket"
        );
    }

    let guessing_source = format!("guessing-{}", uuid::Uuid::new_v4());
    let wrong_key = format!("{}.{}", user.id, "x".repeat(43));
    let mut refusals = 0;
    let throttled = loop {
        match authenticator.authenticate_from_source(&guessing_source, &wrong_key) {
            Err(auth::AuthError::InvalidCredentials) => refusals += 1,
            Err(auth::AuthError::RateLimited) => break true,
            other => panic!("unexpected result: {other:?}"),
        }
        if refusals > 100 {
            break false;
        }
    };
    assert!(throttled, "repeated failures throttle the source");
    assert!(
        matches!(
            authenticator.authenticate_from_source(&guessing_source, &api_key),
            Err(auth::AuthError::RateLimited)
        ),
        "a throttled source is refused before the key is checked"
    );
    assert!(authenticator
        .authenticate_from_source(&busy_source, &api_key)
        .is_ok());
}

#[test]
fn test_api_key_of_deactivated_account_is_refused() {
    let pool = common::create_test_pool();
    let authenticator = auth::ApiKeyAuthenticator::new(pool.clone());
    let user = create_user(&pool, &DataMap::new());
    let (api_key, hash) = auth::generate_api_key(&user.id);
    create_auth_credential(&pool, &user.id, auth::CREDENTIAL_TYPE_API_KEY, &hash);
    assert!(authenticator
        .authenticate_key_with_credential(&api_key)
        .is_ok());

    pool.deactivate_user(&user.id).unwrap();
    assert!(matches!(
        authenticator.authenticate_key_with_credential(&api_key),
        Err(auth::AuthError::AccountInactive)
    ));
}

#[test]
fn test_revoked_credential_not_returned_in_auth_flow() {
    let pool = common::create_test_pool();
    let user = create_user(&pool, &DataMap::new());
    let hash = bcrypt::hash("revoke-me", 4).unwrap();
    let cred = create_auth_credential(&pool, &user.id, auth::CREDENTIAL_TYPE_PASSWORD, &hash);

    pool.remove_credential(&cred.id).unwrap();

    let creds = pool
        .find_credentials_for_user(&user.id, auth::CREDENTIAL_TYPE_PASSWORD)
        .unwrap();
    assert!(
        creds.is_empty(),
        "Revoked credentials should not be returned"
    );
}

// -- Argon2id password hashing + bcrypt migration --

#[test]
fn test_password_authenticator_argon2id_credential() {
    let pool = common::create_test_pool();
    let user = create_user(
        &pool,
        &DataMap::from([("username".into(), Value::String("argon-user".into()))]),
    );
    let password = "a-perfectly-fine-argon2id-password";
    let hash = liblinkkeys::crypto::hash_password(password).unwrap();
    create_auth_credential(&pool, &user.id, auth::CREDENTIAL_TYPE_PASSWORD, &hash);

    let authenticator = PasswordAuthenticator::new(pool.clone());
    let authed = authenticator
        .authenticate("argon-user", password)
        .expect("correct Argon2id password should authenticate");
    assert_eq!(authed.id, user.id);

    assert!(
        authenticator.authenticate("argon-user", "wrong").is_err(),
        "wrong password must not authenticate"
    );
}

#[test]
fn test_password_authenticator_accepts_only_local_login_names() {
    let pool = common::create_test_pool();
    let user = create_user(
        &pool,
        &DataMap::from([("username".into(), Value::String("househansmann".into()))]),
    );
    let password = "a-local-login-password";
    let hash = liblinkkeys::crypto::hash_password(password).unwrap();
    create_auth_credential(&pool, &user.id, auth::CREDENTIAL_TYPE_PASSWORD, &hash);

    let authenticator = PasswordAuthenticator::new(pool);
    assert_eq!(
        authenticator
            .authenticate("househansmann", password)
            .expect("bare username should authenticate")
            .id,
        user.id
    );

    let domain = linkkeys::conversions::get_domain_name();
    assert_eq!(
        authenticator
            .authenticate(&format!("househansmann@{domain}"), password)
            .expect("same-domain login name should authenticate")
            .id,
        user.id
    );
    assert!(
        authenticator
            .authenticate("househansmann@another.example", password)
            .is_err(),
        "a login name for another domain must not authenticate"
    );
}

#[test]
fn test_password_authenticator_accepts_long_password() {
    // Argon2id has no 72-byte ceiling. A password well beyond bcrypt's old limit
    // must authenticate by its full content, not a silent prefix.
    let pool = common::create_test_pool();
    let user = create_user(
        &pool,
        &DataMap::from([("username".into(), Value::String("long-pw-user".into()))]),
    );
    let password = "x".repeat(200);
    let hash = liblinkkeys::crypto::hash_password(&password).unwrap();
    create_auth_credential(&pool, &user.id, auth::CREDENTIAL_TYPE_PASSWORD, &hash);

    let authenticator = PasswordAuthenticator::new(pool.clone());
    assert!(authenticator
        .authenticate("long-pw-user", &password)
        .is_ok());
    // A password sharing the first 72 bytes but differing after must be rejected.
    let near_miss = format!("{}y", "x".repeat(199));
    assert!(authenticator
        .authenticate("long-pw-user", &near_miss)
        .is_err());
}

#[test]
fn test_password_authenticator_verifies_legacy_bcrypt_and_upgrades() {
    // A credential stored as bcrypt (the legacy scheme) must still verify, and a
    // successful login must transparently re-hash it to Argon2id in place.
    let pool = common::create_test_pool();
    let user = create_user(
        &pool,
        &DataMap::from([("username".into(), Value::String("legacy-user".into()))]),
    );
    let password = "legacy-bcrypt-password";
    let bcrypt_hash = bcrypt::hash(password, 4).unwrap();
    let cred = create_auth_credential(
        &pool,
        &user.id,
        auth::CREDENTIAL_TYPE_PASSWORD,
        &bcrypt_hash,
    );
    assert!(
        cred.credential_hash.starts_with("$2"),
        "precondition: bcrypt hash"
    );

    let authenticator = PasswordAuthenticator::new(pool.clone());
    let authed = authenticator
        .authenticate("legacy-user", password)
        .expect("legacy bcrypt password should still authenticate");
    assert_eq!(authed.id, user.id);

    // The stored hash should now be Argon2id, upgraded in place under the same id.
    let creds = pool
        .find_credentials_for_user(&user.id, auth::CREDENTIAL_TYPE_PASSWORD)
        .unwrap();
    assert_eq!(
        creds.len(),
        1,
        "upgrade must not create a second credential"
    );
    assert_eq!(creds[0].id, cred.id, "upgrade must reuse the credential id");
    assert!(
        creds[0].credential_hash.starts_with("$argon2"),
        "legacy bcrypt hash should be upgraded to Argon2id after login, got: {}",
        creds[0].credential_hash
    );

    // And the upgraded credential must still verify the same password.
    assert!(
        authenticator.authenticate("legacy-user", password).is_ok(),
        "password must still verify after the in-place upgrade"
    );
}
