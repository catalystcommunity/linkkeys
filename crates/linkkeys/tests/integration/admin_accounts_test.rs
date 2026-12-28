//! Admin accounts: an administrator account carries the admin relation and NO
//! profile — admin accounts administer the domain and never present to a relying
//! party. (The one-time `split_admins` startup transform that migrated legacy
//! in-band admins was removed once applied everywhere.)

use crate::common;

const DOMAIN: &str = "admin-split.test";

fn set_domain() {
    std::env::set_var("DOMAIN_NAME", DOMAIN);
}

#[test]
fn create_admin_account_has_flag_admin_relation_and_no_profiles() {
    set_domain();
    let pool = common::create_test_pool();
    let admin = pool
        .create_admin_account("root_admin", "Root Admin", "fakehash")
        .expect("create admin account");

    assert!(admin.is_admin_account, "flagged as an admin account");
    // Has the admin relation on the domain (admin implies manage_users).
    assert!(pool
        .check_permission(&admin.id, "manage_users", "domain", DOMAIN)
        .unwrap());
    // And NO presentable profile — cannot be presented to a relying party.
    assert!(pool
        .list_profiles_for_account(&admin.id)
        .unwrap()
        .is_empty());
}

#[test]
fn create_administrator_requires_full_admin_and_a_human_password() {
    use liblinkkeys::generated::types::CreateUserRequest;
    use linkkeys::services::{admin, authorization};
    set_domain();
    assert_eq!(
        authorization::required_relation_for_op("Admin", "create-administrator"),
        Some("admin")
    );
    let pool = common::create_test_pool();
    let request = || CreateUserRequest {
        username: "alternate".into(),
        display_name: "Alternate".into(),
        application_id: None,
        password: Some("long-password".into()),
    };
    for invalid in [
        CreateUserRequest {
            password: None,
            ..request()
        },
        CreateUserRequest {
            application_id: Some("app".into()),
            ..request()
        },
    ] {
        assert_eq!(
            admin::create_administrator(&pool, invalid)
                .unwrap_err()
                .code,
            400
        );
    }
    let result = admin::create_administrator(&pool, request()).unwrap();
    assert_eq!(result.user.is_admin_account, Some(true));
    assert!(result.api_key.is_none());
    assert!(pool
        .check_permission(&result.user.id, "admin", "domain", DOMAIN)
        .unwrap());
    assert!(pool
        .list_profiles_for_account(&result.user.id)
        .unwrap()
        .is_empty());
}
