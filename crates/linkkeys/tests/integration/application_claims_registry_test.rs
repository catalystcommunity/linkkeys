//! The application claim-type registry through the `Admin` and `Account`
//! TCP dispatch: create, update, list, remove, validation, permissions, the
//! default seed, and the cascade of a type removal to its stored claims.
//! Real database in a rolled-back transaction.

use crate::common;

use common::data_factory::{
    create_application_claim, create_application_claim_type, create_application_instance,
    create_auth_credential, create_relation, create_user, DataMap,
};
use liblinkkeys::generated::types::{
    ApplicationClaimSetter, ClaimValueType, EmptyRequest, ListApplicationClaimTypesResponse,
    RemoveApplicationClaimTypeRequest, SetApplicationClaimRequest, SetApplicationClaimTypeRequest,
};
use linkkeys::db::DbPool;
use linkkeys::services::application_claims as svc;
use linkkeys::services::auth;
use serde_json::Value;
use std::sync::{Mutex, MutexGuard};

const DOMAIN: &str = "app-claims.test";
/// The wire status of a refused caller (`Forbidden`).
const FORBIDDEN: i32 = 4;

/// The warm domain signer is process-wide. Each test that signs holds this
/// guard and clears the cache first.
static SIGNING: Mutex<()> = Mutex::new(());

fn setup() -> (DbPool, MutexGuard<'static, ()>) {
    let guard = SIGNING.lock().unwrap_or_else(|e| e.into_inner());
    std::env::set_var("DOMAIN_NAME", DOMAIN);
    std::env::set_var("DOMAIN_KEY_PASSPHRASE", "test-passphrase");
    linkkeys::services::warm_signer::invalidate();
    let pool = common::create_test_pool();
    common::data_factory::create_domain_key(&pool);
    (pool, guard)
}

/// An account with an API key and, when given, one relation on the domain.
fn caller(pool: &DbPool, relation: Option<&str>) -> String {
    let user = create_user(pool, &DataMap::new());
    if let Some(relation) = relation {
        create_relation(pool, "user", &user.id, relation, "domain", DOMAIN);
    }
    let (api_key, hash) = auth::generate_api_key(&user.id);
    create_auth_credential(pool, &user.id, auth::CREDENTIAL_TYPE_API_KEY, &hash);
    api_key
}

fn type_request(claim_type: &str, max_bytes: i64) -> SetApplicationClaimTypeRequest {
    SetApplicationClaimTypeRequest {
        claim_type: claim_type.to_string(),
        label: "A label".to_string(),
        description: Some("A description".to_string()),
        value_type: ClaimValueType::Text,
        max_bytes,
        set_by: ApplicationClaimSetter::AccountOwner,
    }
}

fn admin(pool: &DbPool, key: &str, op: &str, payload: Vec<u8>) -> (i32, Vec<u8>) {
    linkkeys::tcp::dispatch_for_test_authed("Admin", op, payload, Some(key), pool, None)
}

fn list_types(pool: &DbPool, key: &str, service: &str) -> ListApplicationClaimTypesResponse {
    let payload = liblinkkeys::generated::encode_empty_request(&EmptyRequest {}).unwrap();
    let (status, body) = linkkeys::tcp::dispatch_for_test_authed(
        service,
        "list-application-claim-types",
        payload,
        Some(key),
        pool,
        None,
    );
    assert_eq!(status, 0, "{service}/list-application-claim-types");
    liblinkkeys::generated::decode_list_application_claim_types_response(&body).unwrap()
}

#[test]
fn an_admin_creates_updates_lists_and_removes_a_type() {
    let (pool, _guard) = setup();
    let key = caller(&pool, Some("admin"));

    let payload = liblinkkeys::generated::encode_set_application_claim_type_request(&type_request(
        "tier", 64,
    ))
    .unwrap();
    let (status, body) = admin(&pool, &key, "set-application-claim-type", payload);
    assert_eq!(status, 0);
    let created =
        liblinkkeys::generated::decode_set_application_claim_type_response(&body).unwrap();
    assert_eq!(created.claim_type.claim_type, "tier");
    assert_eq!(created.claim_type.max_bytes, 64);

    // A second set updates the same entry.
    let mut update = type_request("tier", 128);
    update.set_by = ApplicationClaimSetter::Administrator;
    update.value_type = ClaimValueType::Int;
    let payload =
        liblinkkeys::generated::encode_set_application_claim_type_request(&update).unwrap();
    assert_eq!(
        admin(&pool, &key, "set-application-claim-type", payload).0,
        0
    );

    let listed = list_types(&pool, &key, "Admin");
    assert_eq!(listed.claim_types.len(), 1);
    let entry = &listed.claim_types[0];
    assert_eq!(entry.max_bytes, 128);
    assert_eq!(entry.value_type, ClaimValueType::Int);
    assert_eq!(entry.set_by, ApplicationClaimSetter::Administrator);
    assert_eq!(entry.description, "A description");

    let remove = |claim_type: &str| {
        let payload = liblinkkeys::generated::encode_remove_application_claim_type_request(
            &RemoveApplicationClaimTypeRequest {
                claim_type: claim_type.to_string(),
            },
        )
        .unwrap();
        let (status, body) = admin(&pool, &key, "remove-application-claim-type", payload);
        assert_eq!(status, 0);
        liblinkkeys::generated::decode_remove_application_claim_type_response(&body)
            .unwrap()
            .removed
    };
    assert!(remove("tier"));
    assert!(!remove("tier"), "a second removal removes nothing");
    assert!(list_types(&pool, &key, "Admin").claim_types.is_empty());
}

#[test]
fn the_registry_refuses_bad_entries() {
    let (pool, _guard) = setup();
    let mut cases = Vec::new();
    for claim_type in ["", "has space", "a@b", &"x".repeat(129)] {
        cases.push(type_request(claim_type, 64));
    }
    cases.push(type_request("ok", 0));
    cases.push(type_request("ok", -1));
    cases.push(type_request("ok", svc::MAX_CLAIM_BYTES + 1));
    let mut no_label = type_request("ok", 64);
    no_label.label = "   ".to_string();
    cases.push(no_label);
    let mut long_label = type_request("ok", 64);
    long_label.label = "l".repeat(svc::MAX_LABEL_CHARS + 1);
    cases.push(long_label);
    let mut long_description = type_request("ok", 64);
    long_description.description = Some("d".repeat(svc::MAX_DESCRIPTION_CHARS + 1));
    cases.push(long_description);

    for case in cases {
        let error = svc::set_claim_type(&pool, case.clone()).expect_err("refused");
        assert_eq!(error.code, 400, "{case:?}");
    }
    assert!(pool.list_application_claim_types().unwrap().is_empty());

    // The largest permitted size is accepted.
    svc::set_claim_type(&pool, type_request("ok", svc::MAX_CLAIM_BYTES)).unwrap();
}

#[test]
fn registry_changes_need_admin_and_claim_values_need_manage_claims() {
    let (pool, _guard) = setup();
    let claims_key = caller(&pool, Some("manage_claims"));
    let nobody_key = caller(&pool, None);
    let set_type = liblinkkeys::generated::encode_set_application_claim_type_request(
        &type_request("tier", 64),
    )
    .unwrap();
    let empty = liblinkkeys::generated::encode_empty_request(&EmptyRequest {}).unwrap();

    for key in [&claims_key, &nobody_key] {
        assert_eq!(
            admin(&pool, key, "set-application-claim-type", set_type.clone()).0,
            FORBIDDEN
        );
        assert_eq!(
            admin(&pool, key, "list-application-claim-types", empty.clone()).0,
            FORBIDDEN
        );
        assert_eq!(
            admin(
                &pool,
                key,
                "remove-application-claim-type",
                liblinkkeys::generated::encode_remove_application_claim_type_request(
                    &RemoveApplicationClaimTypeRequest {
                        claim_type: "tier".to_string(),
                    }
                )
                .unwrap()
            )
            .0,
            FORBIDDEN
        );
    }

    // A manage_claims caller sets a claim value; a caller with no relation
    // cannot.
    svc::set_claim_type(&pool, type_request("tier", 64)).unwrap();
    let app = pool
        .create_account("an-app", "An App", Some("an-app"))
        .unwrap();
    let set_claim =
        liblinkkeys::generated::encode_set_application_claim_request(&SetApplicationClaimRequest {
            subject_user_id: app.id.clone(),
            application_id: "an-app".to_string(),
            claim_type: "tier".to_string(),
            claim_value: b"gold".to_vec(),
        })
        .unwrap();
    assert_eq!(
        admin(
            &pool,
            &nobody_key,
            "set-application-claim",
            set_claim.clone()
        )
        .0,
        FORBIDDEN
    );
    let (status, body) = admin(&pool, &claims_key, "set-application-claim", set_claim);
    assert_eq!(status, 0);
    let claim = liblinkkeys::generated::decode_set_application_claim_response(&body)
        .unwrap()
        .claim;
    assert_eq!(claim.claim_value, b"gold");
}

#[test]
fn any_account_reads_the_registry() {
    let (pool, _guard) = setup();
    svc::set_claim_type(&pool, type_request("tier", 64)).unwrap();
    let key = caller(&pool, None);
    let listed = list_types(&pool, &key, "Account");
    assert_eq!(listed.claim_types.len(), 1);
    assert_eq!(listed.claim_types[0].claim_type, "tier");
}

#[test]
fn the_default_seed_runs_one_time() {
    let (pool, _guard) = setup();
    assert_eq!(svc::seed_default_claim_types(&pool).unwrap(), 4);
    assert_eq!(svc::seed_default_claim_types(&pool).unwrap(), 0);

    let types = svc::list_claim_types(&pool).unwrap().claim_types;
    let find = |t: &str| types.iter().find(|p| p.claim_type == t).unwrap().clone();
    assert_eq!(
        find("display_name").set_by,
        ApplicationClaimSetter::AccountOwner
    );
    assert_eq!(find("homepage_url").value_type, ClaimValueType::Url);
    assert_eq!(find("support_contact").value_type, ClaimValueType::Text);
    assert_eq!(
        find("publisher").set_by,
        ApplicationClaimSetter::Administrator
    );

    // An administrator's removal is not undone by the next boot.
    svc::remove_claim_type(
        &pool,
        RemoveApplicationClaimTypeRequest {
            claim_type: "publisher".to_string(),
        },
    )
    .unwrap();
    assert_eq!(svc::seed_default_claim_types(&pool).unwrap(), 0);
    assert_eq!(svc::list_claim_types(&pool).unwrap().claim_types.len(), 3);
}

#[test]
fn the_default_seed_does_not_come_back_after_every_type_is_removed() {
    let (pool, _guard) = setup();
    // First start: the registry gets the defaults.
    assert_eq!(svc::seed_default_claim_types(&pool).unwrap(), 4);
    for entry in svc::list_claim_types(&pool).unwrap().claim_types {
        svc::remove_claim_type(
            &pool,
            RemoveApplicationClaimTypeRequest {
                claim_type: entry.claim_type,
            },
        )
        .unwrap();
    }
    // Next start: the registry stays empty.
    assert_eq!(svc::seed_default_claim_types(&pool).unwrap(), 0);
    assert!(svc::list_claim_types(&pool).unwrap().claim_types.is_empty());
}

#[test]
fn a_registry_with_entries_counts_as_seeded() {
    let (pool, _guard) = setup();
    // A database from before the seed marker: an administrator made the
    // registry, and no marker records a seed.
    svc::set_claim_type(&pool, type_request("tier", 64)).unwrap();
    assert_eq!(svc::seed_default_claim_types(&pool).unwrap(), 0);
    svc::remove_claim_type(
        &pool,
        RemoveApplicationClaimTypeRequest {
            claim_type: "tier".to_string(),
        },
    )
    .unwrap();
    assert_eq!(svc::seed_default_claim_types(&pool).unwrap(), 0);
    assert!(svc::list_claim_types(&pool).unwrap().claim_types.is_empty());
}

#[test]
fn removing_a_type_removes_its_stored_claims() {
    let (pool, _guard) = setup();
    svc::set_claim_type(&pool, type_request("tier", 64)).unwrap();
    svc::set_claim_type(&pool, type_request("region", 64)).unwrap();
    let admin_user = create_user(&pool, &DataMap::new());
    let human = create_user(&pool, &DataMap::new());
    create_application_instance(
        &pool,
        &DataMap::from([
            (
                "subject_user_id".to_string(),
                Value::String(human.id.clone()),
            ),
            ("application_id".to_string(), Value::String("tool".into())),
        ]),
    );
    for claim_type in ["tier", "region"] {
        svc::admin_set_claim(
            &pool,
            &admin_user,
            SetApplicationClaimRequest {
                subject_user_id: human.id.clone(),
                application_id: "tool".to_string(),
                claim_type: claim_type.to_string(),
                claim_value: b"value".to_vec(),
            },
            liblinkkeys::timestamp::now_whole_milliseconds(),
        )
        .unwrap();
    }
    assert_eq!(
        pool.list_application_claims(&human.id, None).unwrap().len(),
        2
    );

    svc::remove_claim_type(
        &pool,
        RemoveApplicationClaimTypeRequest {
            claim_type: "tier".to_string(),
        },
    )
    .unwrap();
    let left = pool.list_application_claims(&human.id, None).unwrap();
    assert_eq!(
        left.len(),
        1,
        "the foreign key removes the claims of the type"
    );
    assert_eq!(left[0].claim_type, "region");
}

/// The same at the storage level, with rows from the data factory: the
/// foreign key removes the claims of the removed type, and only those.
#[test]
fn the_foreign_key_removes_only_the_claims_of_the_removed_type() {
    let (pool, _guard) = setup();
    let removed = create_application_claim_type(&pool, &DataMap::new());
    let kept = create_application_claim_type(&pool, &DataMap::new());
    let subject = create_user(&pool, &DataMap::new());
    for claim_type in [&removed.claim_type, &kept.claim_type] {
        create_application_claim(
            &pool,
            &DataMap::from([
                (
                    "subject_user_id".to_string(),
                    Value::String(subject.id.clone()),
                ),
                ("claim_type".to_string(), Value::String(claim_type.clone())),
            ]),
        );
    }
    assert_eq!(
        pool.delete_application_claim_type(&removed.claim_type)
            .unwrap(),
        1
    );
    let left: Vec<String> = pool
        .list_application_claims(&subject.id, None)
        .unwrap()
        .into_iter()
        .map(|c| c.claim_type)
        .collect();
    assert_eq!(left, vec![kept.claim_type]);
}
