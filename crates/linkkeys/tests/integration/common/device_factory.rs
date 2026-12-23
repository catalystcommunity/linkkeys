//! Test data builders for device enrollments and enrollment tokens.
//!
//! Each builder writes one row directly, with defaults for each field that
//! the test does not give (DataUtils pattern). The rows do not pass the
//! service rules, so a test can make a state that no service makes, for
//! example a token of a revoked device. A row that needs a real key and a
//! real signed record comes from the service (`services::device::enroll`).
//!
//! Overrides are a `DataMap` (see `data_factory`). Times are RFC 3339 text.

use diesel::prelude::*;
use linkkeys::db::devices::{DeviceEnrollmentRecord, DeviceEnrollmentToken};
use linkkeys::db::DbPool;
use serde_json::Value;
use time::OffsetDateTime;

use super::data_factory::{create_user, DataMap};

#[allow(dead_code)]
fn text(overrides: &DataMap, key: &str) -> Option<String> {
    overrides
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_string)
}

#[allow(dead_code)]
fn time_of(overrides: &DataMap, key: &str) -> Option<OffsetDateTime> {
    text(overrides, key).map(|s| {
        liblinkkeys::timestamp::parse_rfc3339(&s)
            .unwrap_or_else(|e| panic!("override {key} is not an RFC 3339 time: {e}"))
    })
}

#[allow(dead_code)]
fn user_id_of(pool: &DbPool, overrides: &DataMap) -> String {
    text(overrides, "user_id").unwrap_or_else(|| create_user(pool, &DataMap::new()).id)
}

/// RFC 3339 text of `t` with its fraction, for a `DataMap` value.
#[allow(dead_code)]
pub fn rfc3339(t: OffsetDateTime) -> Value {
    Value::String(
        t.format(&time::format_description::well_known::Rfc3339)
            .expect("an RFC 3339 time"),
    )
}

/// Store one device enrollment row.
///
/// Overrides: `user_id` (default: a new account), `device_key_id` (default:
/// a new unique id), `public_key` (text, default: the bytes of the id),
/// `label`, `enrolled_at` (default: now, whole seconds), `last_used_at`,
/// `revoked_at`, `enrolled_by_device_key_id`. The algorithm is `ml_dsa_65`, the
/// protection is `software`, and the signed record is a placeholder.
#[allow(dead_code)]
pub fn create_device_enrollment(pool: &DbPool, overrides: &DataMap) -> DeviceEnrollmentRecord {
    let user_id = user_id_of(pool, overrides);
    let device_key_id =
        text(overrides, "device_key_id").unwrap_or_else(|| format!("dk-{}", uuid::Uuid::now_v7()));
    let public_key = text(overrides, "public_key")
        .unwrap_or_else(|| device_key_id.clone())
        .into_bytes();
    let label = text(overrides, "label");
    let enrolled_at =
        time_of(overrides, "enrolled_at").unwrap_or_else(liblinkkeys::timestamp::now_whole_seconds);
    let last_used_at = time_of(overrides, "last_used_at");
    let revoked_at = time_of(overrides, "revoked_at");
    let enrolled_by = text(overrides, "enrolled_by_device_key_id");
    let signed_enrollment: &[u8] = b"placeholder-signed-enrollment";

    match pool {
        #[cfg(feature = "postgres")]
        DbPool::Postgres(p) => {
            use linkkeys::schema::pg::device_enrollments as t;
            diesel::insert_into(t::table)
                .values((
                    t::id.eq(uuid::Uuid::now_v7()),
                    t::user_id.eq(user_id.parse::<uuid::Uuid>().expect("user id is a UUID")),
                    t::device_key_id.eq(&device_key_id),
                    t::algorithm.eq("ml_dsa_65"),
                    t::public_key.eq(&public_key),
                    t::protection.eq("software"),
                    t::evidence_verified.eq(false),
                    t::label.eq(label.as_deref()),
                    t::signed_enrollment.eq(signed_enrollment),
                    t::enrolled_at.eq(enrolled_at),
                    t::last_used_at.eq(last_used_at),
                    t::revoked_at.eq(revoked_at),
                    t::enrolled_by_device_key_id.eq(enrolled_by.as_deref()),
                ))
                .execute(&mut *p.get().expect("test connection"))
                .expect("Failed to create test device enrollment");
        }
        #[cfg(feature = "sqlite")]
        DbPool::Sqlite(p) => {
            use linkkeys::db::db_time::DbText as _;
            use linkkeys::schema::sqlite::device_enrollments as t;
            diesel::insert_into(t::table)
                .values((
                    t::id.eq(uuid::Uuid::now_v7().to_string()),
                    t::user_id.eq(&user_id),
                    t::device_key_id.eq(&device_key_id),
                    t::algorithm.eq("ml_dsa_65"),
                    t::public_key.eq(&public_key),
                    t::protection.eq("software"),
                    t::evidence_verified.eq(false),
                    t::label.eq(label.as_deref()),
                    t::signed_enrollment.eq(signed_enrollment),
                    t::enrolled_at.eq(enrolled_at.to_db_text()),
                    t::last_used_at.eq(last_used_at.map(|v| v.to_db_text())),
                    t::revoked_at.eq(revoked_at.map(|v| v.to_db_text())),
                    t::enrolled_by_device_key_id.eq(enrolled_by.as_deref()),
                ))
                .execute(&mut *p.get().expect("test connection"))
                .expect("Failed to create test device enrollment");
        }
    }
    pool.find_device_enrollment(&device_key_id)
        .expect("read the test device enrollment")
        .expect("the test device enrollment is stored")
}

/// Store one enrollment token row. The result is the token text and the
/// stored row.
///
/// Overrides: `user_id` (default: a new account), `token` (the token text,
/// default: a new unique text; the row holds its SHA-256), `label`,
/// `created_by_device_key_id`, `created_at` (default: now), `expires_at`
/// (default: `created_at` plus 10 minutes), `used_at`.
#[allow(dead_code)]
pub fn create_device_enrollment_token(
    pool: &DbPool,
    overrides: &DataMap,
) -> (String, DeviceEnrollmentToken) {
    let user_id = user_id_of(pool, overrides);
    let token =
        text(overrides, "token").unwrap_or_else(|| format!("token-{}", uuid::Uuid::now_v7()));
    let token_hash = liblinkkeys::device::token_digest(&token).to_vec();
    let label = text(overrides, "label");
    let created_by = text(overrides, "created_by_device_key_id");
    let created_at = time_of(overrides, "created_at")
        .unwrap_or_else(liblinkkeys::timestamp::now_whole_milliseconds);
    let expires_at =
        time_of(overrides, "expires_at").unwrap_or(created_at + time::Duration::minutes(10));
    let used_at = time_of(overrides, "used_at");

    match pool {
        #[cfg(feature = "postgres")]
        DbPool::Postgres(p) => {
            use linkkeys::schema::pg::device_enrollment_tokens as t;
            diesel::insert_into(t::table)
                .values((
                    t::id.eq(uuid::Uuid::now_v7()),
                    t::user_id.eq(user_id.parse::<uuid::Uuid>().expect("user id is a UUID")),
                    t::token_hash.eq(&token_hash),
                    t::label.eq(label.as_deref()),
                    t::created_by_device_key_id.eq(created_by.as_deref()),
                    t::created_at.eq(created_at),
                    t::expires_at.eq(expires_at),
                    t::used_at.eq(used_at),
                ))
                .execute(&mut *p.get().expect("test connection"))
                .expect("Failed to create test enrollment token");
        }
        #[cfg(feature = "sqlite")]
        DbPool::Sqlite(p) => {
            use linkkeys::db::db_time::DbText as _;
            use linkkeys::schema::sqlite::device_enrollment_tokens as t;
            diesel::insert_into(t::table)
                .values((
                    t::id.eq(uuid::Uuid::now_v7().to_string()),
                    t::user_id.eq(&user_id),
                    t::token_hash.eq(&token_hash),
                    t::label.eq(label.as_deref()),
                    t::created_by_device_key_id.eq(created_by.as_deref()),
                    t::created_at.eq(created_at.to_db_text()),
                    t::expires_at.eq(expires_at.to_db_text()),
                    t::used_at.eq(used_at.map(|v| v.to_db_text())),
                ))
                .execute(&mut *p.get().expect("test connection"))
                .expect("Failed to create test enrollment token");
        }
    }
    let stored = pool
        .find_device_enrollment_token_by_hash(&token_hash)
        .expect("read the test enrollment token")
        .expect("the test enrollment token is stored");
    (token, stored)
}
