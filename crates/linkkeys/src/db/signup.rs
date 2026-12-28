//! Reserve the address, provision profiles, and create credentials in one transaction.
use super::{auth_credentials, claims, profiles, user_keys, users, DbPool};
#[cfg(feature = "sqlite")]
use crate::db::db_time::DbText as _;
use crate::services::domain_keys::NewSigningKey;
use diesel::prelude::*;

impl DbPool {
    pub(crate) fn register_person(
        &self,
        username: &str,
        name: &str,
        email: &str,
        hash: &str,
        keys: &[NewSigningKey],
    ) -> QueryResult<()> {
        let domain = crate::conversions::get_domain_name();
        let alg = liblinkkeys::crypto::CURRENT_SIGNING_ALGORITHM.key_algorithm();
        let now = liblinkkeys::timestamp::now_whole_milliseconds();
        match self {
            #[cfg(feature = "postgres")]
            Self::Postgres(pool) => {
                use crate::schema::pg::verified_contact_methods as contacts;
                super::pg_conn(pool)?.transaction(|conn| {
                    let user = users::pg::create(conn, username, name, None)?;
                    let uid = user
                        .id
                        .parse::<uuid::Uuid>()
                        .map_err(|_| diesel::result::Error::NotFound)?;
                    diesel::insert_into(contacts::table)
                        .values((
                            contacts::id.eq(uuid::Uuid::now_v7()),
                            contacts::user_id.eq(uid),
                            contacts::channel.eq("email"),
                            contacts::destination.eq(email),
                            contacts::purposes.eq("reset_password"),
                            contacts::created_at.eq(now),
                            contacts::updated_at.eq(now),
                        ))
                        .execute(conn)?;
                    profiles::pg::create(conn, uid, uid, &domain, false, None)?;
                    profiles::pg::create(
                        conn,
                        uuid::Uuid::now_v7(),
                        uid,
                        &domain,
                        true,
                        Some("root"),
                    )?;
                    auth_credentials::pg::create(conn, uid, "password", hash, None, None)?;
                    claims::pg::create(
                        conn,
                        uuid::Uuid::now_v7(),
                        uid,
                        "email",
                        email.as_bytes(),
                        &[],
                        None,
                        now,
                    )?;
                    for key in keys {
                        user_keys::pg::create(
                            conn,
                            uid,
                            &key.public_key,
                            &key.private_key_encrypted,
                            &key.fingerprint,
                            alg.as_str(),
                            key.expires_at,
                        )?;
                    }
                    Ok(())
                })
            }
            #[cfg(feature = "sqlite")]
            Self::Sqlite(pool) => {
                use crate::schema::sqlite::verified_contact_methods as contacts;
                super::sqlite_conn(pool)?.transaction(|conn| {
                    let user = users::sqlite::create(conn, username, name, None)?;
                    let uid = user.id.as_str();
                    diesel::insert_into(contacts::table)
                        .values((
                            contacts::id.eq(&uuid::Uuid::now_v7().to_string()),
                            contacts::user_id.eq(uid),
                            contacts::channel.eq("email"),
                            contacts::destination.eq(email),
                            contacts::purposes.eq("reset_password"),
                            contacts::created_at.eq(now.to_db_text()),
                            contacts::updated_at.eq(now.to_db_text()),
                        ))
                        .execute(conn)?;
                    profiles::sqlite::create(conn, uid, uid, &domain, false, None)?;
                    profiles::sqlite::create(
                        conn,
                        &uuid::Uuid::now_v7().to_string(),
                        uid,
                        &domain,
                        true,
                        Some("root"),
                    )?;
                    auth_credentials::sqlite::create(conn, uid, "password", hash, None, None)?;
                    claims::sqlite::create(
                        conn,
                        &uuid::Uuid::now_v7().to_string(),
                        uid,
                        "email",
                        email.as_bytes(),
                        &[],
                        None,
                        &now.to_db_text(),
                    )?;
                    for key in keys {
                        user_keys::sqlite::create(
                            conn,
                            uid,
                            &key.public_key,
                            &key.private_key_encrypted,
                            &key.fingerprint,
                            alg.as_str(),
                            &key.expires_at.to_db_text(),
                        )?;
                    }
                    Ok(())
                })
            }
        }
    }
}
