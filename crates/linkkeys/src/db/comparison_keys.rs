//! Fill the comparison keys of usernames and claim values.
//!
//! The migration `2026-12-30-000001_comparison_keys` adds `users.username_key`
//! and `claims.unique_key`. SQL cannot compute them (see `liblinkkeys::fold`),
//! so this pass runs right after the migrations, under the same lock. It sets
//! each key that is missing or that the current fold computes differently.
//! A pass with no change writes nothing.
//!
//! Two accounts whose usernames differ only in case cannot both stay: the
//! unique index refuses the second key, and the pass fails with the account
//! ids. The migrations then fail, and the server does not start. Rename one
//! account in the previous release, then upgrade again. The same is true for
//! two active values of a unique claim type.
//!
//! Email contact addresses are stored in their folded form (see
//! `services::verification::normalize_email`). The pass folds an address
//! that an older release stored with only a lowercase.

use diesel::prelude::*;

fn username_collision(user_id: &str, error: diesel::result::Error) -> String {
    format!(
        "account {user_id}: its username differs only in case from the username of another \
         account, or the key could not be stored ({error}). Rename one of the accounts with \
         the previous release, then upgrade again"
    )
}

fn claim_collision(claim_id: &str, error: diesel::result::Error) -> String {
    format!(
        "claim {claim_id}: its value differs only in case from an active value of another \
         account for a unique claim type, or the key could not be stored ({error}). Revoke one \
         of the claims with the previous release, then upgrade again"
    )
}

fn contact_collision(contact_id: &str, error: diesel::result::Error) -> String {
    format!(
        "contact {contact_id}: its email address differs only in case from an active address \
         of another contact, or the address could not be stored ({error}). Revoke one of the \
         contacts with the previous release, then upgrade again"
    )
}

#[cfg(feature = "postgres")]
pub fn fill_pg(conn: &mut diesel::PgConnection) -> Result<usize, String> {
    use crate::schema::pg::{claims, users, verified_contact_methods as contacts};
    let mut changed = 0;
    let rows: Vec<(uuid::Uuid, String, Option<String>)> = users::table
        .select((users::id, users::username, users::username_key))
        .load(conn)
        .map_err(|e| e.to_string())?;
    for (id, username, key) in rows {
        let folded = liblinkkeys::fold::fold(&username);
        if key.as_deref() != Some(folded.as_str()) {
            diesel::update(users::table.find(id))
                .set(users::username_key.eq(folded))
                .execute(conn)
                .map_err(|e| username_collision(&id.to_string(), e))?;
            changed += 1;
        }
    }
    let rows: Vec<(uuid::Uuid, Vec<u8>, Option<Vec<u8>>)> = claims::table
        .select((claims::id, claims::claim_value, claims::unique_key))
        .load(conn)
        .map_err(|e| e.to_string())?;
    for (id, value, key) in rows {
        let folded = liblinkkeys::fold::fold_bytes(&value);
        if key.as_deref() != Some(folded.as_slice()) {
            diesel::update(claims::table.find(id))
                .set(claims::unique_key.eq(folded))
                .execute(conn)
                .map_err(|e| claim_collision(&id.to_string(), e))?;
            changed += 1;
        }
    }
    let rows: Vec<(uuid::Uuid, String)> = contacts::table
        .filter(contacts::channel.eq("email"))
        .select((contacts::id, contacts::destination))
        .load(conn)
        .map_err(|e| e.to_string())?;
    for (id, destination) in rows {
        let folded = liblinkkeys::fold::fold(&destination);
        if folded != destination {
            diesel::update(contacts::table.find(id))
                .set(contacts::destination.eq(folded))
                .execute(conn)
                .map_err(|e| contact_collision(&id.to_string(), e))?;
            changed += 1;
        }
    }
    Ok(changed)
}

#[cfg(feature = "sqlite")]
pub fn fill_sqlite(conn: &mut diesel::SqliteConnection) -> Result<usize, String> {
    use crate::schema::sqlite::{claims, users, verified_contact_methods as contacts};
    let mut changed = 0;
    let rows: Vec<(String, String, Option<String>)> = users::table
        .select((users::id, users::username, users::username_key))
        .load(conn)
        .map_err(|e| e.to_string())?;
    for (id, username, key) in rows {
        let folded = liblinkkeys::fold::fold(&username);
        if key.as_deref() != Some(folded.as_str()) {
            diesel::update(users::table.find(&id))
                .set(users::username_key.eq(folded))
                .execute(conn)
                .map_err(|e| username_collision(&id, e))?;
            changed += 1;
        }
    }
    let rows: Vec<(String, Vec<u8>, Option<Vec<u8>>)> = claims::table
        .select((claims::id, claims::claim_value, claims::unique_key))
        .load(conn)
        .map_err(|e| e.to_string())?;
    for (id, value, key) in rows {
        let folded = liblinkkeys::fold::fold_bytes(&value);
        if key.as_deref() != Some(folded.as_slice()) {
            diesel::update(claims::table.find(&id))
                .set(claims::unique_key.eq(folded))
                .execute(conn)
                .map_err(|e| claim_collision(&id, e))?;
            changed += 1;
        }
    }
    let rows: Vec<(String, String)> = contacts::table
        .filter(contacts::channel.eq("email"))
        .select((contacts::id, contacts::destination))
        .load(conn)
        .map_err(|e| e.to_string())?;
    for (id, destination) in rows {
        let folded = liblinkkeys::fold::fold(&destination);
        if folded != destination {
            diesel::update(contacts::table.find(&id))
                .set(contacts::destination.eq(folded))
                .execute(conn)
                .map_err(|e| contact_collision(&id, e))?;
            changed += 1;
        }
    }
    Ok(changed)
}
