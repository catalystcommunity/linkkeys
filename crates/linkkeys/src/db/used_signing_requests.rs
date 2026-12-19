//! The used-id record of `Attestation/deposit-claim`: one row for each
//! (signing request, claim type) that gave a stored deposited claim.
//!
//! `record_and_create_claim` adds the row and the claim in one transaction.
//! The transaction first refuses a request that is expired at its own clock
//! read: the expiry check in `verify_deposit_request` comes before the key
//! fetch, which can take a long time. Then the row goes in with
//! `INSERT ... ON CONFLICT DO NOTHING`: 1 row means first use, 0 rows means
//! the pair is already used and nothing is stored. A failure to store the
//! claim rolls back the row, so a used row always has its claim. The insert
//! does not depend on a unique-violation error, because on Postgres such an
//! error aborts the surrounding transaction (see `nonces`).
//!
//! Rows whose signing request expired more than [`USED_ROW_GRACE`] ago are
//! deleted in the same transaction. The grace keeps the row of a request
//! that is only just expired. A deposit that read its clock before the
//! expiry, on this server or on another replica with a slightly different
//! clock, thus still finds the row and cannot store a second claim.

/// How long a used row stays after the expiry of its signing request. Much
/// longer than any key fetch or clock difference between replicas. The rows
/// are small and deposits are rate limited, so a long grace costs little.
pub const USED_ROW_GRACE: time::Duration = time::Duration::days(1);

/// The result of `record_and_create_claim`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DepositStore {
    /// The used row and the claim are stored.
    Stored,
    /// The (request, claim type) pair was already used. Nothing changed.
    Used,
    /// The signing request is expired. Nothing changed.
    RequestExpired,
}

#[cfg(feature = "postgres")]
pub mod pg {
    use diesel::prelude::*;

    use super::{DepositStore, USED_ROW_GRACE};
    use crate::schema::pg::used_signing_requests as usr;
    use liblinkkeys::generated::types::Claim;

    #[derive(Insertable)]
    #[diesel(table_name = usr)]
    struct NewUsedSigningRequest<'a> {
        request_id: &'a str,
        claim_type: &'a str,
        expires_at: time::OffsetDateTime,
        used_at: time::OffsetDateTime,
    }

    pub fn is_used(
        conn: &mut diesel::PgConnection,
        request_id: &str,
        claim_type: &str,
    ) -> QueryResult<bool> {
        diesel::select(diesel::dsl::exists(
            usr::table
                .filter(usr::request_id.eq(request_id))
                .filter(usr::claim_type.eq(claim_type)),
        ))
        .get_result(conn)
    }

    /// Store the claim for the request as of `now`. See [`DepositStore`].
    pub fn record_and_create_claim(
        conn: &mut diesel::PgConnection,
        request_id: &str,
        request_expires_at: time::OffsetDateTime,
        claim_id: uuid::Uuid,
        user_id: uuid::Uuid,
        claim: &Claim,
        now: time::OffsetDateTime,
    ) -> QueryResult<DepositStore> {
        conn.transaction(|conn| {
            if now > request_expires_at {
                return Ok(DepositStore::RequestExpired);
            }
            diesel::delete(usr::table.filter(usr::expires_at.lt(now - USED_ROW_GRACE)))
                .execute(conn)?;
            let inserted = diesel::insert_into(usr::table)
                .values(NewUsedSigningRequest {
                    request_id,
                    claim_type: &claim.claim_type,
                    expires_at: request_expires_at,
                    used_at: now,
                })
                .on_conflict_do_nothing()
                .execute(conn)?;
            if inserted == 0 {
                return Ok(DepositStore::Used);
            }
            crate::db::claims::pg::create(
                conn,
                claim_id,
                user_id,
                &claim.claim_type,
                &claim.claim_value,
                &claim.signatures,
                claim.expires_at,
                claim.attested_at,
            )?;
            Ok(DepositStore::Stored)
        })
    }
}

#[cfg(feature = "sqlite")]
pub mod sqlite {
    use crate::db::db_time::DbText as _;
    use diesel::prelude::*;

    use super::{DepositStore, USED_ROW_GRACE};
    use crate::schema::sqlite::used_signing_requests as usr;
    use liblinkkeys::generated::types::Claim;

    #[derive(Insertable)]
    #[diesel(table_name = usr)]
    struct NewUsedSigningRequest<'a> {
        request_id: &'a str,
        claim_type: &'a str,
        expires_at: &'a str,
        used_at: &'a str,
    }

    pub fn is_used(
        conn: &mut diesel::SqliteConnection,
        request_id: &str,
        claim_type: &str,
    ) -> QueryResult<bool> {
        diesel::select(diesel::dsl::exists(
            usr::table
                .filter(usr::request_id.eq(request_id))
                .filter(usr::claim_type.eq(claim_type)),
        ))
        .get_result(conn)
    }

    /// Store the claim for the request as of `now`. See [`DepositStore`].
    /// Timestamps are `store()` text, so the text comparison of the cleanup
    /// is a time comparison.
    pub fn record_and_create_claim(
        conn: &mut diesel::SqliteConnection,
        request_id: &str,
        request_expires_at: time::OffsetDateTime,
        claim: &Claim,
        now: time::OffsetDateTime,
    ) -> QueryResult<DepositStore> {
        conn.transaction(|conn| {
            if now > request_expires_at {
                return Ok(DepositStore::RequestExpired);
            }
            let prune_before = (now - USED_ROW_GRACE).to_db_text();
            diesel::delete(usr::table.filter(usr::expires_at.lt(&prune_before))).execute(conn)?;
            let inserted = diesel::insert_into(usr::table)
                .values(NewUsedSigningRequest {
                    request_id,
                    claim_type: &claim.claim_type,
                    expires_at: &request_expires_at.to_db_text(),
                    used_at: &now.to_db_text(),
                })
                .on_conflict_do_nothing()
                .execute(conn)?;
            if inserted == 0 {
                return Ok(DepositStore::Used);
            }
            crate::db::claims::sqlite::create(
                conn,
                &claim.claim_id,
                &claim.user_id,
                &claim.claim_type,
                &claim.claim_value,
                &claim.signatures,
                claim.expires_at.map(|e| e.to_db_text()).as_deref(),
                &claim.attested_at.to_db_text(),
            )?;
            Ok(DepositStore::Stored)
        })
    }
}
