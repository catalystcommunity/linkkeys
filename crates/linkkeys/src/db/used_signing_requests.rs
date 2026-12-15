//! The used-id record of `Attestation/deposit-claim`: one row for each
//! (signing request, claim type) that gave a stored deposited claim.
//!
//! `record_and_create_claim` adds the row and the claim in one transaction.
//! The row goes in first with `INSERT ... ON CONFLICT DO NOTHING`: 1 row means
//! first use, 0 rows means the pair is already used and nothing is stored. A
//! failure to store the claim rolls back the row, so a used row always has its
//! claim. The insert does not depend on a unique-violation error, because on
//! Postgres such an error aborts the surrounding transaction (see `nonces`).
//!
//! Rows whose signing request expired are deleted in the same transaction. An
//! expired request cannot verify again, so its row has no more use.

#[cfg(feature = "postgres")]
pub mod pg {
    use diesel::prelude::*;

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

    /// Ok(true): the claim is stored. Ok(false): the pair was already used and
    /// nothing changed.
    pub fn record_and_create_claim(
        conn: &mut diesel::PgConnection,
        request_id: &str,
        request_expires_at: time::OffsetDateTime,
        claim_id: uuid::Uuid,
        user_id: uuid::Uuid,
        claim: &Claim,
    ) -> QueryResult<bool> {
        conn.transaction(|conn| {
            let now = liblinkkeys::timestamp::now_whole_milliseconds();
            diesel::delete(usr::table.filter(usr::expires_at.lt(now))).execute(conn)?;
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
                return Ok(false);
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
            Ok(true)
        })
    }
}

#[cfg(feature = "sqlite")]
pub mod sqlite {
    use crate::db::db_time::DbText as _;
    use diesel::prelude::*;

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

    /// Ok(true): the claim is stored. Ok(false): the pair was already used and
    /// nothing changed. Timestamps are `store()` text, so the text comparison
    /// of the cleanup is a time comparison.
    pub fn record_and_create_claim(
        conn: &mut diesel::SqliteConnection,
        request_id: &str,
        request_expires_at: time::OffsetDateTime,
        claim: &Claim,
    ) -> QueryResult<bool> {
        conn.transaction(|conn| {
            let now = liblinkkeys::timestamp::now_whole_milliseconds().to_db_text();
            diesel::delete(usr::table.filter(usr::expires_at.lt(&now))).execute(conn)?;
            let inserted = diesel::insert_into(usr::table)
                .values(NewUsedSigningRequest {
                    request_id,
                    claim_type: &claim.claim_type,
                    expires_at: &request_expires_at.to_db_text(),
                    used_at: &now,
                })
                .on_conflict_do_nothing()
                .execute(conn)?;
            if inserted == 0 {
                return Ok(false);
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
            Ok(true)
        })
    }
}
