//! The primary key is the expected next revision. A concurrent request,
//! withdrawal or policy edit makes a stale append fail atomically.
use super::DbPool;
use crate::services::human::VerifiedAnswer;
use diesel::prelude::*;

#[derive(Queryable)]
pub(crate) struct Event {
    pub revision: i64,
    pub kind: String,
    pub ticket: String,
    pub details: Vec<u8>,
}

macro_rules! using {
    ($pool:expr,$conn:ident,$table:ident,$body:expr) => {
        match $pool {
            #[cfg(feature = "sqlite")]
            DbPool::Sqlite(p) => {
                use crate::schema::sqlite::human_events as $table;
                let $conn = &mut *super::sqlite_conn(p)?;
                $body
            }
            #[cfg(feature = "postgres")]
            DbPool::Postgres(p) => {
                use crate::schema::pg::human_events as $table;
                let $conn = &mut *super::pg_conn(p)?;
                $body
            }
        }
    };
}
impl DbPool {
    pub(crate) fn human_events(&self) -> QueryResult<Vec<Event>> {
        using!(
            self,
            c,
            e,
            e::table
                .order(e::revision.asc())
                .select((e::revision, e::kind, e::ticket, e::details))
                .load(c)
        )
    }
    pub(crate) fn human_evidence(&self, ticket: &str) -> QueryResult<Vec<u8>> {
        using!(
            self,
            c,
            e,
            e::table
                .filter(e::ticket.eq(ticket))
                .filter(e::kind.eq_any(["answer", "import"]))
                .select(e::evidence)
                .first::<Option<Vec<u8>>>(c)?
                .ok_or(diesel::result::Error::NotFound)
        )
    }
    fn append_human(
        &self,
        revision: i64,
        kind: &str,
        ticket: &str,
        details: &[u8],
        evidence: Option<&[u8]>,
    ) -> QueryResult<usize> {
        using!(
            self,
            c,
            e,
            diesel::insert_into(e::table)
                .values((
                    e::revision.eq(revision + 1),
                    e::kind.eq(kind),
                    e::ticket.eq(ticket),
                    e::details.eq(details),
                    e::evidence.eq(evidence)
                ))
                .execute(c)
        )
    }
    // A local response and all verified ancestors commit together. The revision
    // primary key prevents an append against a stale policy or invitation.
    pub(crate) fn record_answers(
        &self,
        revision: i64,
        imported: &[VerifiedAnswer],
        local: Option<&VerifiedAnswer>,
    ) -> QueryResult<()> {
        if imported.is_empty() && local.is_none() {
            return Ok(());
        }
        using!(
            self,
            conn,
            e,
            conn.transaction(|conn| {
                for (index, answer) in imported.iter().chain(local).enumerate() {
                    diesel::insert_into(e::table)
                        .values((
                            e::revision.eq(revision + 1 + index as i64),
                            e::kind.eq(if index < imported.len() {
                                "import"
                            } else {
                                "answer"
                            }),
                            e::ticket.eq(answer.ticket()),
                            e::details.eq(answer.summary()),
                            e::evidence.eq(Some(answer.evidence())),
                        ))
                        .execute(conn)?;
                }
                Ok(())
            })
        )
    }
    pub(crate) fn record_request(
        &self,
        revision: i64,
        ticket: &str,
        details: &[u8],
    ) -> QueryResult<usize> {
        self.append_human(revision, "request", ticket, details, None)
    }
    pub(crate) fn withdraw_request(&self, revision: i64, ticket: &str) -> QueryResult<usize> {
        self.append_human(revision, "withdraw", ticket, &[], None)
    }
    pub(crate) fn record_decision(&self, revision: i64, details: &[u8]) -> QueryResult<usize> {
        self.append_human(revision, "decision", "", details, None)
    }
}
