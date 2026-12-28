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
                .filter(e::kind.eq("answer"))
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
    pub(crate) fn record_answer(
        &self,
        revision: i64,
        answer: VerifiedAnswer,
    ) -> QueryResult<usize> {
        self.append_human(
            revision,
            "answer",
            answer.ticket(),
            answer.summary(),
            Some(answer.evidence()),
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
