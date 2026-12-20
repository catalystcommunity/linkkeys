//! Small `ServiceError` helpers that several services share.
//!
//! No policy and no trust decision is here. A caller gives its area (for
//! example "device enrollment") so that each log line tells which service
//! failed. Never put a secret in a context or a cause.

use liblinkkeys::generated::services::ServiceError;

use crate::db::DbPool;

/// A `ServiceError` with this code and message.
pub(crate) fn error(code: i32, message: impl Into<String>) -> ServiceError {
    ServiceError {
        code,
        message: message.into(),
    }
}

/// Log the cause with the area and the context, and answer with a flat
/// message. The caller sees only "internal error".
pub(crate) fn internal(area: &str, context: &str, cause: impl std::fmt::Display) -> ServiceError {
    log::error!("{area}: {context}: {cause}");
    error(500, "internal error")
}

/// `Ok` when `user_id` names an account, else 404 "No such user.". `area`
/// goes into the log line of a read failure.
pub(crate) fn require_user(pool: &DbPool, user_id: &str, area: &str) -> Result<(), ServiceError> {
    match pool.find_user_by_id(user_id) {
        Ok(_) => Ok(()),
        Err(diesel::result::Error::NotFound) => Err(error(404, "No such user.")),
        Err(e) => Err(internal(area, "reading the account", e)),
    }
}
