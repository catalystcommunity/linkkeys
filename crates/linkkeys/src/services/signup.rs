//! Browser registration. An unconfirmed address permits delivery of a reset
//! challenge, but cannot satisfy a request for a verified claim.
use super::{admin, domain_keys, password, ratelimit::RateLimiter, verification};
use crate::db::DbPool;
use liblinkkeys::generated::{services::ServiceError, types::SignupRequest};
use std::sync::{LazyLock, Mutex};

static LIMIT: LazyLock<RateLimiter> =
    LazyLock::new(|| RateLimiter::new(5., 1. / 60., 4096, 30., 1.));
// Limit concurrent password and key derivation on small machines.
static REGISTRATION: Mutex<()> = Mutex::new(());

pub fn enabled() -> bool {
    password::authentication_enabled() && std::env::var("ENABLE_SIGNUP").as_deref() == Ok("true")
}

fn error(code: i32, message: &str) -> ServiceError {
    ServiceError {
        code,
        message: message.into(),
    }
}

pub fn register(pool: &DbPool, req: SignupRequest, source: &str) -> Result<(), ServiceError> {
    if !enabled() {
        return Err(error(403, "Registration is disabled"));
    }
    if !LIMIT.check(source) {
        return Err(error(429, "Too many registrations. Try again later"));
    }
    admin::validate_username(&req.username)?;
    password::validate(&req.password)?;
    let name = admin::clean_display_name(&req.display_name)?;
    let email = verification::normalize_email(&req.email)?;
    let internal = || error(500, "Cannot create this account");
    let duplicate = || error(409, "This email address is already in use on this domain");
    let _permit = REGISTRATION
        .try_lock()
        .map_err(|_| error(429, "Registration is busy. Try again"))?;
    let secret = std::env::var("DOMAIN_KEY_PASSPHRASE").map_err(|_| internal())?;
    let hash = password::hash_for_storage(&req.password)?;
    let keys = domain_keys::SIGNING_KEY_YEARS
        .into_iter()
        .map(|years| domain_keys::new_signing_key(&secret, years))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| internal())?;
    pool.register_person(&req.username, &name, &email, &hash, &keys)
        .map_err(|e| match e {
            diesel::result::Error::DatabaseError(_, ref info)
                if info.message().contains("Claim value already in use") =>
            {
                duplicate()
            }
            diesel::result::Error::DatabaseError(
                diesel::result::DatabaseErrorKind::UniqueViolation,
                _,
            ) => error(409, "This username is unavailable"),
            _ => internal(),
        })
}
