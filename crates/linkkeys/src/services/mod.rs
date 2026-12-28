pub mod account;
pub mod act_as;
pub mod admin;
pub mod app_access;
pub mod application_claims;
pub mod application_keys;
pub mod applications;
pub mod attestation;
pub mod auth;
pub mod authorization;
pub mod browser_session;
pub mod callback_url;
pub mod device;
pub mod domain_keys;
pub(crate) mod errors;
pub mod handshake;
pub mod hello;
pub mod human;
pub mod local_rp;
pub mod notification;
pub mod ops;
pub mod password;
pub mod pins;
pub mod pq_migration;
pub mod pubkey_cache;
pub mod public_ratelimit;
pub mod ratelimit;
pub mod recovery;
pub mod revocations;
pub mod rp_cache;
pub mod rp_claim_check;
pub mod saved_approvals;
pub mod self_service;
pub mod signature_upgrade;
pub mod signup;
pub mod ui;
pub mod verification;
pub mod warm_signer;

fn claim_conflict(
    err: &diesel::result::Error,
) -> Option<liblinkkeys::generated::services::ServiceError> {
    let diesel::result::Error::DatabaseError(_, info) = err else {
        return None;
    };
    let message = match info.message() {
        "Duplicate active claims" => "Resolve duplicate values before enabling uniqueness",
        "Claim value already in use" => "Another account already uses that claim value",
        _ => return None,
    };
    Some(liblinkkeys::generated::services::ServiceError {
        code: 409,
        message: message.into(),
    })
}
