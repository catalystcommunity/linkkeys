//! CSIL-RPC dispatch for application claims. Each function decodes the
//! payload, calls `crate::services::application_claims`, and encodes the
//! response.

use liblinkkeys::generated::codec;

use super::{error_response, ok_response, service_error_response, OutboundCtx};
use crate::db::models::User;
use crate::db::DbPool;
use crate::services::application_claims as svc;

fn invalid(e: liblinkkeys::generated::CsilCborError) -> Vec<u8> {
    error_response(2, &format!("Invalid payload: {e}"))
}

fn now() -> time::OffsetDateTime {
    liblinkkeys::timestamp::now_whole_milliseconds()
}

/// Decode `$payload` with `$decode`, run `$call` on the request, and encode
/// the result with `$encode`.
macro_rules! op {
    ($payload:expr, $decode:path, |$req:ident| $call:expr, $encode:path) => {{
        let $req = match $decode($payload) {
            Ok(r) => r,
            Err(e) => return Some(invalid(e)),
        };
        Some(match $call {
            Ok(response) => ok_response($encode(&response)),
            Err(e) => service_error_response(e),
        })
    }};
}

/// `Admin` operations for application claims. `None` when `op` is not one of
/// them, so the caller continues with the other `Admin` operations. The
/// caller has checked the relation that each operation needs.
pub(super) fn admin(op: &str, payload: &[u8], db_pool: &DbPool, caller: &User) -> Option<Vec<u8>> {
    match op {
        "list-application-claim-types" => op!(
            payload,
            codec::decode_empty_request,
            |_req| svc::list_claim_types(db_pool),
            codec::encode_list_application_claim_types_response
        ),
        "set-application-claim-type" => op!(
            payload,
            codec::decode_set_application_claim_type_request,
            |req| svc::set_claim_type(db_pool, req),
            codec::encode_set_application_claim_type_response
        ),
        "remove-application-claim-type" => op!(
            payload,
            codec::decode_remove_application_claim_type_request,
            |req| svc::remove_claim_type(db_pool, req),
            codec::encode_remove_application_claim_type_response
        ),
        "list-application-claims" => op!(
            payload,
            codec::decode_list_application_claims_request,
            |req| svc::admin_list_claims(db_pool, req, now()),
            codec::encode_list_application_claims_response
        ),
        "set-application-claim" => op!(
            payload,
            codec::decode_set_application_claim_request,
            |req| svc::admin_set_claim(db_pool, caller, req, now()),
            codec::encode_set_application_claim_response
        ),
        "remove-application-claim" => op!(
            payload,
            codec::decode_remove_application_claim_request,
            |req| svc::admin_remove_claim(db_pool, caller, req),
            codec::encode_remove_application_claim_response
        ),
        _ => None,
    }
}

/// `Account` operations for application claims. `None` when `op` is not one
/// of them. `user` is the authenticated account.
pub(super) fn account(op: &str, payload: &[u8], db_pool: &DbPool, user: &User) -> Option<Vec<u8>> {
    match op {
        "list-application-claim-types" => op!(
            payload,
            codec::decode_empty_request,
            |_req| svc::list_claim_types(db_pool),
            codec::encode_list_application_claim_types_response
        ),
        "list-my-application-claims" => op!(
            payload,
            codec::decode_list_my_application_claims_request,
            |req| svc::list_my_claims(db_pool, user, req, now()),
            codec::encode_list_application_claims_response
        ),
        "set-my-application-claim" => op!(
            payload,
            codec::decode_set_my_application_claim_request,
            |req| svc::set_my_claim(db_pool, user, req, now()),
            codec::encode_set_application_claim_response
        ),
        "remove-my-application-claim" => op!(
            payload,
            codec::decode_remove_my_application_claim_request,
            |req| svc::remove_my_claim(db_pool, user, req),
            codec::encode_remove_application_claim_response
        ),
        _ => None,
    }
}

/// The `ApplicationClaims` service.
pub(super) fn public(op: &str, payload: &[u8], db_pool: &DbPool) -> Vec<u8> {
    match op {
        "get-claims" => {
            let request = match codec::decode_signed_application_claims_request(payload) {
                Ok(r) => r,
                Err(e) => return invalid(e),
            };
            match svc::get_claims(db_pool, request, now()) {
                Ok(response) => ok_response(codec::encode_application_claims_response(&response)),
                Err(e) => service_error_response(e),
            }
        }
        _ => error_response(
            3,
            &format!("Unknown service/operation: ApplicationClaims/{op}"),
        ),
    }
}

/// `Rp/verify-application-claims`. The caller holds an API key and the
/// `api_access` relation. Like the other `Rp` operations, the account rate
/// limit applies and the use is counted.
pub(super) fn rp_verify(
    payload: &[u8],
    db_pool: &DbPool,
    outbound: Option<&OutboundCtx>,
    caller: &User,
) -> Vec<u8> {
    const OP: &str = "verify-application-claims";
    let limits = match db_pool.account_limits(&caller.id) {
        Ok(l) => l,
        Err(e) => {
            log::error!("reading account limits failed: {e}");
            return error_response(4, "could not read the account limits");
        }
    };
    if !crate::services::applications::account_request_allowed(&limits, &caller.id) {
        crate::services::applications::record_usage(&caller.id, OP, false);
        return error_response(
            6,
            "This account is over its request rate. Wait and try again",
        );
    }
    let (response, succeeded) = rp_verify_op(payload, db_pool, outbound);
    crate::services::applications::record_usage(&caller.id, OP, succeeded);
    response
}

fn rp_verify_op(
    payload: &[u8],
    db_pool: &DbPool,
    outbound: Option<&OutboundCtx>,
) -> (Vec<u8>, bool) {
    let request = match codec::decode_rp_verify_application_claims_request(payload) {
        Ok(r) => r,
        Err(e) => return (invalid(e), false),
    };
    // A signing domain whose keys are not cached needs an onward
    // server-to-server call, so this needs the outbound context.
    let Some(ctx) = outbound else {
        return (
            error_response(4, "operation unavailable on this carrier"),
            false,
        );
    };
    match svc::rp_verify_claims(db_pool, ctx.net, ctx.rt, request) {
        Ok(response) => (
            ok_response(codec::encode_rp_verify_claims_response(&response)),
            true,
        ),
        Err(e) => (service_error_response(e), false),
    }
}
