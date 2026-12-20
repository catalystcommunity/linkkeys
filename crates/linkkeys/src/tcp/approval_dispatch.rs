//! CSIL-RPC dispatch for saved approvals (consent grants). Each function
//! decodes the payload, calls `crate::services::saved_approvals`, and encodes
//! the response.

use super::{error_response, ok_response, service_error_response};
use crate::db::models::User;
use crate::db::DbPool;
use crate::services::saved_approvals as svc;
use liblinkkeys::generated::codec;

fn invalid_payload(e: impl std::fmt::Display) -> Vec<u8> {
    error_response(2, &format!("Invalid payload: {e}"))
}

/// `Admin` operations for saved approvals. `None` when `op` is not one of
/// them.
pub(super) fn admin(op: &str, payload: &[u8], db_pool: &DbPool, caller: &User) -> Option<Vec<u8>> {
    let now = liblinkkeys::timestamp::now_whole_milliseconds();
    let response = match op {
        "list-user-saved-approvals" => {
            match codec::decode_list_user_saved_approvals_request(payload) {
                Ok(request) => match svc::admin_list_user_saved_approvals(db_pool, request, now) {
                    Ok(resp) => ok_response(codec::encode_list_saved_approvals_response(&resp)),
                    Err(e) => service_error_response(e),
                },
                Err(e) => invalid_payload(e),
            }
        }
        "revoke-user-saved-approval" => {
            match codec::decode_revoke_user_saved_approval_request(payload) {
                Ok(request) => {
                    match svc::admin_revoke_user_saved_approval(db_pool, caller, request, now) {
                        Ok(resp) => {
                            ok_response(codec::encode_revoke_saved_approval_response(&resp))
                        }
                        Err(e) => service_error_response(e),
                    }
                }
                Err(e) => invalid_payload(e),
            }
        }
        _ => return None,
    };
    Some(response)
}

/// `Account` operations for saved approvals. `None` when `op` is not one of
/// them.
pub(super) fn account(op: &str, payload: &[u8], db_pool: &DbPool, user: &User) -> Option<Vec<u8>> {
    let now = liblinkkeys::timestamp::now_whole_milliseconds();
    let response = match op {
        // The request is empty, so the payload is not read. Other `Account`
        // operations with an empty request do the same.
        "list-saved-approvals" => match svc::list_saved_approvals(db_pool, user, now) {
            Ok(resp) => ok_response(codec::encode_list_saved_approvals_response(&resp)),
            Err(e) => service_error_response(e),
        },
        "revoke-saved-approval" => match codec::decode_revoke_saved_approval_request(payload) {
            Ok(request) => {
                match svc::revoke_saved_approval(db_pool, user, &request.approval_id, now) {
                    Ok(resp) => ok_response(codec::encode_revoke_saved_approval_response(&resp)),
                    Err(e) => service_error_response(e),
                }
            }
            Err(e) => invalid_payload(e),
        },
        _ => return None,
    };
    Some(response)
}
