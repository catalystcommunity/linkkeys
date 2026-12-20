//! CSIL-RPC dispatch for device enrollment. Each function decodes the
//! payload, calls `crate::services::device`, and encodes the response.

use super::{error_response, ok_response, service_error_response, variant_response, OutboundCtx};
use crate::db::models::User;
use crate::db::DbPool;
use crate::services::device as svc;
use liblinkkeys::generated::codec;

fn invalid_payload(e: impl std::fmt::Display) -> Vec<u8> {
    error_response(2, &format!("Invalid payload: {e}"))
}

/// `Admin` operations for devices. `None` when `op` is not one of them.
pub(super) fn admin(op: &str, payload: &[u8], db_pool: &DbPool, caller: &User) -> Option<Vec<u8>> {
    let now = liblinkkeys::timestamp::now_whole_milliseconds();
    let response = match op {
        "list-user-devices" => match codec::decode_list_user_devices_request(payload) {
            Ok(request) => match svc::admin_list_user_devices(db_pool, request) {
                Ok(resp) => ok_response(codec::encode_list_devices_response(&resp)),
                Err(e) => service_error_response(e),
            },
            Err(e) => invalid_payload(e),
        },
        "revoke-user-device" => match codec::decode_revoke_user_device_request(payload) {
            Ok(request) => match svc::admin_revoke_user_device(
                db_pool,
                &svc::RevokeActor::Account(&caller.id),
                request,
                now,
            ) {
                Ok(resp) => ok_response(codec::encode_revoke_device_response(&resp)),
                Err(e) => service_error_response(e),
            },
            Err(e) => invalid_payload(e),
        },
        _ => return None,
    };
    Some(response)
}

/// `Account` operations for devices. `None` when `op` is not one of them.
pub(super) fn account(op: &str, payload: &[u8], db_pool: &DbPool, user: &User) -> Option<Vec<u8>> {
    let now = liblinkkeys::timestamp::now_whole_milliseconds();
    let response = match op {
        "create-device-enrollment-token" => {
            match codec::decode_create_device_enrollment_token_request(payload) {
                Ok(request) => match svc::create_enrollment_token(db_pool, user, request, now) {
                    Ok(resp) => {
                        ok_response(codec::encode_create_device_enrollment_token_response(&resp))
                    }
                    Err(e) => service_error_response(e),
                },
                Err(e) => invalid_payload(e),
            }
        }
        // The request is empty, so the payload is not read. Other `Account`
        // operations with an empty request do the same.
        "list-devices" => match svc::list_devices(db_pool, user) {
            Ok(resp) => ok_response(codec::encode_list_devices_response(&resp)),
            Err(e) => service_error_response(e),
        },
        "revoke-device" => match codec::decode_revoke_device_request(payload) {
            Ok(request) => match svc::revoke_device(db_pool, user, &request, now) {
                Ok(resp) => ok_response(codec::encode_revoke_device_response(&resp)),
                Err(e) => service_error_response(e),
            },
            Err(e) => invalid_payload(e),
        },
        _ => return None,
    };
    Some(response)
}

/// The `Device` service. The caller already applied the public-read limit.
/// `outbound` is needed by `authorize`, which checks the application's
/// signed request against the application's domain.
pub(super) fn device(
    op: &str,
    payload: &[u8],
    db_pool: &DbPool,
    outbound: Option<&OutboundCtx>,
) -> Vec<u8> {
    let now = liblinkkeys::timestamp::now_whole_milliseconds();
    match op {
        "enroll" => {
            let request = match codec::decode_enroll_device_request(payload) {
                Ok(request) => request,
                Err(e) => return invalid_payload(e),
            };
            match svc::enroll(db_pool, request, now) {
                Ok(resp) => ok_response(codec::encode_enroll_device_response(&resp)),
                Err(e) => service_error_response(e),
            }
        }
        "create-enrollment-token" => {
            let request = match codec::decode_device_create_enrollment_token_request(payload) {
                Ok(request) => request,
                Err(e) => return invalid_payload(e),
            };
            let label = request.label.as_deref();
            let auth = match svc::authenticate_device(
                db_pool,
                &request.proof,
                svc::OP_CREATE_ENROLLMENT_TOKEN,
                svc::create_enrollment_token_challenge_body(label),
                now,
            ) {
                Ok(auth) => auth,
                Err(e) => return service_error_response(e),
            };
            match svc::device_create_enrollment_token(db_pool, &auth, label, now) {
                Ok(resp) => {
                    ok_response(codec::encode_create_device_enrollment_token_response(&resp))
                }
                Err(e) => service_error_response(e),
            }
        }
        "unenroll" => {
            let request = match codec::decode_device_unenroll_request(payload) {
                Ok(request) => request,
                Err(e) => return invalid_payload(e),
            };
            let auth =
                match svc::authenticate_device(db_pool, &request.proof, svc::OP_UNENROLL, &[], now)
                {
                    Ok(auth) => auth,
                    Err(e) => return service_error_response(e),
                };
            match svc::unenroll(db_pool, &auth, now) {
                Ok(resp) => ok_response(codec::encode_device_unenroll_response(&resp)),
                Err(e) => service_error_response(e),
            }
        }
        "get-enrollment-status" => {
            let request = match codec::decode_get_device_enrollment_status_request(payload) {
                Ok(request) => request,
                Err(e) => return invalid_payload(e),
            };
            match svc::get_enrollment_status(db_pool, request, now) {
                Ok(resp) => ok_response(codec::encode_signed_device_enrollment_status(&resp)),
                Err(e) => service_error_response(e),
            }
        }
        "authorize" => {
            let request = match codec::decode_device_authorize_request(payload) {
                Ok(request) => request,
                Err(e) => return invalid_payload(e),
            };
            let Some(ctx) = outbound else {
                return error_response(4, "operation unavailable on this carrier");
            };
            // The device proof is checked first. It is local and cheap, so a
            // caller without an enrolled device cannot make this server
            // fetch the keys of an application.
            let auth = match svc::authenticate_device(
                db_pool,
                &request.proof,
                svc::OP_AUTHORIZE,
                request.signed_request.as_bytes(),
                now,
            ) {
                Ok(auth) => auth,
                Err(e) => return service_error_response(e),
            };
            let nonces = crate::web::nonce_store::NonceStore::new(
                db_pool.clone(),
                std::time::Duration::from_secs(300),
            );
            match ctx.rt.block_on(crate::web::device_login::authorize(
                db_pool,
                ctx.net,
                &nonces,
                &auth,
                &request.signed_request,
            )) {
                Ok(Ok(resp)) => variant_response(
                    "DeviceAuthorizeResponse",
                    codec::encode_device_authorize_response(&resp),
                ),
                // A refusal the user can correct is a typed reply, not a
                // transport error, so a client reads the code and not text.
                Ok(Err(refusal)) => variant_response(
                    "DeviceAuthorizeRefusal",
                    codec::encode_device_authorize_refusal(&refusal),
                ),
                Err(e) => service_error_response(e),
            }
        }
        _ => error_response(3, &format!("Unknown service/operation: Device/{op}")),
    }
}
