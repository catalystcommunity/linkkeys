//! The public-read rate limit on the `Device` service.
//!
//! The limiter is one process-wide value. It reads its settings from the
//! environment one time, at first use. The other device tests set a very
//! high limit, so they cannot test it. This file is a separate test binary
//! (a separate process) with a low limit and only one test. Thus the low
//! limit cannot make another test fail.

use crate::common;

use std::sync::atomic::AtomicBool;
use std::sync::Arc;

fn call(pool: &linkkeys::db::DbPool, op: &str, source: &str) -> (i64, String) {
    let request = csilgen_transport::rpc::RpcRequest::new("Device", op, Vec::new())
        .encode()
        .unwrap();
    let ready = Arc::new(AtomicBool::new(true));
    let bytes = linkkeys::tcp::dispatch_envelope_with_browser(&request, &ready, pool, None, source);
    let response = csilgen_transport::rpc::RpcResponse::decode(&bytes).unwrap();
    (response.status.code(), response.error.unwrap_or_default())
}

#[test]
fn device_operations_pass_the_public_read_limit() {
    // Before the first use of the limiter in this process.
    std::env::set_var("PUBLIC_READ_BURST", "2");
    std::env::set_var("PUBLIC_READ_RATE_PER_MINUTE", "1");
    let pool = common::create_test_pool();
    let unavailable = csilgen_transport::Status::Unavailable.code();

    // An unknown operation does no work, so only the limiter decides. The
    // first two calls get past it.
    for _ in 0..2 {
        let (status, message) = call(&pool, "no-such-operation", "198.51.100.7");
        assert_ne!(status, unavailable, "{message}");
    }
    // The third call from the same source is limited, for every `Device`
    // operation.
    for op in ["get-enrollment-status", "enroll", "no-such-operation"] {
        let (status, message) = call(&pool, op, "198.51.100.7");
        assert_eq!(status, unavailable, "{op}: {message}");
        assert!(message.contains("Rate limited"), "{op}: {message}");
    }
    // Another source has its own budget.
    let (status, message) = call(&pool, "no-such-operation", "198.51.100.8");
    assert_ne!(status, unavailable, "{message}");
}
