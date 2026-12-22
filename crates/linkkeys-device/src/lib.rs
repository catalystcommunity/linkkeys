//! Device enrollment, client side: sign in to LinkKeys without a browser.
//!
//! A device makes a new ML-DSA-65 key pair for each enrollment and enrolls the
//! public key for one account at the home domain of the account. The home
//! domain returns a signed enrollment record. After enrollment the device
//! signs short device proofs, and the home domain accepts a proof as a
//! sign-in.
//!
//! This crate is the first part of the device SDK in
//! `docs/device-enrollment-and-attestation.md` §7.1:
//!
//! - Software keys only (`protection = software`). The key file is encrypted
//!   with a passphrase, or (explicit opt-out) not encrypted.
//! - A library only. There is no device agent process and no hardware key
//!   store.
//!
//! The pure rules (encoding, signatures, proof checks) are in
//! [`liblinkkeys::device`]. This crate adds the enrollment store on disk and
//! the calls to the home domain.
//!
//! # Transport
//!
//! The crate has no network code. The caller gives a [`Transport`] that sends
//! one CSIL-RPC call (service, operation, CBOR payload) to the home domain and
//! returns the CBOR response with the name of its output arm ([`Reply`]).
//! The `linkkeys` CLI uses its TCP client, with TLS pinned to the
//! fingerprints that the domain publishes in DNS.
//!
//! # What this crate checks
//!
//! [`enroll`] checks the returned enrollment record before it saves it: the
//! record must be for the new key, for the requested domain, with the
//! `software` protection, and its `device_key_id` must be the key
//! fingerprint. When the caller also gives the keys of the home domain, the
//! signature of the domain on the record is checked too. Without those keys
//! the signature is NOT checked; then the record is only as trustworthy as
//! the transport (for the CLI: TLS pinned to the DNS fingerprints).
//!
//! [`enrollment_status`] checks the same way: the fields always, the
//! signature only when keys are given.
//!
//! # Before a sign-in at an application
//!
//! [`UnlockedDevice::authorize`] signs any signed request that it gets. A
//! client must show the user what the request asks for and get a yes first.
//! [`describe_sign_in_request`] decodes the request into the facts to show
//! (the relying party, the application, the callback host, the claims), with
//! each text made safe to show.

mod client;
mod error;
mod key;
mod sign_in_request;
mod store;

pub use client::{
    enroll, enrollment_status, EnrollOptions, EnrollmentStatusInfo, KeyProtection, UnlockedDevice,
    OP_AUTHORIZE, OP_CREATE_ENROLLMENT_TOKEN, OP_ENROLL, OP_GET_ENROLLMENT_STATUS, OP_UNENROLL,
    SERVICE, VARIANT_AUTHORIZE_REFUSAL, VARIANT_AUTHORIZE_RESPONSE,
};
pub use error::{Error, TransportError};
pub use liblinkkeys::generated::types::DeviceAuthorizeRefusalCode;
pub use sign_in_request::{
    describe_sign_in_request, SignInRequestDescription, MAX_CLAIMS_SHOWN, MAX_FIELD_CHARS,
    MAX_HOST_CHARS,
};
pub use store::{normalize_domain, DeviceStore, Enrollment, DEVICE_DIR_ENV};

/// The success reply of one CSIL-RPC call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    /// The CSIL type name of the output arm that `payload` holds, from the
    /// `variant` field of the CSIL-RPC response. An operation with more than
    /// one output arm (for example `Device/authorize`) always names it. For
    /// an operation with one output type it can be `None`.
    pub variant: Option<String>,
    /// The CBOR encoding of the response.
    pub payload: Vec<u8>,
}

impl Reply {
    /// A reply that does not name its output arm.
    pub fn untyped(payload: Vec<u8>) -> Self {
        Self {
            variant: None,
            payload,
        }
    }

    /// A reply that names its output arm.
    pub fn typed(variant: &str, payload: Vec<u8>) -> Self {
        Self {
            variant: Some(variant.to_string()),
            payload,
        }
    }
}

/// Sends one CSIL-RPC call to the home domain.
///
/// `payload` is the CBOR encoding of the request. On success (RPC status Ok)
/// the result is the [`Reply`]: the payload and the name of its output arm.
/// A correctable refusal that CSIL declares as an output arm (for example
/// `DeviceAuthorizeRefusal`) is a success reply with that arm name. On any
/// other refusal the error keeps the status and the message of the server.
pub trait Transport {
    fn call(&self, service: &str, op: &str, payload: Vec<u8>) -> Result<Reply, TransportError>;
}

impl<T: Transport + ?Sized> Transport for &T {
    fn call(&self, service: &str, op: &str, payload: Vec<u8>) -> Result<Reply, TransportError> {
        (**self).call(service, op, payload)
    }
}
