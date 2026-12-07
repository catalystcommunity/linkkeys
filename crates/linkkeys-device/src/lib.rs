//! Device enrollment, client side: sign in to LinkKeys without a browser.
//!
//! A device makes a new Ed25519 key pair for each enrollment and enrolls the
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
//! returns the CBOR response. The `linkkeys` CLI uses its TCP client, with TLS
//! pinned to the fingerprints that the domain publishes in DNS.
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

mod client;
mod error;
mod key;
mod store;

pub use client::{
    enroll, enrollment_status, EnrollOptions, EnrollmentStatusInfo, KeyProtection, UnlockedDevice,
    OP_AUTHORIZE, OP_CREATE_ENROLLMENT_TOKEN, OP_ENROLL, OP_GET_ENROLLMENT_STATUS, OP_UNENROLL,
    SERVICE,
};
pub use error::{Error, TransportError};
pub use store::{normalize_domain, DeviceStore, Enrollment, DEVICE_DIR_ENV};

/// Sends one CSIL-RPC call to the home domain.
///
/// `payload` is the CBOR encoding of the request. On success the result is
/// the CBOR encoding of the response. On a refusal the error keeps the status
/// and the message of the server.
pub trait Transport {
    fn call(&self, service: &str, op: &str, payload: Vec<u8>) -> Result<Vec<u8>, TransportError>;
}

impl<T: Transport + ?Sized> Transport for &T {
    fn call(&self, service: &str, op: &str, payload: Vec<u8>) -> Result<Vec<u8>, TransportError> {
        (**self).call(service, op, payload)
    }
}
