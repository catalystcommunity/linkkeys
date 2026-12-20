//! Errors. No variant holds a private key, a passphrase, a token, or a proof,
//! so the text is safe to print and to log.

use std::fmt;
use std::path::PathBuf;

/// A failed call through a [`crate::Transport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportError {
    /// The server answered with a status that is not success. `status` is the
    /// CSIL-RPC wire status (for example 4 for forbidden). `message` is the
    /// text of the server.
    Server { status: i32, message: String },
    /// The call did not get an answer: connection, TLS, or framing failed.
    Failed(String),
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            TransportError::Server { status, message } => {
                write!(
                    f,
                    "the server refused the request (status {status}): {message}"
                )
            }
            TransportError::Failed(message) => write!(f, "the request failed: {message}"),
        }
    }
}

impl std::error::Error for TransportError {}

/// Why a device operation failed.
#[derive(Debug)]
pub enum Error {
    /// A file operation failed. `what` tells what the operation was.
    Io {
        what: String,
        path: PathBuf,
        source: std::io::Error,
    },
    /// The store or a file in it can be read or written by other users. The
    /// store refuses to use it.
    InsecurePermissions { path: PathBuf, mode: u32 },
    /// A file in the store is not in the expected format.
    CorruptStore { path: PathBuf, reason: String },
    /// No default store location is known (no home directory).
    NoStoreLocation,
    /// The domain name is not valid.
    InvalidDomain(String),
    /// The store has no enrollment for this domain and account.
    NotFound { domain: String, account_id: String },
    /// The store already has an enrollment for this domain and account. The
    /// home domain enrolled the new key; `rolled_back` is true when the new
    /// enrollment was ended again at the home domain.
    AlreadyEnrolled {
        domain: String,
        account_id: String,
        rolled_back: bool,
    },
    /// The key file is encrypted and no passphrase was given.
    PassphraseRequired,
    /// The passphrase is empty.
    EmptyPassphrase,
    /// The passphrase did not decrypt the key file.
    WrongPassphrase,
    /// The private key does not match the public key of the enrollment.
    KeyMismatch,
    /// The enrollment record or status from the home domain is not the one
    /// that was asked for, or its signature did not verify.
    UntrustedResponse(String),
    /// A device structure did not sign, encode, or decode.
    Device(liblinkkeys::device::DeviceError),
    /// A CBOR payload did not encode or decode.
    Codec(String),
    /// The signed request of an application does not decode. Nothing was
    /// signed and nothing was sent.
    InvalidSignedRequest(String),
    /// The home domain refused a device sign-in at an application with a
    /// `DeviceAuthorizeRefusal`, and the user must sign in to that
    /// APPLICATION in a browser first: to approve the application
    /// (`ConsentRequired`), or because the application needs more sign-in
    /// factors than a device gives (`MoreFactorsRequired`). `code` is never
    /// `SignInRequired`; that code is [`Error::HomeSignInRequired`].
    /// `message` is the text of the server.
    BrowserSignInRequired {
        code: liblinkkeys::generated::types::DeviceAuthorizeRefusalCode,
        message: String,
    },
    /// The home domain refused a device sign-in with the refusal code
    /// `sign_in_required`: no person signed in to the HOME DOMAIN for this
    /// account in its renewal period. The user must sign in to `domain` (the
    /// home domain of the enrollment) in a browser, then try the device
    /// again. Signing in to the application does not help when the
    /// application is at another domain. `message` is the text of the server.
    HomeSignInRequired { domain: String, message: String },
    /// The call to the home domain failed.
    Transport(TransportError),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io { what, path, source } => {
                write!(f, "could not {what} {}: {source}", path.display())
            }
            Error::InsecurePermissions { path, mode } => write!(
                f,
                "{} has permissions {mode:o}; other users can read or change it. Use mode 700 \
                 for directories and 600 for files (for example: chmod -R go-rwx {})",
                path.display(),
                path.display()
            ),
            Error::CorruptStore { path, reason } => {
                write!(
                    f,
                    "{} is not a valid enrollment file: {reason}",
                    path.display()
                )
            }
            Error::NoStoreLocation => write!(
                f,
                "no home directory is known; set {} to the device store directory",
                crate::store::DEVICE_DIR_ENV
            ),
            Error::InvalidDomain(d) => write!(f, "domain name {d:?} is not valid"),
            Error::NotFound { domain, account_id } => {
                write!(
                    f,
                    "no device enrollment for account {account_id} at {domain}"
                )
            }
            Error::AlreadyEnrolled {
                domain,
                account_id,
                rolled_back,
            } => {
                write!(
                    f,
                    "this device already has an enrollment for account {account_id} at \
                     {domain}; unenroll it first"
                )?;
                if *rolled_back {
                    write!(
                        f,
                        " (the new enrollment was ended again at the home domain)"
                    )
                } else {
                    write!(
                        f,
                        " (the new enrollment could not be ended at the home domain; revoke \
                         it from the account)"
                    )
                }
            }
            Error::PassphraseRequired => {
                write!(f, "the device key is encrypted; a passphrase is required")
            }
            Error::EmptyPassphrase => write!(f, "the passphrase is empty"),
            Error::WrongPassphrase => write!(f, "the passphrase is not correct"),
            Error::KeyMismatch => write!(
                f,
                "the device private key does not match the enrolled public key"
            ),
            Error::UntrustedResponse(reason) => {
                write!(f, "the home domain response is not acceptable: {reason}")
            }
            Error::Device(e) => write!(f, "{e}"),
            Error::Codec(e) => write!(f, "CBOR error: {e}"),
            Error::InvalidSignedRequest(reason) => {
                write!(f, "the signed request is not valid: {reason}")
            }
            Error::BrowserSignInRequired { message, .. } => write!(f, "{message}"),
            Error::HomeSignInRequired { message, .. } => write!(f, "{message}"),
            Error::Transport(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io { source, .. } => Some(source),
            Error::Device(e) => Some(e),
            Error::Transport(e) => Some(e),
            _ => None,
        }
    }
}

impl From<liblinkkeys::device::DeviceError> for Error {
    fn from(e: liblinkkeys::device::DeviceError) -> Self {
        Error::Device(e)
    }
}

impl From<TransportError> for Error {
    fn from(e: TransportError) -> Self {
        Error::Transport(e)
    }
}

impl From<liblinkkeys::generated::CsilCborError> for Error {
    fn from(e: liblinkkeys::generated::CsilCborError) -> Self {
        Error::Codec(e.to_string())
    }
}
