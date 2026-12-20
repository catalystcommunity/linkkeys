//! What a signed request of an application asks for. A client shows these
//! facts to the user, and the user says yes, before the device signs the
//! request ([`crate::UnlockedDevice::authorize`]).
//!
//! The device signs any signed request that it gets. Without a check by the
//! user, an attacker can start a sign-in at an application, give the signed
//! request to the owner of a device, and get back a sign-in to that
//! application as the owner.

use crate::Error;
use liblinkkeys::display_text::for_display;
use liblinkkeys::generated::types::RequestedClaim;

/// The longest text of one field, in characters. A longer text ends in `…`.
pub const MAX_FIELD_CHARS: usize = 128;

/// The most claim types in each list of a [`SignInRequestDescription`].
pub const MAX_CLAIMS_SHOWN: usize = 32;

/// The facts of a signed request that a user must check before the device
/// signs it.
///
/// The values come from the request as the application sent it. They are
/// NOT verified here: the device does not have the keys of the application.
/// The home domain verifies the signature of the application before it signs
/// the user in. A request with a bad signature fails there.
///
/// Each text is safe to show: control characters, line separators, and
/// bidirectional controls are removed, and each text has at most
/// [`MAX_FIELD_CHARS`] characters. A text can be empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignInRequestDescription {
    /// The domain of the relying party that signed the request.
    pub relying_party: String,
    /// The name of the application, as the application gives it.
    pub application_name: String,
    /// The id of the application at its relying party.
    pub application_id: String,
    /// The domain of the application account.
    pub application_domain: String,
    /// The host (and port, if the URL has one) of the callback URL. The home
    /// domain sends the sign-in to this URL.
    pub callback_host: String,
    /// The claim types that the application requires. At most
    /// [`MAX_CLAIMS_SHOWN`].
    pub required_claims: Vec<String>,
    /// The claim types that the application asks for as optional. At most
    /// [`MAX_CLAIMS_SHOWN`].
    pub optional_claims: Vec<String>,
    /// The number of claim types that the two lists do not show, because a
    /// list has more than [`MAX_CLAIMS_SHOWN`].
    pub claims_not_shown: usize,
}

/// Decode `signed_request` (the URL-parameter form of a `SignedAuthRequest`)
/// and describe it. No network, no key, no signature check (see
/// [`SignInRequestDescription`]).
pub fn describe_sign_in_request(signed_request: &str) -> Result<SignInRequestDescription, Error> {
    let invalid = |reason: String| Error::InvalidSignedRequest(reason);
    let signed = liblinkkeys::encoding::signed_auth_request_from_url_param(signed_request.trim())
        .map_err(|e| invalid(e.to_string()))?;
    let request = liblinkkeys::generated::decode_auth_request(&signed.request)
        .map_err(|e| invalid(e.to_string()))?;
    let text = |s: &str| for_display(s, MAX_FIELD_CHARS);
    let mut claims_not_shown = 0;
    let mut list = |claims: &[RequestedClaim]| {
        claims_not_shown += claims.len().saturating_sub(MAX_CLAIMS_SHOWN);
        claims
            .iter()
            .take(MAX_CLAIMS_SHOWN)
            .map(|c| text(&c.claim_type))
            .collect::<Vec<_>>()
    };
    let (required_claims, optional_claims) = match &request.requested_claims {
        Some(claims) => (list(&claims.required), list(&claims.optional)),
        None => (Vec::new(), Vec::new()),
    };
    Ok(SignInRequestDescription {
        relying_party: text(&request.relying_party),
        application_name: text(&request.application.display_name),
        application_id: text(&request.application.application.application_id),
        application_domain: text(&request.application.application.subject_domain),
        callback_host: text(&callback_host(&request.callback_url)),
        required_claims,
        optional_claims,
        claims_not_shown,
    })
}

/// The host of `url`, with the port if the URL has one, in lower case. The
/// user information (`name@`) is not part of the host: in
/// `https://bank.example@evil.example/`, the host is `evil.example`.
fn callback_host(url: &str) -> String {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = rest.split(['/', '?', '#', '\\']).next().unwrap_or_default();
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    host.to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn callback_host_is_the_host_after_the_user_information() {
        for (url, host) in [
            ("https://App.Example/cb?x=1", "app.example"),
            ("https://app.example:8443/cb", "app.example:8443"),
            ("https://bank.example@evil.example/cb", "evil.example"),
            ("https://a@b@evil.example/cb", "evil.example"),
            ("https://evil.example\\@bank.example/", "evil.example"),
            ("https://app.example#frag", "app.example"),
            ("app.example/cb", "app.example"),
            ("", ""),
        ] {
            assert_eq!(callback_host(url), host, "{url}");
        }
    }

    #[test]
    fn a_request_that_does_not_decode_is_refused() {
        for text in ["", "not base64 !", "AAAA"] {
            assert!(
                matches!(
                    describe_sign_in_request(text),
                    Err(Error::InvalidSignedRequest(_))
                ),
                "{text:?}"
            );
        }
    }
}
