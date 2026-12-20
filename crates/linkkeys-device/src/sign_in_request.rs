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
/// Each text is safe to show: it is cleaned with
/// [`liblinkkeys::display_text::for_display`] (no control, format, or
/// bidirectional characters, no Hangul fillers, one plain space between
/// words), and each text has at most [`MAX_FIELD_CHARS`] characters. A text
/// can be empty.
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
    /// domain sends the sign-in to this URL. ASCII letters are in lower case.
    /// Each character that is not printable ASCII is shown as `\u{XXXX}`
    /// (its code point), so that a look-alike letter from a different script
    /// cannot look like a Latin letter.
    pub callback_host: String,
    /// True when the host of the callback URL has a character that is not
    /// printable ASCII, or a percent sign. The home domain uses a different
    /// form of such a name (the IDNA form, or the decoded form), so the name
    /// that the user reads is not the name that the home domain uses. A
    /// client must show a warning.
    pub callback_host_is_unusual: bool,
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
    let (callback_host, callback_host_is_unusual) = callback_host(&request.callback_url);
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
        callback_host: text(&callback_host),
        callback_host_is_unusual,
        required_claims,
        optional_claims,
        claims_not_shown,
    })
}

/// The host of `url`, with the port if the URL has one, and a flag. The user
/// information (`name@`) is not part of the host: in
/// `https://bank.example@evil.example/`, the host is `evil.example`.
///
/// ASCII letters become lower case. This crate has no IDNA code, so it does
/// not show the name in the form that the home domain uses. Instead, each
/// character that is not printable ASCII becomes `\u{XXXX}`, and the flag is
/// true. A percent sign stays, and the flag is true: the home domain decodes
/// it.
fn callback_host(url: &str) -> (String, bool) {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = rest.split(['/', '?', '#', '\\']).next().unwrap_or_default();
    let host = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let mut shown = String::with_capacity(host.len());
    let mut unusual = false;
    for c in host.chars() {
        if c.is_ascii_graphic() {
            unusual |= c == '%';
            shown.push(c.to_ascii_lowercase());
        } else {
            unusual = true;
            shown.push_str(&format!("\\u{{{:04X}}}", c as u32));
        }
    }
    (shown, unusual)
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
            ("https://[::1]:8443/cb", "[::1]:8443"),
            ("https://[FE80::1]/cb", "[fe80::1]"),
            ("https://app.example./cb", "app.example."),
            ("https:///cb", ""),
            ("https://user:pass@app.example:443/", "app.example:443"),
            // Non-ASCII user information is not part of the host.
            ("https://b\u{0430}nk@app.example/", "app.example"),
        ] {
            assert_eq!(callback_host(url), (host.to_string(), false), "{url}");
        }
    }

    #[test]
    fn a_host_that_is_not_plain_ascii_is_escaped_and_flagged() {
        for (url, host) in [
            // Cyrillic a (U+0430) in place of the Latin a.
            ("https://\u{0430}pple.example/cb", "\\u{0430}pple.example"),
            (
                "https://bank.example@\u{0430}pp.example:8443/",
                "\\u{0430}pp.example:8443",
            ),
            // A Unicode upper case letter keeps its code point.
            ("https://\u{00C9}cole.example/", "\\u{00C9}cole.example"),
            // A percent-encoded host: the home domain decodes it.
            ("https://%61pp.example/cb", "%61pp.example"),
            (
                "https://bank.example%40evil.example/",
                "bank.example%40evil.example",
            ),
            // An invisible or a space character is shown, not hidden.
            ("https://app\u{200B}.example/", "app\\u{200B}.example"),
            ("https://app .example/", "app\\u{0020}.example"),
            ("https://app\u{0007}.example/", "app\\u{0007}.example"),
            ("https://\u{1F600}.example/", "\\u{1F600}.example"),
        ] {
            assert_eq!(callback_host(url), (host.to_string(), true), "{url}");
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
