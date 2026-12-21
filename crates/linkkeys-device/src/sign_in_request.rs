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
/// Each text is safe to show. The callback host has its own rules (see
/// [`Self::callback_host`]). The function cleans each other text with
/// [`liblinkkeys::display_text::for_display`] (see
/// [`liblinkkeys::display_text::strip_unsafe`] for the characters that it
/// removes or changes). Each other text has at most [`MAX_FIELD_CHARS`]
/// characters. A text can be empty.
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
    /// domain sends the sign-in to this URL. The host is the host that a
    /// browser uses. The function first removes tabs and line breaks, and the
    /// spaces and C0 control characters (U+0000 to U+001F) at the start and
    /// end. Then it skips the run of `/` and `\` directly after the scheme and
    /// ignores the user information (`name@`). ASCII letters are in lower
    /// case. Each character of the host that is not printable ASCII shows as
    /// `\u{XXXX}` (its code point). This includes the space. Thus a
    /// look-alike letter from a different script cannot look like a Latin
    /// letter. A host that is longer than [`MAX_HOST_CHARS`] characters as
    /// shown (each `\u{...}` counts as its length, 8 to 10 characters) keeps
    /// its right end, after `…`. The port shows such characters in the same
    /// way. A port that is longer than 8 characters as shown keeps its left
    /// end, before `…`. An empty port and the port 443 do not show: the home
    /// domain writes no port for them. Thus the text is printable ASCII, with
    /// a possible `…` at the start of the host and at the end of the port.
    pub callback_host: String,
    /// True when the callback URL is not a plain `https://host[:port]/...`
    /// with a plain host name. Then the name that the user reads can look
    /// like a different name, and a client must show a warning. The flag is
    /// true in these cases:
    ///
    /// - The host has a character that is not printable ASCII, or a percent
    ///   sign. The home domain uses a different form of such a name (the
    ///   IDNA form or the decoded form).
    /// - The scheme is not exactly `https` (in lower case), or the URL has
    ///   no scheme.
    /// - The separator after the scheme is not exactly `//`.
    /// - The URL has tabs or line breaks, or spaces and C0 control characters
    ///   (U+0000 to U+001F) at the start and end.
    /// - The host is empty or shortened.
    /// - The host is an IPv4 address that is not in the dotted decimal form
    ///   (`0x7f.1`, `2130706433`).
    /// - The host starts with `[` and is not an IPv6 address in brackets in
    ///   the form that the home domain writes. Examples:
    ///   `[0:0:0:0:0:0:0:1]` (the home domain writes `[::1]`),
    ///   `[::ffff:1.2.3.4]`, no closing `]`, or an address that is not valid.
    /// - The port is not a number from 0 to 65535, has a leading zero, or is
    ///   shortened. An empty port and the port 443 do not show and do not set
    ///   the flag.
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
        callback_host,
        callback_host_is_unusual,
        required_claims,
        optional_claims,
        claims_not_shown,
    })
}

/// The longest host that DNS allows, in characters. A longer host, as shown,
/// loses characters on the left.
pub const MAX_HOST_CHARS: usize = 253;

/// The longest port text shown. A valid port has at most 5 digits.
const MAX_PORT_CHARS: usize = 8;

/// The marker of a shortened text, the same as in
/// [`liblinkkeys::display_text::for_display`].
const SHORTENED: char = '…';

/// The host of `url`, with the port if the URL has one that shows, and a
/// flag. The host is the host that a browser (a WHATWG URL parser) uses:
///
/// - It removes the spaces and C0 controls at the start and at the end, and
///   each tab, line feed, and carriage return. Thus `https://ev<tab>il.example/`
///   goes to `evil.example`.
/// - It skips the run of `/` and `\` directly after `scheme:`. Thus
///   `https:///evil.example/` and `https://\evil.example/` go to
///   `evil.example`.
/// - The user information (`name@`) is not part of the host: in
///   `https://bank.example@evil.example/`, the host is `evil.example`.
///
/// ASCII letters become lower case. This crate has no IDNA code, so it does
/// not show the name in the form that the home domain uses. Instead, each
/// character of the host and port that is not printable ASCII becomes
/// `\u{XXXX}`. This includes the space. A host that is longer than
/// [`MAX_HOST_CHARS`] as shown keeps its right end: the registrable domain
/// is at the right. A port that is longer than 8 characters as shown keeps
/// its left end. Neither cut splits a `\u{XXXX}`. An empty port and the
/// port 443 do not show, because the home domain writes no port for them.
///
/// The flag is true when the URL is not in the plain form
/// `https://host[:port]/...` (see
/// [`SignInRequestDescription::callback_host_is_unusual`]).
fn callback_host(url: &str) -> (String, bool) {
    let trimmed = url.trim_matches(|c: char| c <= ' ');
    let cleaned: String = trimmed
        .chars()
        .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
        .collect();
    let mut unusual = cleaned.len() != url.len();
    let rest = match scheme_end(&cleaned) {
        Some(colon) => {
            unusual |= &cleaned[..colon] != "https";
            let after = &cleaned[colon + 1..];
            let body = after.trim_start_matches(['/', '\\']);
            unusual |= &after[..after.len() - body.len()] != "//";
            body
        }
        None => {
            unusual = true;
            cleaned.as_str()
        }
    };
    let authority = rest.split(['/', '?', '#', '\\']).next().unwrap_or_default();
    let host_and_port = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let (host, port) = split_port(host_and_port);

    unusual |= host.is_empty();
    if host.starts_with('[') {
        unusual |= !is_canonical_ipv6(host);
    } else {
        unusual |= is_unusual_ipv4(&host.to_ascii_lowercase());
    }

    let pieces: Vec<String> = host.chars().map(|c| shown_char(c, &mut unusual)).collect();
    let mut shown = if pieces.iter().map(String::len).sum::<usize>() <= MAX_HOST_CHARS {
        pieces.concat()
    } else {
        unusual = true;
        // Keep whole pieces from the right, so an escape is never cut.
        let mut kept = Vec::new();
        let mut len = 1; // the marker
        for piece in pieces.iter().rev() {
            if len + piece.len() > MAX_HOST_CHARS {
                break;
            }
            len += piece.len();
            kept.push(piece.as_str());
        }
        kept.reverse();
        format!("{SHORTENED}{}", kept.concat())
    };

    // The home domain writes no port for an empty port or the default port
    // 443. The destination is the same, so the port does not show.
    if let Some(port) = port.filter(|p| !p.is_empty() && *p != "443") {
        let valid = port.bytes().all(|b| b.is_ascii_digit())
            && port.parse::<u32>().is_ok_and(|n| n <= 65_535);
        // The home domain writes a port with no leading zero.
        let leading_zero = port.len() > 1 && port.starts_with('0');
        unusual |= !valid || leading_zero;
        let pieces: Vec<String> = port.chars().map(|c| shown_char(c, &mut unusual)).collect();
        shown.push(':');
        if pieces.iter().map(String::len).sum::<usize>() <= MAX_PORT_CHARS {
            shown.push_str(&pieces.concat());
        } else {
            unusual = true;
            // Keep whole pieces from the left, so an escape is never cut.
            let mut len = 1; // the marker
            for piece in &pieces {
                if len + piece.len() > MAX_PORT_CHARS {
                    break;
                }
                len += piece.len();
                shown.push_str(piece);
            }
            shown.push(SHORTENED);
        }
    }
    (shown, unusual)
}

/// The byte index of the colon after the scheme, if `url` starts with a
/// scheme: an ASCII letter, then ASCII letters, digits, `+`, `-`, or `.`.
fn scheme_end(url: &str) -> Option<usize> {
    let colon = url.find(':')?;
    let scheme = &url[..colon];
    let mut chars = scheme.chars();
    let first = chars.next()?;
    (first.is_ascii_alphabetic()
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')))
    .then_some(colon)
}

/// Split `host[:port]` as a WHATWG URL parser does: a colon inside `[...]`
/// is part of an IPv6 address.
fn split_port(host_and_port: &str) -> (&str, Option<&str>) {
    let mut in_brackets = false;
    for (i, c) in host_and_port.char_indices() {
        match c {
            '[' => in_brackets = true,
            ']' => in_brackets = false,
            ':' if !in_brackets => return (&host_and_port[..i], Some(&host_and_port[i + 1..])),
            _ => {}
        }
    }
    (host_and_port, None)
}

/// True when `host` is `[` and an IPv6 address and `]`, and the address (in
/// lower case) is written as a WHATWG URL parser writes it. The parser writes
/// each piece in hex with no leading zero. It puts `::` in place of the first
/// longest run of two or more zero pieces. It never uses the dotted IPv4
/// form. Thus `[0:0:0:0:0:0:0:1]` (the parser writes `[::1]`) and
/// `[::ffff:1.2.3.4]` (the parser writes `[::ffff:102:304]`) are not
/// canonical.
fn is_canonical_ipv6(host: &str) -> bool {
    let Some(inner) = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
    else {
        return false;
    };
    let Ok(address) = inner.parse::<std::net::Ipv6Addr>() else {
        return false;
    };
    whatwg_ipv6(&address) == inner.to_ascii_lowercase()
}

/// `address` as a WHATWG URL parser writes it, with no brackets.
fn whatwg_ipv6(address: &std::net::Ipv6Addr) -> String {
    let pieces = address.segments();
    // The first longest run of two or more zero pieces: (start, length).
    let mut best: Option<(usize, usize)> = None;
    let mut i = 0;
    while i < pieces.len() {
        if pieces[i] != 0 {
            i += 1;
            continue;
        }
        let start = i;
        while i < pieces.len() && pieces[i] == 0 {
            i += 1;
        }
        let len = i - start;
        if len >= 2 && best.is_none_or(|(_, best_len)| len > best_len) {
            best = Some((start, len));
        }
    }
    let hex = |part: &[u16]| {
        part.iter()
            .map(|p| format!("{p:x}"))
            .collect::<Vec<_>>()
            .join(":")
    };
    match best {
        Some((start, len)) => format!("{}::{}", hex(&pieces[..start]), hex(&pieces[start + len..])),
        None => hex(&pieces),
    }
}

/// True when a browser reads `host` (in lower case) as an IPv4 address, and
/// `host` is not in the ordinary form of four decimal numbers from 0 to 255
/// with no leading zero. The test for an address follows the WHATWG URL
/// standard: the last label (with no trailing dot) is decimal digits, or
/// `0x` and hex digits.
fn is_unusual_ipv4(host: &str) -> bool {
    let labels: Vec<&str> = host.split('.').collect();
    let last = match labels.as_slice() {
        [.., last, ""] => *last,
        [.., last] => *last,
        [] => return false,
    };
    let is_number = (!last.is_empty() && last.bytes().all(|b| b.is_ascii_digit()))
        || last
            .strip_prefix("0x")
            .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()));
    if !is_number {
        return false;
    }
    let plain_octet = |label: &str| {
        !label.is_empty()
            && label.len() <= 3
            && label.bytes().all(|b| b.is_ascii_digit())
            && (label == "0" || !label.starts_with('0'))
            && label.parse::<u16>().is_ok_and(|n| n <= 255)
    };
    !(labels.len() == 4 && labels.iter().all(|l| plain_octet(l)))
}

/// One character of a host or port as shown: a printable ASCII character
/// other than the space, in lower case (a percent sign sets `unusual`), or
/// `\u{XXXX}` (sets `unusual`).
fn shown_char(c: char, unusual: &mut bool) -> String {
    if c.is_ascii_graphic() {
        *unusual |= c == '%';
        c.to_ascii_lowercase().to_string()
    } else {
        *unusual = true;
        format!("\\u{{{:04X}}}", c as u32)
    }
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
            ("https://app.example?x=@bank.example", "app.example"),
            ("https://[::1]:8443/cb", "[::1]:8443"),
            ("https://[FE80::1]/cb", "[fe80::1]"),
            ("https://app.example./cb", "app.example."),
            ("https://user:pass@app.example:443/", "app.example"),
            ("https://[2001:db8::1:0:0:1]/", "[2001:db8::1:0:0:1]"),
            ("https://[::ffff:102:304]/", "[::ffff:102:304]"),
            ("https://[1:0:0:2::3]/", "[1:0:0:2::3]"),
            // Ordinary dotted-decimal IPv4 addresses are not unusual.
            ("https://127.0.0.1:9999/cb", "127.0.0.1:9999"),
            ("https://10.0.255.0/", "10.0.255.0"),
            // A last label with digits and letters is a name, not a number.
            ("https://1.2.3.4a/", "1.2.3.4a"),
            ("https://app.0xg/", "app.0xg"),
            // Non-ASCII user information is not part of the host.
            ("https://b\u{0430}nk@app.example/", "app.example"),
        ] {
            assert_eq!(callback_host(url), (host.to_string(), false), "{url}");
        }
    }

    /// A WHATWG URL parser (a browser, `reqwest::Url`) skips the run of `/`
    /// and `\\` directly after `https:`, so the real host comes after them.
    #[test]
    fn other_separators_than_two_slashes_are_skipped_and_flagged() {
        for (url, host) in [
            ("https:///evil.example/cb", "evil.example"),
            ("https:////evil.example/", "evil.example"),
            ("https://\\evil.example/", "evil.example"),
            ("https:\\\\evil.example/", "evil.example"),
            ("https:/\\/evil.example/", "evil.example"),
            ("https:/evil.example/", "evil.example"),
            ("https:evil.example/", "evil.example"),
            ("https:///cb", "cb"),
        ] {
            assert_eq!(callback_host(url), (host.to_string(), true), "{url}");
        }
    }

    #[test]
    fn an_empty_host_or_no_scheme_is_flagged() {
        for (url, host) in [
            ("", ""),
            ("https://", ""),
            ("https:///", ""),
            ("https://user@/cb", ""),
            ("https://:443/", ""),
            ("app.example/cb", "app.example"),
            ("//app.example/cb", ""),
        ] {
            assert_eq!(callback_host(url), (host.to_string(), true), "{url}");
        }
    }

    /// A WHATWG URL parser removes each tab, line feed, and carriage return,
    /// and the spaces and C0 controls at the start and at the end.
    #[test]
    fn tabs_and_line_breaks_are_removed_and_flagged() {
        for (url, host) in [
            ("https://ev\til.example/", "evil.example"),
            ("https://ev\nil.example/", "evil.example"),
            ("https://ev\r\nil.example/", "evil.example"),
            ("ht\ttps://evil.example/", "evil.example"),
            ("https:/\t/evil.example/", "evil.example"),
            (" https://evil.example/ ", "evil.example"),
            ("\u{0001}https://evil.example/", "evil.example"),
        ] {
            assert_eq!(callback_host(url), (host.to_string(), true), "{url:?}");
        }
    }

    /// A browser reads these hosts as an IPv4 address in a form that is not
    /// dotted decimal. They are shown as written, and flagged.
    #[test]
    fn an_ipv4_address_that_is_not_dotted_decimal_is_flagged() {
        for (url, host) in [
            ("https://2130706433/", "2130706433"),
            ("https://0x7f.1/", "0x7f.1"),
            ("https://0X7F000001/", "0x7f000001"),
            ("https://127.1/", "127.1"),
            ("https://127.0.0.01/", "127.0.0.01"),
            ("https://0177.0.0.1/", "0177.0.0.1"),
            ("https://127.0.0.1./", "127.0.0.1."),
            ("https://1.2.3.4.5/", "1.2.3.4.5"),
            ("https://1.2.3.256/", "1.2.3.256"),
            ("https://app.example.0x/", "app.example.0x"),
            ("https://app.example.1/", "app.example.1"),
            ("https://bank.example@0x7f.1:8443/", "0x7f.1:8443"),
        ] {
            assert_eq!(callback_host(url), (host.to_string(), true), "{url}");
        }
    }

    #[test]
    fn a_port_that_is_not_a_number_is_flagged() {
        for (url, host) in [
            ("https://app.example:99999/", "app.example:99999"),
            ("https://app.example:8x/", "app.example:8x"),
            ("https://app.example:1:2/", "app.example:1:2"),
            ("https://app.example:123456789012/", "app.example:1234567…"),
            ("https://[::1/", "[::1"),
            ("https://[::1]x/", "[::1]x"),
        ] {
            assert_eq!(callback_host(url), (host.to_string(), true), "{url}");
        }
    }

    /// The home domain requires the literal prefix `https://`.
    #[test]
    fn a_scheme_that_is_not_https_is_flagged() {
        for (url, host) in [
            ("HTTPS://app.example/", "app.example"),
            ("Https://app.example/", "app.example"),
            ("http://app.example/", "app.example"),
            ("ftp://app.example/", "app.example"),
        ] {
            assert_eq!(callback_host(url), (host.to_string(), true), "{url}");
        }
    }

    /// The home domain writes an IPv6 address in its canonical form. A host
    /// in a different form shows as written, and is flagged.
    #[test]
    fn an_ipv6_address_that_is_not_canonical_is_flagged() {
        for (url, host) in [
            ("https://[0:0:0:0:0:0:0:1]/", "[0:0:0:0:0:0:0:1]"),
            ("https://[::ffff:1.2.3.4]/", "[::ffff:1.2.3.4]"),
            ("https://[::0001]/", "[::0001]"),
            ("https://[1::0:1]/", "[1::0:1]"),
            ("https://[2001:db8:0:0:1::1]/", "[2001:db8:0:0:1::1]"),
            ("https://[fe80::1%25eth0]/", "[fe80::1%25eth0]"),
            ("https://[]/", "[]"),
            ("https://[app.example]/", "[app.example]"),
            ("https://[/", "["),
        ] {
            assert_eq!(callback_host(url), (host.to_string(), true), "{url}");
        }
    }

    #[test]
    fn whatwg_ipv6_writes_the_canonical_form() {
        for (address, text) in [
            ("::1", "::1"),
            ("::", "::"),
            ("1::", "1::"),
            ("::ffff:1.2.3.4", "::ffff:102:304"),
            ("1:0:2:0:0:3:0:0", "1:0:2::3:0:0"),
            ("1:0:0:2:0:0:3:4", "1::2:0:0:3:4"),
            ("1:0:2:3:4:5:6:7", "1:0:2:3:4:5:6:7"),
            ("ABCD:0:0:0:0:0:0:EF", "abcd::ef"),
        ] {
            let parsed: std::net::Ipv6Addr = address.parse().unwrap();
            assert_eq!(whatwg_ipv6(&parsed), text, "{address}");
        }
    }

    /// The home domain writes a port as a number with no leading zero. A port
    /// that is cut, or that has a leading zero, is flagged.
    #[test]
    fn a_cut_port_or_a_leading_zero_is_flagged() {
        for (url, host) in [
            ("https://a.example:000000000443/", "a.example:0000000…"),
            ("https://a.example:0443/", "a.example:0443"),
            ("https://a.example:00/", "a.example:00"),
            // An escape is never cut in half.
            ("https://a.example:\u{00E9}/", "a.example:\\u{00E9}"),
            ("https://a.example:12\u{00E9}/", "a.example:12…"),
            ("https://a.example:1\u{00E9}/", "a.example:1…"),
        ] {
            assert_eq!(callback_host(url), (host.to_string(), true), "{url}");
        }
        for (url, host) in [
            ("https://a.example:0/", "a.example:0"),
            ("https://a.example:65535/", "a.example:65535"),
            // The home domain writes no port for these.
            ("https://a.example:/", "a.example"),
            ("https://a.example:443/", "a.example"),
            ("https://[::1]:443/", "[::1]"),
        ] {
            assert_eq!(callback_host(url), (host.to_string(), false), "{url}");
        }
    }

    #[test]
    fn a_long_host_keeps_its_right_end() {
        // 200 characters: shown whole, not flagged.
        let label = "a".repeat(60);
        let host = format!(
            "bank.example.{label}.{label}.{}.evil.example",
            "b".repeat(52)
        );
        assert_eq!(host.len(), 200);
        assert_eq!(
            callback_host(&format!("https://{host}/cb")),
            (host.clone(), false)
        );
        // 253 characters: the limit, shown whole.
        let host = format!("{}.evil.example", "c".repeat(MAX_HOST_CHARS - 13));
        assert_eq!(host.len(), MAX_HOST_CHARS);
        assert_eq!(
            callback_host(&format!("https://{host}:8443/")),
            (format!("{host}:8443"), false)
        );
        // Longer: the right end stays, after the marker, and it is flagged.
        let host = format!("bank.example.{}.evil.example", "d".repeat(300));
        let (shown, unusual) = callback_host(&format!("https://{host}:8443/"));
        assert!(unusual);
        assert!(shown.starts_with('…'), "{shown}");
        assert!(shown.ends_with("ddd.evil.example:8443"), "{shown}");
        assert_eq!(shown.chars().count(), MAX_HOST_CHARS + ":8443".len());
        // An escape is never cut in half.
        let host = format!("{}.example", "\u{0430}".repeat(100));
        let (shown, unusual) = callback_host(&format!("https://{host}/"));
        assert!(unusual);
        assert!(shown.starts_with("…\\u{0430}"), "{shown}");
        assert!(shown.ends_with("\\u{0430}.example"), "{shown}");
        assert!(shown.chars().count() <= MAX_HOST_CHARS);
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
