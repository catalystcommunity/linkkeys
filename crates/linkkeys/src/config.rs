//! Shared parsing for server environment variables.

use std::env;

fn parse_nonzero_u16(name: &str, value: &str) -> Result<u16, String> {
    value
        .parse::<u16>()
        .ok()
        .filter(|value| *value > 0)
        .ok_or_else(|| format!("{name} must be an integer from 1 to 65535"))
}

fn parse_nonzero_u64(name: &str, value: &str) -> Result<u64, String> {
    value
        .parse::<u64>()
        .ok()
        .filter(|value| *value > 0)
        .ok_or_else(|| format!("{name} must be an integer greater than zero"))
}

pub fn nonzero_u16_env(name: &str, default: u16) -> Result<u16, String> {
    match env::var(name) {
        Ok(value) => parse_nonzero_u16(name, &value),
        Err(env::VarError::NotPresent) => Ok(default),
        Err(env::VarError::NotUnicode(_)) => Err(format!("{name} must contain text")),
    }
}

pub fn nonzero_u64_env(name: &str, default: u64) -> Result<u64, String> {
    match env::var(name) {
        Ok(value) => parse_nonzero_u64(name, &value),
        Err(env::VarError::NotPresent) => Ok(default),
        Err(env::VarError::NotUnicode(_)) => Err(format!("{name} must contain text")),
    }
}

pub(crate) fn parse_nonneg_i64(name: &str, value: &str) -> Result<i64, String> {
    value
        .parse::<i64>()
        .ok()
        .filter(|value| *value >= 0)
        .ok_or_else(|| format!("{name} must be an integer of zero or more"))
}

fn parse_positive_f64(name: &str, value: &str) -> Result<f64, String> {
    value
        .parse::<f64>()
        .ok()
        .filter(|value| value.is_finite() && *value > 0.0)
        .ok_or_else(|| format!("{name} must be a number greater than zero"))
}

fn parse_bool(name: &str, value: &str) -> Result<bool, String> {
    match value.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(format!("{name} must be true or false")),
    }
}

/// A count that is allowed to be zero, so an operator can turn a bound off
/// deliberately rather than by writing a value the parser silently rejects.
pub fn nonneg_i64_env(name: &str, default: i64) -> Result<i64, String> {
    match env::var(name) {
        Ok(value) => parse_nonneg_i64(name, &value),
        Err(env::VarError::NotPresent) => Ok(default),
        Err(env::VarError::NotUnicode(_)) => Err(format!("{name} must contain text")),
    }
}

/// A rate, in units per second. Rates are fractional (100 requests per minute
/// is 1.667 per second), so they cannot be integers.
pub fn positive_f64_env(name: &str, default: f64) -> Result<f64, String> {
    match env::var(name) {
        Ok(value) => parse_positive_f64(name, &value),
        Err(env::VarError::NotPresent) => Ok(default),
        Err(env::VarError::NotUnicode(_)) => Err(format!("{name} must contain text")),
    }
}

pub fn bool_env(name: &str, default: bool) -> Result<bool, String> {
    match env::var(name) {
        Ok(value) => parse_bool(name, &value),
        Err(env::VarError::NotPresent) => Ok(default),
        Err(env::VarError::NotUnicode(_)) => Err(format!("{name} must contain text")),
    }
}

/// A non-empty string setting. An empty value is treated as absent, so an
/// operator who blanks a variable gets the default rather than an empty name.
pub fn string_env(name: &str, default: &str) -> String {
    match env::var(name) {
        Ok(value) if !value.trim().is_empty() => value,
        _ => default.to_string(),
    }
}

/// `DISPLAY_NAME_MAX_CHARS`: the longest account display name, in Unicode
/// scalar values (default 256). Admin refuses a longer name; a consent screen
/// shortens a longer name that another server signed.
pub fn display_name_max_chars_from_env() -> Result<usize, String> {
    let value = nonzero_u64_env(
        "DISPLAY_NAME_MAX_CHARS",
        liblinkkeys::display_text::DEFAULT_MAX_DISPLAY_NAME_CHARS as u64,
    )?;
    usize::try_from(value).map_err(|_| "DISPLAY_NAME_MAX_CHARS is too large".to_string())
}

static DISPLAY_NAME_MAX_CHARS: std::sync::LazyLock<usize> = std::sync::LazyLock::new(|| {
    display_name_max_chars_from_env()
        .unwrap_or_else(|error| panic!("invalid display name configuration: {error}"))
});

/// The display name limit. `serve` checks `DISPLAY_NAME_MAX_CHARS` at startup
/// with [`display_name_max_chars_from_env`], so this does not panic there.
pub fn display_name_max_chars() -> usize {
    *DISPLAY_NAME_MAX_CHARS
}

/// How the HTTP server listens: `DISABLE_TLS` and `HTTPS_PORT`. The default port
/// is 8443, or 8080 without TLS.
pub struct HttpListener {
    pub tls: bool,
    pub port: u16,
}

impl HttpListener {
    pub fn from_env() -> Result<Self, String> {
        let tls = env::var("DISABLE_TLS").unwrap_or_default() != "true";
        let port = nonzero_u16_env("HTTPS_PORT", if tls { 8443 } else { 8080 })?;
        Ok(Self { tls, port })
    }
}

/// `HEADLESS=true`: a relying party that serves no person. The browser UI,
/// the browser carrier (`/csil/v1/rpc`), and password authentication are off;
/// the HTTPS server answers health checks only, and Admin is served over TCP
/// only. Publish only `tcp=` in `_linkkeys_apis`.
pub fn headless() -> bool {
    std::env::var("HEADLESS").is_ok_and(|v| v == "true")
}

/// `HEADLESS_APPLICATION_RPC=true`: a headless server also serves
/// `/csil/v1/rpc`, for applications that can use only HTTPS. Only the
/// services in [`headless_rpc_service`] are available there. It has no effect
/// on a server that is not headless.
pub fn headless_application_rpc() -> bool {
    std::env::var("HEADLESS_APPLICATION_RPC").is_ok_and(|v| v == "true")
}

/// The services a headless server gives on `/csil/v1/rpc`: the ones an
/// application calls. `Admin`, `Account`, and each browser service are not in
/// the list, so a headless server still serves them over TCP only or not at
/// all.
pub fn headless_rpc_service(service: &str) -> bool {
    matches!(
        service,
        "Ops"
            | "Handshake"
            | "DomainKeys"
            | "UserKeys"
            | "Rp"
            | "ApplicationKeys"
            | "ApplicationClaims"
            | "ActAs"
    )
}

#[cfg(test)]
mod tests {
    use super::{
        parse_bool, parse_nonneg_i64, parse_nonzero_u16, parse_nonzero_u64, parse_positive_f64,
    };

    #[test]
    fn parses_valid_values() {
        assert_eq!(parse_nonzero_u16("PORT", "443"), Ok(443));
        assert_eq!(parse_nonzero_u64("TIMEOUT", "60"), Ok(60));
    }

    #[test]
    fn rejects_zero_invalid_and_out_of_range_values() {
        for value in ["0", "invalid", "65536"] {
            assert!(parse_nonzero_u16("PORT", value).is_err());
        }
        for value in ["0", "invalid", "18446744073709551616"] {
            assert!(parse_nonzero_u64("TIMEOUT", value).is_err());
        }
    }

    #[test]
    fn parses_the_wider_value_shapes() {
        assert_eq!(parse_nonneg_i64("WINDOW", "0"), Ok(0));
        assert_eq!(parse_nonneg_i64("WINDOW", "94608000"), Ok(94_608_000));
        assert!(parse_nonneg_i64("WINDOW", "-1").is_err());
        assert_eq!(parse_positive_f64("RATE", "1.6667"), Ok(1.6667));
        for value in ["0", "-1", "nan", "inf"] {
            assert!(parse_positive_f64("RATE", value).is_err());
        }
        for (value, expected) in [("true", true), ("YES", true), ("0", false), ("off", false)] {
            assert_eq!(parse_bool("FLAG", value), Ok(expected));
        }
        assert!(parse_bool("FLAG", "maybe").is_err());
    }
}
