//! The HTTP side of `linkkeys healthcheck`, and the reading of the answer.

use crate::config::HttpListener;
use crate::web::CheckResultResponse;
use std::time::Duration;

/// Ask the server on this machine, for container health checks. Reads the same
/// `DISABLE_TLS` and `HTTPS_PORT` as `serve`.
pub async fn check_local_http() -> Result<(), String> {
    let HttpListener { tls, port } = HttpListener::from_env()?;
    let scheme = if tls { "https" } else { "http" };
    // The listener makes its own self-signed certificate at each start, so there
    // is nothing to verify it against. The request goes to loopback only and
    // carries no secret.
    let client = client_builder(Duration::from_secs(4))
        .danger_accept_invalid_certs(true)
        .no_proxy();
    check(client, &format!("{scheme}://127.0.0.1:{port}")).await
}

/// Ask the server at `base` (`http[s]://host[:port][/path]`). Over HTTPS, verify
/// its certificate, unless `ALLOW_INVALID_CERTS=true`.
pub async fn check_http(base: &str) -> Result<(), String> {
    let accept_invalid = std::env::var("ALLOW_INVALID_CERTS").is_ok_and(|v| v == "true");
    let client =
        client_builder(Duration::from_secs(10)).danger_accept_invalid_certs(accept_invalid);
    check(client, base).await
}

fn client_builder(timeout: Duration) -> reqwest::ClientBuilder {
    linkkeys_rpc_client::tls::install_default_provider();
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(timeout)
}

async fn check(client: reqwest::ClientBuilder, base: &str) -> Result<(), String> {
    let url = format!("{}/readiness", base.trim_end_matches('/'));
    let client = client
        .build()
        .map_err(|error| format!("HTTP client build failed: {error}"))?;
    let response = client.get(&url).send().await.map_err(|error| {
        let reason = if error.is_timeout() {
            "timed out"
        } else if error.is_connect() {
            "could not connect, or the certificate is not valid"
        } else {
            "request failed"
        };
        format!("{url}: {reason}")
    })?;
    let status = response.status();
    if status != reqwest::StatusCode::OK {
        return Err(format!("{url}: status {}", status.as_u16()));
    }
    let body = response
        .bytes()
        .await
        .map_err(|_| format!("{url}: could not read the response"))?;
    check_result(&body).map_err(|error| format!("{url}: {error}"))
}

/// Read the CBOR answer of a readiness request, from HTTP or TCP.
pub fn check_result(body: &[u8]) -> Result<(), String> {
    let check: CheckResultResponse = ciborium::de::from_reader(body)
        .map_err(|_| "the response is not a check result".to_string())?;
    if check.result {
        Ok(())
    } else {
        Err("the result is false".to_string())
    }
}
