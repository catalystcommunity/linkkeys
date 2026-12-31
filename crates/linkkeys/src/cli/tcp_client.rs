//! CLI-facing wrapper around the shared `linkkeys-rpc-client` transport.
//!
//! The transport itself (TLS, channel binding, framing, CBOR envelope) lives
//! in the `linkkeys-rpc-client` crate. This module supplies the two things
//! that crate deliberately doesn't own: resolving the server's pinned
//! fingerprints (DNS or the `LINKKEYS_FINGERPRINTS` escape hatch) and loading
//! this process's own domain identity from the database for the client proof.

pub use linkkeys_rpc_client::ClientError;

/// The fingerprints that the server at `hostname` must prove one of in the
/// channel bind: `LINKKEYS_FINGERPRINTS` (testing/bootstrap escape hatch), else
/// the domain's DNS `fp=` set. Fails closed.
fn resolve_fingerprints(hostname: &str) -> Result<Vec<String>, ClientError> {
    match std::env::var("LINKKEYS_FINGERPRINTS") {
        Ok(pinned) => {
            let fps: Vec<String> = pinned
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            if fps.is_empty() {
                return Err(ClientError::Binding(
                    "LINKKEYS_FINGERPRINTS is set but empty".to_string(),
                ));
            }
            Ok(fps)
        }
        Err(_) => linkkeys::dns::resolve_fingerprints(hostname).map_err(|e| {
            ClientError::Binding(format!(
                "DNS fingerprint resolution for {}: {}",
                hostname, e
            ))
        }),
    }
}

/// This domain's identity, when this process runs on a domain server
/// (`DATABASE_URL` and `DOMAIN_KEY_PASSPHRASE` available). Then the client
/// proves its domain in the bind and the server can verify us back. A
/// lightweight client has none; app-layer auth via API key suffices. These are
/// our own keys — we never need or access another domain's private keys.
fn load_own_identity() -> Option<linkkeys_rpc_client::DomainIdentity> {
    std::env::var("DOMAIN_KEY_PASSPHRASE").ok()?;
    let db_pool = linkkeys::db::create_pool();
    linkkeys::tcp::binding::own_domain_identity(&db_pool).ok()
}

/// Send a pre-encoded CBOR `payload` to a LinkKeys server and return the raw
/// response payload bytes. The server must prove its domain with a key in its
/// DNS-published fingerprints before the request is sent. Callers encode the
/// request and decode the response with the CSIL codec.
pub fn send_request(
    server: &str,
    service: &str,
    op: &str,
    payload: Vec<u8>,
    api_key: Option<&str>,
) -> Result<Vec<u8>, ClientError> {
    let hostname = linkkeys_rpc_client::extract_hostname(server);
    let fingerprints = resolve_fingerprints(hostname)?;
    let identity = load_own_identity();
    linkkeys_rpc_client::send_request(
        server,
        &fingerprints,
        identity.as_ref(),
        service,
        op,
        payload,
        api_key,
    )
}

/// The `_linkkeys_apis` DNS record of `domain`.
async fn domain_apis(domain: &str) -> Option<liblinkkeys::dns::LinkKeysApis> {
    let name = liblinkkeys::dns::linkkeys_apis_dns_name(domain);
    let records = linkkeys::net::Net::production().dns.txt_lookup(&name).await;
    records
        .unwrap_or_default()
        .iter()
        .find_map(|t| liblinkkeys::dns::parse_linkkeys_apis_txt(t).ok())
}

/// The HTTPS base of the server of `domain`: the `https=` endpoint of its
/// `_linkkeys_apis` DNS record, else `https://<domain>`.
pub async fn domain_https_base(domain: &str) -> String {
    domain_apis(domain)
        .await
        .and_then(|apis| apis.https_base)
        .unwrap_or_else(|| format!("https://{domain}"))
}

/// The TCP address of the server of `domain`: the `tcp=` endpoint of its
/// `_linkkeys_apis` DNS record, else `<domain>:<default port>`.
pub async fn domain_server_addr(domain: &str) -> String {
    domain_apis(domain)
        .await
        .and_then(|apis| apis.tcp)
        .unwrap_or_else(|| format!("{domain}:{}", liblinkkeys::dns::DEFAULT_TCP_PORT))
}

/// [`send_request`] without an API key and without this domain's identity, for
/// public operations. Does not open the database. The server must prove a key
/// of `domain`.
pub fn send_request_without_identity(
    server: &str,
    domain: &str,
    service: &str,
    op: &str,
    payload: Vec<u8>,
) -> Result<Vec<u8>, ClientError> {
    let fingerprints = resolve_fingerprints(domain)?;
    linkkeys_rpc_client::send_request(server, &fingerprints, None, service, op, payload, None)
}

/// Get the API key from the LINKKEYS_API_KEY environment variable or exit.
pub fn get_api_key() -> String {
    std::env::var("LINKKEYS_API_KEY").unwrap_or_else(|_| {
        eprintln!("Error: LINKKEYS_API_KEY environment variable is required for remote commands");
        std::process::exit(1);
    })
}

/// Get the server address from an explicit flag, env vars, or default to
/// localhost on the spec default TCP port.
pub fn get_server_addr(server: Option<&str>) -> String {
    server.map(|s| s.to_string()).unwrap_or_else(|| {
        let host = std::env::var("LINKKEYS_SERVER").unwrap_or_else(|_| "localhost".to_string());
        let port = std::env::var("TCP_PORT")
            .unwrap_or_else(|_| liblinkkeys::dns::DEFAULT_TCP_PORT.to_string());
        format!("{}:{}", host, port)
    })
}
