//! CSIL-RPC over the injected [`Transport`], bound to a domain's DNS `fp=`
//! records — the SDK's only network surface, per the design doc's "Required
//! Network Access": domain public keys, revocations, and claim-ticket
//! redemption, all TCP CSIL-RPC calls on which the server proves its domain
//! the same way it does on the S2S path (channel binding,
//! docs/post-quantum-migration.md §2.1).
//!
//! This module dials through its own [`Transport`] rather than calling
//! `linkkeys-rpc-client`'s `send_request`: that function's `connect_guarded`
//! bakes in the non-public-address SSRF refusal this SDK must not default to
//! (see `src/transport.rs`'s module docs). The TLS handshake and channel
//! binding (`linkkeys_rpc_client::BoundConnection`) ARE reused on the dialed
//! socket, because that part has nothing to do with address policy and is
//! trust-critical.

use crate::dns::DnsResolver;
use crate::transport::Transport;
use crate::Error;
use liblinkkeys::dns::{
    linkkeys_apis_dns_name, linkkeys_dns_name, parse_linkkeys_apis_txt, parse_linkkeys_txt,
};
use liblinkkeys::generated::types::{
    DomainPublicKey, EmptyRequest, GetApplicationKeysRequest, GetApplicationKeysResponse,
    GetDomainKeysResponse, GetRevocationsRequest, GetRevocationsResponse,
    LocalRpTicketRedemptionResponse, RefreshActAsGrantRequest, RefreshActAsGrantResponse,
    SignedActAsRefreshRequest, SignedLocalRpTicketRedemptionRequest,
};
use std::io::{Read, Write};

/// Discovered endpoint for a domain: its pinned trust-anchor fingerprints
/// (`_linkkeys`) and its CSIL-RPC TCP address (`_linkkeys_apis` `tcp=`).
pub struct DomainEndpoint {
    pub fingerprints: Vec<String>,
    pub tcp_addr: String,
}

/// Look up a domain's trust anchor + TCP endpoint over DNS TXT. Fails closed:
/// a missing/unparseable record, or a `_linkkeys` record with no `fp=`
/// entries, or a `_linkkeys_apis` record with no `tcp=` entry, is an error —
/// this SDK never proceeds without a fingerprint set to pin to.
pub fn discover_domain_endpoint(
    dns: &dyn DnsResolver,
    domain: &str,
) -> Result<DomainEndpoint, Error> {
    let anchor_name = linkkeys_dns_name(domain);
    let anchor_txts = dns.txt_lookup(&anchor_name)?;
    let fingerprints = anchor_txts
        .iter()
        .find_map(|txt| parse_linkkeys_txt(txt).ok())
        .map(|r| r.fingerprints)
        .filter(|fps| !fps.is_empty())
        .ok_or_else(|| {
            Error::Dns(format!(
                "no usable {anchor_name} TXT record with fp= entries"
            ))
        })?;

    let apis_name = linkkeys_apis_dns_name(domain);
    let apis_txts = dns.txt_lookup(&apis_name)?;
    let tcp_addr = apis_txts
        .iter()
        .find_map(|txt| parse_linkkeys_apis_txt(txt).ok())
        .and_then(|apis| apis.tcp)
        .ok_or_else(|| Error::Dns(format!("no usable {apis_name} TXT record with tcp= entry")))?;

    Ok(DomainEndpoint {
        fingerprints,
        tcp_addr,
    })
}

/// `Box<dyn ReadWrite>` does not itself implement `Read`/`Write` (trait
/// objects don't inherit their supertraits' impls automatically); this thin
/// newtype forwards both so `rustls::StreamOwned` can wrap it.
struct BoxedStream(Box<dyn crate::transport::ReadWrite>);

impl Read for BoxedStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buf)
    }
}

impl Write for BoxedStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

/// Send one CSIL-RPC request over a fresh TLS connection to `endpoint` and
/// return the decoded success payload. The server must first prove its
/// domain with a key in `endpoint.fingerprints`; no request is sent
/// otherwise. A non-Ok status becomes [`Error::ServerError`].
fn call(
    transport: &dyn Transport,
    endpoint: &DomainEndpoint,
    service: &str,
    op: &str,
    payload: Vec<u8>,
) -> Result<Vec<u8>, Error> {
    let raw = BoxedStream(transport.dial(&endpoint.tcp_addr)?);
    let hostname = linkkeys_rpc_client::extract_hostname(&endpoint.tcp_addr);
    linkkeys_rpc_client::BoundConnection::open(raw, hostname, &endpoint.fingerprints, None)
        .and_then(|mut conn| conn.call(service, op, payload, None))
        .map(|reply| reply.payload)
        .map_err(|e| match e {
            linkkeys_rpc_client::ClientError::ServerError { status, message } => {
                Error::ServerError { status, message }
            }
            linkkeys_rpc_client::ClientError::Connection(m) => Error::Transport(m),
            linkkeys_rpc_client::ClientError::Protocol(m) => Error::Protocol(m),
            linkkeys_rpc_client::ClientError::Tls(m)
            | linkkeys_rpc_client::ClientError::Binding(m) => Error::Tls(m),
        })
}

/// Fetch `domain`'s currently-trusted public keys: `DomainKeys/get-domain-keys`
/// over TCP CSIL-RPC, pinned to the domain's DNS `fp=` set, with signing keys
/// pinned directly and encryption keys trusted only via a pinned signing
/// key's vouch (`liblinkkeys::dns::trust_keys`). Always also fetches
/// `DomainKeys/get-revocations` for the same domain — regardless of what the
/// `get-domain-keys` response's `recent_revocations_available` flag says —
/// and drops any key a quorum-verified sibling revocation certificate
/// targets. `recent_revocations_available` is an optional performance hint a
/// well-behaved IDP may use to signal "you don't even need to ask"; a
/// compromised/malicious or merely buggy IDP could otherwise use its absence
/// to suppress this SDK from ever learning about a revocation, which is
/// exactly the scenario revocation exists to guard against — so this SDK
/// never uses it to skip the check. A `get-revocations` RPC error
/// (connection failure or response decode failure) is FATAL: this SDK must
/// fail closed rather than silently proceed with a possibly-stale key set an
/// attacker could have engineered by making the endpoint fail. An empty
/// revocation list is normal success (nothing to apply). An empty trusted
/// result (after applying revocations) is [`Error::NoTrustedDomainKeys`] —
/// fail closed, matching the server's own `fetch_domain_keys` (`web/rp.rs`).
pub fn fetch_domain_keys(
    transport: &dyn Transport,
    dns: &dyn DnsResolver,
    domain: &str,
) -> Result<Vec<DomainPublicKey>, Error> {
    let endpoint = discover_domain_endpoint(dns, domain)?;

    let payload = liblinkkeys::generated::encode_empty_request(&EmptyRequest {})?;
    let resp_bytes = call(
        transport,
        &endpoint,
        "DomainKeys",
        "get-domain-keys",
        payload,
    )?;
    let resp: GetDomainKeysResponse =
        liblinkkeys::generated::decode_get_domain_keys_response(&resp_bytes)
            .map_err(|e| Error::Decode(format!("get-domain-keys response: {e}")))?;

    let mut trusted = liblinkkeys::dns::trust_keys(resp.keys, &endpoint.fingerprints);
    if trusted.is_empty() {
        return Err(Error::NoTrustedDomainKeys(domain.to_string()));
    }

    // Always fetch revocations — never gated on `recent_revocations_available`
    // (see this function's doc comment). A failure here is propagated with
    // `?`, i.e. FATAL: it must never be swallowed to "just proceed unfiltered".
    let since = time::OffsetDateTime::now_utc() - time::Duration::days(30);
    let req_payload =
        liblinkkeys::generated::encode_get_revocations_request(&GetRevocationsRequest {
            since: Some(since),
        })?;
    let resp_bytes = call(
        transport,
        &endpoint,
        "DomainKeys",
        "get-revocations",
        req_payload,
    )?;
    let revocations: Vec<_> = liblinkkeys::generated::decode_get_revocations_response(&resp_bytes)
        .map(|r: GetRevocationsResponse| r.revocations)
        .map_err(|e| Error::Decode(format!("get-revocations response: {e}")))?;
    for cert in &revocations {
        if liblinkkeys::revocation::verify_revocation_certificate(cert, &trusted, domain).is_ok() {
            trusted.retain(|k| k.key_id != cert.target_key_id);
        }
    }

    if trusted.is_empty() {
        return Err(Error::NoTrustedDomainKeys(domain.to_string()));
    }
    Ok(trusted)
}

/// Fetch `instance`'s application-key attestations and revocations from its
/// home domain: the anonymous `ApplicationKeys/get-application-keys` read
/// (`docs/application-keys.md`, "The public read"; design requirement: "The request has no API
/// key and does not require a client certificate. It does not mean that the
/// response is untrusted."), pinned to the domain's DNS `fp=` set exactly
/// like [`fetch_domain_keys`]. This function does no verification of its
/// own — it only fetches. The caller (`crate::application_key_resolver`)
/// verifies every signed record with
/// `liblinkkeys::application_keys::verify_application_key_set`.
pub fn fetch_application_keys(
    transport: &dyn Transport,
    dns: &dyn DnsResolver,
    subject_domain: &str,
    subject_user_id: &str,
    application_id: &str,
    instance_id: &str,
) -> Result<GetApplicationKeysResponse, Error> {
    let endpoint = discover_domain_endpoint(dns, subject_domain)?;
    let payload =
        liblinkkeys::generated::encode_get_application_keys_request(&GetApplicationKeysRequest {
            subject_user_id: subject_user_id.to_string(),
            application_id: application_id.to_string(),
            instance_id: instance_id.to_string(),
        })?;
    let resp_bytes = call(
        transport,
        &endpoint,
        "ApplicationKeys",
        "get-application-keys",
        payload,
    )?;
    liblinkkeys::generated::decode_get_application_keys_response(&resp_bytes)
        .map_err(|e| Error::Decode(format!("get-application-keys response: {e}")))
}

/// Redeem a claim ticket with `domain`'s IDP: `LocalRp/redeem-claim-ticket`
/// over TCP CSIL-RPC, pinned via the domain's DNS `fp=` set. Unauthenticated
/// at the transport layer (no client cert) — the redemption request itself
/// is signed with the local RP's signing key, which is the possession proof
/// the server checks (`crates/linkkeys/src/tcp/mod.rs`,
/// `dispatch_local_rp_redeem_claim_ticket`).
pub fn redeem_claim_ticket(
    transport: &dyn Transport,
    dns: &dyn DnsResolver,
    domain: &str,
    signed_request: &SignedLocalRpTicketRedemptionRequest,
) -> Result<LocalRpTicketRedemptionResponse, Error> {
    let endpoint = discover_domain_endpoint(dns, domain)?;
    let payload =
        liblinkkeys::generated::encode_signed_local_rp_ticket_redemption_request(signed_request)?;
    let resp_bytes = call(
        transport,
        &endpoint,
        "LocalRp",
        "redeem-claim-ticket",
        payload,
    )?;
    liblinkkeys::generated::decode_local_rp_ticket_redemption_response(&resp_bytes)
        .map_err(|e| Error::Decode(format!("redeem-claim-ticket response: {e}")))
}

/// Fetch or renew an act-as grant with `domain`'s home domain:
/// `ActAs/refresh-grant` over TCP CSIL-RPC, pinned via the domain's DNS `fp=`
/// set exactly like [`redeem_claim_ticket`]. The signed refresh request is
/// the possession proof; the transport carries no client certificate.
pub fn refresh_act_as_grant(
    transport: &dyn Transport,
    dns: &dyn DnsResolver,
    domain: &str,
    signed_request: SignedActAsRefreshRequest,
) -> Result<RefreshActAsGrantResponse, Error> {
    let endpoint = discover_domain_endpoint(dns, domain)?;
    let payload =
        liblinkkeys::generated::encode_refresh_act_as_grant_request(&RefreshActAsGrantRequest {
            request: signed_request,
        })?;
    let resp_bytes = call(transport, &endpoint, "ActAs", "refresh-grant", payload)?;
    liblinkkeys::generated::decode_refresh_act_as_grant_response(&resp_bytes)
        .map_err(|e| Error::Decode(format!("refresh-grant response: {e}")))
}
