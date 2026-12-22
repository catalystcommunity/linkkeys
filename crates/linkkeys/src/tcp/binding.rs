// LINKKEYS-TRUST-CRITICAL: a change to this file needs a trust approval. See docs/trust-change-control.md.
//! Server side of the TCP channel binding (docs/post-quantum-migration.md
//! §2.1; proof format `liblinkkeys::channel_binding`; client side
//! `linkkeys_rpc_client::binding`).
//!
//! The TLS certificate of the protocol port carries no trust
//! (`crate::tcp::tls`). A connection learns who is at each end from
//! `Handshake/bind`, which the connection layer answers itself (it needs the
//! TLS exporter value, which `dispatch` does not have):
//!
//! - A client proof, when present, must be a `Client` proof over THIS
//!   session's exporter, signed by a key in the DNS `fp=` set of the domain
//!   it names. Then that domain is the connection's client domain.
//! - The reply carries a `Server` proof over this session's exporter, signed
//!   by this server's current active domain signing key.
//! - At most one bind per connection. A second bind, a malformed bind, or a
//!   client proof that does not verify gets an error reply and the
//!   connection is closed.
//!
//! A connection with no bind has no client domain: its requests are
//! anonymous.

use std::sync::Arc;
use std::time::Duration;

use csilgen_transport::rpc::RpcResponse;
use csilgen_transport::Status;
use liblinkkeys::channel_binding::{self, EXPORTER_LEN};
use liblinkkeys::generated::types::{ChannelBindResponse, ChannelBindingRole};
use linkkeys_rpc_client::DomainIdentity;

use crate::db::DbPool;
use crate::net::DnsResolver;
use crate::tcp::dns_pin_cache::{DnsPinCache, PinLookup};

/// Bound on the DNS lookup of a client domain's pins during a bind.
const BIND_DNS_TIMEOUT: Duration = Duration::from_secs(5);

/// Where the server proof key comes from.
pub enum ProofSigner {
    /// The domain's current active signing key ([`own_domain_identity`]).
    DomainKeys,
    /// A fixed identity. For tests and harnesses that run the connection
    /// layer without a domain key in the database.
    Fixed(Arc<DomainIdentity>),
}

/// What a connection needs to answer a bind. One per server.
pub struct BindingContext {
    /// Resolves a client domain's `_linkkeys` record on a pin cache miss.
    pub dns: Arc<dyn DnsResolver>,
    /// DNS-resolved fingerprint sets of client domains.
    pub pin_cache: Arc<DnsPinCache>,
    /// Bounds how many binds may wait on a DNS lookup at once (a flood of
    /// invented domains must not turn into unbounded outbound DNS). When it
    /// is full, a cache miss fails closed and refreshes in the background.
    pub dns_lookups: Arc<tokio::sync::Semaphore>,
    pub signer: ProofSigner,
}

impl BindingContext {
    /// Production: the process-wide pin cache, the domain's own keys.
    pub fn production(dns: Arc<dyn DnsResolver>, dns_lookup_concurrency: usize) -> Self {
        BindingContext {
            dns,
            pin_cache: crate::tcp::dns_pin_cache::MTLS_DNS_PIN_CACHE.clone(),
            dns_lookups: Arc::new(tokio::sync::Semaphore::new(dns_lookup_concurrency)),
            signer: ProofSigner::DomainKeys,
        }
    }
}

/// Binding state of one connection.
pub(crate) struct ConnectionBinding {
    /// `None` when the TLS library could not export (cannot happen on TLS
    /// 1.3; a bind then fails).
    exporter: Option<[u8; EXPORTER_LEN]>,
    bound: bool,
    client_domain: Option<String>,
}

/// What the connection does after a bind reply.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum BindOutcome {
    Continue,
    Close,
}

impl ConnectionBinding {
    pub(crate) fn new(exporter: Option<[u8; EXPORTER_LEN]>) -> Self {
        ConnectionBinding {
            exporter,
            bound: false,
            client_domain: None,
        }
    }

    /// The client domain that a verified client proof established.
    pub(crate) fn client_domain(&self) -> Option<&str> {
        self.client_domain.as_deref()
    }

    /// Answer one `Handshake/bind` frame payload. Returns the encoded reply
    /// and whether the connection stays open.
    pub(crate) async fn handle(
        &mut self,
        payload: &[u8],
        ctx: &BindingContext,
        db_pool: &DbPool,
    ) -> (Vec<u8>, BindOutcome) {
        if self.bound {
            return refuse(Status::Forbidden, "the connection is already bound");
        }
        // Whatever happens next, this was the connection's one bind.
        self.bound = true;
        let Some(exporter) = self.exporter else {
            log::warn!("channel bind: no TLS exporter value for this connection");
            return refuse(Status::Internal, "channel binding unavailable");
        };
        let request = match liblinkkeys::generated::decode_channel_bind_request(payload) {
            Ok(request) => request,
            Err(e) => {
                return refuse(
                    Status::MalformedEnvelope,
                    &format!("Invalid bind request: {e}"),
                )
            }
        };

        let client_domain = match request.client_proof {
            None => None,
            Some(proof) => {
                let Some(domain) = normalize_domain(&proof.domain) else {
                    return refuse(
                        Status::Unauthenticated,
                        "client proof names no valid domain",
                    );
                };
                let pins = match pinned_fingerprints(ctx, &domain).await {
                    Ok(pins) => pins,
                    Err(reason) => {
                        log::warn!("channel bind: no pins for client domain {domain}: {reason}");
                        return refuse(Status::Unauthenticated, "client domain is not verifiable");
                    }
                };
                match channel_binding::verify_proof(
                    &proof,
                    ChannelBindingRole::Client,
                    Some(&domain),
                    &exporter,
                    &pins,
                ) {
                    Ok(_) => Some(domain),
                    Err(e) => {
                        log::warn!("channel bind: client proof for {domain} refused: {e}");
                        return refuse(Status::Unauthenticated, "client proof refused");
                    }
                }
            }
        };

        let server_proof = match server_proof(ctx, db_pool, &exporter).await {
            Ok(proof) => proof,
            Err(reason) => {
                log::error!("channel bind: cannot make the server proof: {reason}");
                return refuse(Status::Internal, "server proof unavailable");
            }
        };
        let response = ChannelBindResponse {
            server_proof,
            client_domain: client_domain.clone(),
        };
        let payload = match liblinkkeys::generated::encode_channel_bind_response(&response) {
            Ok(payload) => payload,
            Err(e) => return refuse(Status::Internal, &format!("reply did not encode: {e}")),
        };
        self.client_domain = client_domain;
        let reply = RpcResponse {
            id: None,
            status: Status::Ok,
            variant: None,
            error: None,
            payload,
        }
        .encode()
        .expect("encode RPC response");
        (reply, BindOutcome::Continue)
    }
}

fn refuse(status: Status, message: &str) -> (Vec<u8>, BindOutcome) {
    let reply = RpcResponse::transport_error(status, message)
        .encode()
        .expect("encode RPC error response");
    (reply, BindOutcome::Close)
}

/// Lower-case `domain` without a trailing dot, or `None` when it is not a
/// plausible DNS name. Checked before the name becomes a pin cache key or a
/// DNS query.
fn normalize_domain(domain: &str) -> Option<String> {
    let domain = domain.trim_end_matches('.').to_ascii_lowercase();
    let plausible = !domain.is_empty()
        && domain.len() <= 253
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        });
    plausible.then_some(domain)
}

/// The DNS-pinned fingerprint set of `domain`: the pin cache, else one DNS
/// lookup bounded by `ctx.dns_lookups`. When no lookup slot is free, fail
/// closed and refresh the cache in the background for the next attempt.
async fn pinned_fingerprints(ctx: &BindingContext, domain: &str) -> Result<Vec<String>, String> {
    match ctx.pin_cache.get(domain) {
        PinLookup::Hit(fingerprints) => Ok(fingerprints),
        PinLookup::NegativeHit => Err("cached DNS resolution failure".to_string()),
        PinLookup::Miss => {
            let Ok(_permit) = ctx.dns_lookups.try_acquire() else {
                ctx.pin_cache
                    .spawn_refresh(ctx.dns.clone(), domain.to_string());
                return Err("DNS lookups busy; refreshing in the background".to_string());
            };
            let lookup = crate::dns::resolve_fingerprints_async(ctx.dns.as_ref(), domain);
            match tokio::time::timeout(BIND_DNS_TIMEOUT, lookup).await {
                Ok(Ok(fingerprints)) => {
                    ctx.pin_cache.insert_positive(domain, fingerprints.clone());
                    Ok(fingerprints)
                }
                Ok(Err(e)) => {
                    ctx.pin_cache.insert_negative(domain);
                    Err(e.to_string())
                }
                Err(_) => Err("DNS lookup timed out".to_string()),
            }
        }
    }
}

/// This server's proof over `exporter`. Signing and (on a cold warm-signer
/// cache) key decryption are CPU work, so they run off the async runtime.
async fn server_proof(
    ctx: &BindingContext,
    db_pool: &DbPool,
    exporter: &[u8; EXPORTER_LEN],
) -> Result<liblinkkeys::generated::types::ChannelBindingProof, String> {
    let exporter = *exporter;
    let identity = match &ctx.signer {
        ProofSigner::Fixed(identity) => Ok(identity.clone()),
        ProofSigner::DomainKeys => Err(db_pool.clone()),
    };
    tokio::task::spawn_blocking(move || {
        let identity = match identity {
            Ok(identity) => identity,
            Err(db_pool) => Arc::new(own_domain_identity(&db_pool)?),
        };
        identity
            .prove(ChannelBindingRole::Server, &exporter)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("proof task failed: {e}"))?
}

/// This domain's current active signing key as a [`DomainIdentity`]: the
/// first key of the warm signer set (`services::warm_signer`, so the
/// Argon2id decryption is not paid per connection), with the public key as
/// stored. It proves this server in a bind, and this domain on outbound
/// calls.
///
/// The key must be one that the domain's DNS `fp=` set pins, or peers refuse
/// the proof; the warm signer set holds only the keys this domain signs with.
///
/// Another process (a replica, or the CLI `domain pq-status --advance`) can
/// revoke the keys that this process's warm signer holds. Then the cached
/// signer is no longer active: drop the cache and load it again, once.
pub fn own_domain_identity(pool: &DbPool) -> Result<DomainIdentity, String> {
    match load_own_domain_identity(pool) {
        Err(IdentityError::Stale(_)) => {
            crate::services::warm_signer::invalidate();
            load_own_domain_identity(pool).map_err(IdentityError::into_message)
        }
        other => other.map_err(IdentityError::into_message),
    }
}

enum IdentityError {
    /// The cached signer is not an active key any more.
    Stale(String),
    Other(String),
}

impl IdentityError {
    fn into_message(self) -> String {
        match self {
            IdentityError::Stale(m) | IdentityError::Other(m) => m,
        }
    }
}

fn load_own_domain_identity(pool: &DbPool) -> Result<DomainIdentity, IdentityError> {
    let keys = pool
        .list_active_domain_keys()
        .map_err(|e| IdentityError::Other(format!("listing domain keys: {e}")))?;
    crate::services::warm_signer::with_active_signers(pool, |signers| {
        let signer = signers
            .iter()
            .next()
            .ok_or_else(|| IdentityError::Other("no active signing key".to_string()))?;
        let stored = keys.iter().find(|k| k.id == signer.key_id).ok_or_else(|| {
            IdentityError::Stale(format!("signing key {} is no longer active", signer.key_id))
        })?;
        Ok(DomainIdentity {
            domain: crate::conversions::get_domain_name(),
            algorithm: signer.algorithm,
            public_key: stored.public_key.clone(),
            private_key: zeroize::Zeroizing::new(signer.private_key.to_vec()),
        })
    })
    .map_err(|e| IdentityError::Other(e.to_string()))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_names_are_normalized_and_checked() {
        assert_eq!(
            normalize_domain("IdP.Example.COM."),
            Some("idp.example.com".to_string())
        );
        assert_eq!(normalize_domain("a-b.test"), Some("a-b.test".to_string()));
        for bad in [
            "", ".", "a..b", "-a.test", "a-.test", "a b.test", "a/b", "é.test",
        ] {
            assert_eq!(normalize_domain(bad), None, "{bad:?}");
        }
        assert_eq!(normalize_domain(&"a".repeat(64)), None);
        assert_eq!(
            normalize_domain(&format!("{}.test", "a.".repeat(130))),
            None
        );
    }
}
