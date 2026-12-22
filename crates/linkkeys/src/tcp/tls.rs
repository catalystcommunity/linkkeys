// LINKKEYS-TRUST-CRITICAL: a change to this file needs a trust approval. See docs/trust-change-control.md.
//! Server TLS of the TCP protocol port (docs/post-quantum-migration.md §2.1).
//!
//! The certificate is a throwaway: a fresh ECDSA P-256 key made at startup,
//! self-signed for the domain name, never stored, never pinned. It carries no
//! trust. The server does not request client certificates. Both directions
//! authenticate after the handshake with channel binding proofs, signed by
//! DNS-pinned domain signing keys over the TLS 1.3 exporter
//! (`crate::tcp::binding`).
//!
//! The client side (the unpinned certificate verifier, the shared provider)
//! is in `linkkeys_rpc_client::tls`, so that the server, the CLI, the SDK and
//! the demo site use one implementation.

use std::sync::Arc;

pub use linkkeys_rpc_client::tls::{client_config, crypto_provider, install_default_provider};

/// The server TLS config of the protocol port for `domain`: TLS 1.3 only,
/// aws-lc-rs, `X25519MLKEM768` preferred, a throwaway certificate, no client
/// certificates.
pub fn build_server_config(
    domain: &str,
) -> Result<Arc<rustls::ServerConfig>, Box<dyn std::error::Error + Send + Sync>> {
    linkkeys_rpc_client::tls::throwaway_server_config(domain)
}
