// LINKKEYS-TRUST-CRITICAL: a change to this file needs a trust approval. See docs/trust-change-control.md.
//! Client side of the TCP channel binding (docs/post-quantum-migration.md
//! §2.1; the proof format is `liblinkkeys::channel_binding`).
//!
//! Wire steps on a new connection:
//!
//! 1. TLS 1.3 handshake. The server certificate is not checked
//!    (`crate::tls::UnpinnedServerCert`).
//! 2. Both sides read 32 bytes of exporter output: label
//!    `EXPORTER-linkkeys-binding`, no context.
//! 3. The client's FIRST frame is `Handshake/bind` with a
//!    `ChannelBindRequest`. It carries a client proof (role `Client`) when the
//!    client speaks for a domain.
//! 4. The server replies with a `ChannelBindResponse`: its own proof (role
//!    `Server`) and the client domain that it verified, if any.
//! 5. The client verifies the server proof against the fingerprints that it
//!    resolved for the peer. Only then does it send a request.

use crate::{read_frame, send_frame, ClientError, TypedReply};
use csilgen_transport::rpc::{RpcRequest, RpcResponse};
use liblinkkeys::channel_binding::{self, EXPORTER_LABEL, EXPORTER_LEN};
use liblinkkeys::crypto::SigningAlgorithm;
use liblinkkeys::generated::types::{
    ChannelBindRequest, ChannelBindResponse, ChannelBindingProof, ChannelBindingRole,
};
use std::io::{Read, Write};
use zeroize::Zeroizing;

/// The service and operation of the bind frame.
pub const BIND_SERVICE: &str = "Handshake";
pub const BIND_OP: &str = "bind";

/// A domain signing key that this process may prove a domain with: the
/// domain's current active signing key. Its public key must be one that the
/// domain's DNS `fp=` set pins, or peers refuse the proof.
#[derive(Clone)]
pub struct DomainIdentity {
    pub domain: String,
    pub algorithm: SigningAlgorithm,
    pub public_key: Vec<u8>,
    /// The 32-byte private seed.
    pub private_key: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for DomainIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DomainIdentity")
            .field("domain", &self.domain)
            .field("algorithm", &self.algorithm)
            .field(
                "fingerprint",
                &liblinkkeys::crypto::fingerprint(&self.public_key),
            )
            .finish_non_exhaustive()
    }
}

impl DomainIdentity {
    /// The proof of this identity for `role` over `exporter`.
    pub fn prove(
        &self,
        role: ChannelBindingRole,
        exporter: &[u8; EXPORTER_LEN],
    ) -> Result<ChannelBindingProof, ClientError> {
        channel_binding::make_proof(
            &self.domain,
            role,
            exporter,
            self.algorithm,
            &self.public_key,
            &self.private_key,
        )
        .map_err(|e| ClientError::Binding(format!("making the binding proof: {e}")))
    }
}

/// The exporter value of an established TLS 1.3 connection.
pub fn exporter<D>(conn: &rustls::ConnectionCommon<D>) -> Result<[u8; EXPORTER_LEN], ClientError> {
    // No context. TLS 1.3 treats no context and an empty context the same;
    // every implementation of this protocol passes none.
    conn.export_keying_material([0u8; EXPORTER_LEN], EXPORTER_LABEL, None)
        .map_err(|e| ClientError::Tls(format!("TLS exporter: {e}")))
}

/// A TLS connection whose server proved its domain. Requests go out only on
/// a `BoundConnection`.
pub struct BoundConnection<S: Read + Write> {
    stream: rustls::StreamOwned<rustls::ClientConnection, S>,
    server_domain: String,
    client_domain: Option<String>,
}

impl<S: Read + Write> BoundConnection<S> {
    /// Do the TLS handshake on `sock` and bind the session.
    ///
    /// `hostname` is the SNI name. `fingerprints` is the DNS-pinned
    /// fingerprint set of the domain the caller wants to reach: the server
    /// proof must be signed by one of those keys. `identity`, when given, is
    /// proved to the server, and the server must confirm that domain.
    ///
    /// Fails before any request is sent when the server proof does not
    /// verify.
    pub fn open(
        sock: S,
        hostname: &str,
        fingerprints: &[String],
        identity: Option<&DomainIdentity>,
    ) -> Result<Self, ClientError> {
        if fingerprints.is_empty() {
            return Err(ClientError::Binding(
                "no pinned fingerprints for the server".to_string(),
            ));
        }
        let server_name = rustls::pki_types::ServerName::try_from(hostname.to_string())
            .map_err(|e| ClientError::Tls(format!("invalid server name: {}", e)))?;
        let conn = rustls::ClientConnection::new(crate::tls::client_config(), server_name)
            .map_err(|e| ClientError::Tls(format!("TLS connection setup: {}", e)))?;
        let mut stream = rustls::StreamOwned::new(conn, sock);
        while stream.conn.is_handshaking() {
            stream
                .conn
                .complete_io(&mut stream.sock)
                .map_err(|e| ClientError::Tls(format!("TLS handshake: {e}")))?;
        }
        let exporter = exporter(&stream.conn)?;

        let client_proof = identity
            .map(|id| id.prove(ChannelBindingRole::Client, &exporter))
            .transpose()?;
        let payload = liblinkkeys::generated::encode_channel_bind_request(&ChannelBindRequest {
            client_proof,
        })
        .map_err(|e| ClientError::Protocol(format!("encode bind request: {e}")))?;
        let reply = exchange(
            &mut stream,
            &RpcRequest::new(BIND_SERVICE, BIND_OP, payload),
        )?;
        let response = liblinkkeys::generated::decode_channel_bind_response(&reply.payload)
            .map_err(|e| ClientError::Protocol(format!("decode bind response: {e}")))?;

        let server_domain = channel_binding::verify_proof(
            &response.server_proof,
            ChannelBindingRole::Server,
            None,
            &exporter,
            fingerprints,
        )
        .map_err(|e| ClientError::Binding(format!("server proof refused: {e}")))?;

        match (identity, response.client_domain.as_deref()) {
            (Some(id), Some(confirmed)) if confirmed.eq_ignore_ascii_case(&id.domain) => {}
            (None, None) => {}
            (Some(id), other) => {
                return Err(ClientError::Binding(format!(
                    "the server confirmed client domain {other:?}, not {}",
                    id.domain
                )))
            }
            (None, Some(other)) => {
                return Err(ClientError::Binding(format!(
                    "the server confirmed client domain {other} that this client did not prove"
                )))
            }
        }

        Ok(BoundConnection {
            stream,
            server_domain,
            client_domain: response.client_domain,
        })
    }

    /// The domain that the server proved.
    pub fn server_domain(&self) -> &str {
        &self.server_domain
    }

    /// The client domain that the server confirmed (`None` when this client
    /// proved no domain).
    pub fn client_domain(&self) -> Option<&str> {
        self.client_domain.as_deref()
    }

    /// The TLS key exchange group of the session.
    pub fn negotiated_group(&self) -> Option<rustls::NamedGroup> {
        self.stream
            .conn
            .negotiated_key_exchange_group()
            .map(|g| g.name())
    }

    /// Send one request and read its reply. A non-zero status is
    /// [`ClientError::ServerError`]. The connection stays usable for more
    /// requests.
    pub fn call(
        &mut self,
        service: &str,
        op: &str,
        payload: Vec<u8>,
        api_key: Option<&str>,
    ) -> Result<TypedReply, ClientError> {
        let mut request = RpcRequest::new(service, op, payload);
        if let Some(key) = api_key {
            request = request.with_auth(key);
        }
        exchange(&mut self.stream, &request)
    }
}

/// Send `request` and read one status-0 reply.
fn exchange(
    stream: &mut (impl Read + Write),
    request: &RpcRequest,
) -> Result<TypedReply, ClientError> {
    let envelope = request
        .encode()
        .map_err(|e| ClientError::Protocol(format!("encode RPC envelope: {}", e)))?;
    send_frame(stream, &envelope)?;
    let response = RpcResponse::decode(&read_frame(stream)?)
        .map_err(|e| ClientError::Protocol(format!("decode RPC response: {}", e)))?;
    if !response.status.is_ok() {
        return Err(ClientError::ServerError {
            status: response.status.code() as i32,
            message: response
                .error
                .unwrap_or_else(|| "Unknown error".to_string()),
        });
    }
    Ok(TypedReply {
        variant: response.variant,
        payload: response.payload,
    })
}

/// Server side of the bind for blocking fake servers (SDK tests, tools):
/// read the first frame, which must be `Handshake/bind`, and answer it with
/// the proof of `identity` over this session.
///
/// It does NOT verify a client proof and confirms no client domain. Returns
/// the client proof unverified, for a caller that wants to look at it. The
/// LinkKeys server does its own bind handling (`linkkeys::tcp::binding`).
pub fn answer_bind<S: Read + Write>(
    stream: &mut rustls::StreamOwned<rustls::ServerConnection, S>,
    identity: &DomainIdentity,
) -> Result<Option<ChannelBindingProof>, ClientError> {
    // Reading the first frame completes the handshake.
    let request = RpcRequest::decode(&read_frame(stream)?)
        .map_err(|e| ClientError::Protocol(format!("decode bind frame: {e}")))?;
    if request.service != BIND_SERVICE || request.op != BIND_OP {
        return Err(ClientError::Protocol(format!(
            "first frame is {}/{}, not {BIND_SERVICE}/{BIND_OP}",
            request.service, request.op
        )));
    }
    let bind = liblinkkeys::generated::decode_channel_bind_request(&request.payload)
        .map_err(|e| ClientError::Protocol(format!("decode bind request: {e}")))?;
    let exporter = exporter(&stream.conn)?;
    let response = ChannelBindResponse {
        server_proof: identity.prove(ChannelBindingRole::Server, &exporter)?,
        client_domain: None,
    };
    let payload = liblinkkeys::generated::encode_channel_bind_response(&response)
        .map_err(|e| ClientError::Protocol(format!("encode bind response: {e}")))?;
    let reply = RpcResponse {
        id: None,
        status: csilgen_transport::Status::Ok,
        variant: None,
        error: None,
        payload,
    }
    .encode()
    .map_err(|e| ClientError::Protocol(format!("encode bind reply: {e}")))?;
    send_frame(stream, &reply)?;
    Ok(bind.client_proof)
}

#[cfg(test)]
mod tests;
