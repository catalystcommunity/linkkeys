//! Channel binding at the SDK boundary (docs/post-quantum-migration.md §2.1).
//!
//! A loopback fake IDP answers the `Handshake/bind` frame with a proof that
//! the test chooses: a good proof, a proof over another session's exporter
//! (a relayed proof), a proof with the client role, a proof by a key that is
//! not in the DNS `fp=` set, and a reply that confirms a client domain the
//! SDK did not prove. The test then checks two things: the result of
//! `fetch_domain_keys`, and whether the SDK sent a request frame after the
//! bind. On a bad proof the SDK must close the connection and send nothing.

use csilgen_transport::rpc::{RpcRequest, RpcResponse};
use liblinkkeys::channel_binding;
use liblinkkeys::crypto::{self, SigningAlgorithm};
use liblinkkeys::generated::types::{
    ChannelBindResponse, ChannelBindingRole, DomainPublicKey, GetDomainKeysResponse,
    GetRevocationsResponse, KeyAlgorithm, KeyUsage,
};
use linkkeys_local_rp::dns::{DnsLookupError, DnsResolver};
use linkkeys_local_rp::rpc::fetch_domain_keys;
use linkkeys_local_rp::transport::{ReadWrite, Transport, TransportError};
use linkkeys_local_rp::Error;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::Duration;

/// Each request (service, op) the fake server received after a bind.
type Seen = Vec<(String, String)>;

const DOMAIN: &str = "bind.example.test";
const DOMAIN_SEED: [u8; 32] = [3u8; 32];
const OTHER_SEED: [u8; 32] = [8u8; 32];

#[derive(Clone, Copy, PartialEq)]
enum Proof {
    Good,
    WrongExporter,
    WrongRole,
    KeyNotPinned,
    ConfirmsClientDomain,
}

struct Loopback;

impl Transport for Loopback {
    fn dial(&self, host_port: &str) -> Result<Box<dyn ReadWrite>, TransportError> {
        std::net::TcpStream::connect(host_port)
            .map(|s| Box::new(s) as Box<dyn ReadWrite>)
            .map_err(|e| TransportError::Connect(e.to_string()))
    }
}

struct Dns {
    tcp: String,
}

impl DnsResolver for Dns {
    fn txt_lookup(&self, name: &str) -> Result<Vec<String>, DnsLookupError> {
        if name == format!("_linkkeys.{DOMAIN}") {
            let (public_key, _) =
                crypto::keypair_from_seed(SigningAlgorithm::MlDsa65, &DOMAIN_SEED);
            Ok(vec![liblinkkeys::dns::build_linkkeys_txt(&[
                crypto::fingerprint(&public_key),
            ])])
        } else if name == format!("_linkkeys_apis.{DOMAIN}") {
            Ok(vec![format!("v=lk1 tcp={}", self.tcp)])
        } else {
            Err(DnsLookupError::Lookup(format!("no fake record for {name}")))
        }
    }
}

fn read_frame(stream: &mut impl Read) -> std::io::Result<Vec<u8>> {
    let mut len = [0u8; 4];
    stream.read_exact(&mut len)?;
    let mut buf = vec![0u8; u32::from_be_bytes(len) as usize];
    stream.read_exact(&mut buf)?;
    Ok(buf)
}

fn write_frame(stream: &mut impl Write, bytes: &[u8]) -> std::io::Result<()> {
    stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
    stream.write_all(bytes)?;
    stream.flush()
}

fn domain_key() -> DomainPublicKey {
    let (public_key, _) = crypto::keypair_from_seed(SigningAlgorithm::MlDsa65, &DOMAIN_SEED);
    let now = time::OffsetDateTime::now_utc();
    DomainPublicKey {
        key_id: "k1".to_string(),
        fingerprint: crypto::fingerprint(&public_key),
        public_key,
        algorithm: KeyAlgorithm::MlDsa65,
        key_usage: KeyUsage::Sign,
        signed_by_key_id: None,
        key_signature: None,
        created_at: now - time::Duration::days(1),
        expires_at: now + time::Duration::days(365),
        revoked_at: None,
    }
}

fn answer(request: &RpcRequest) -> RpcResponse {
    match (request.service.as_str(), request.op.as_str()) {
        ("DomainKeys", "get-domain-keys") => RpcResponse::ok(
            "GetDomainKeysResponse",
            liblinkkeys::generated::encode_get_domain_keys_response(&GetDomainKeysResponse {
                domain: DOMAIN.to_string(),
                keys: vec![domain_key()],
                recent_revocations_available: None,
                successions: None,
            })
            .unwrap(),
        ),
        ("DomainKeys", "get-revocations") => RpcResponse::ok(
            "GetRevocationsResponse",
            liblinkkeys::generated::encode_get_revocations_response(&GetRevocationsResponse {
                revocations: vec![],
            })
            .unwrap(),
        ),
        _ => RpcResponse::transport_error(
            csilgen_transport::Status::UnknownServiceOrOp,
            "no handler".to_string(),
        ),
    }
}

/// Serves `connections` connections. Each answers the bind with `proof`,
/// then answers requests until the client closes. Returns the address and a
/// handle whose value is every request (service/op) the server received
/// after a bind.
fn spawn_server(
    proof: Proof,
    connections: usize,
) -> (std::net::SocketAddr, std::thread::JoinHandle<Seen>) {
    let config = linkkeys_rpc_client::tls::throwaway_server_config(DOMAIN).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let mut requests = Vec::new();
        for _ in 0..connections {
            let (stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(10)))
                .unwrap();
            let conn = rustls::ServerConnection::new(config.clone()).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, stream);

            // The first frame must be the bind (it also completes the
            // handshake).
            let bind = RpcRequest::decode(&read_frame(&mut tls).unwrap()).unwrap();
            assert_eq!(
                (bind.service.as_str(), bind.op.as_str()),
                ("Handshake", "bind")
            );
            let request =
                liblinkkeys::generated::decode_channel_bind_request(&bind.payload).unwrap();
            assert!(request.client_proof.is_none(), "an SDK proves no domain");

            let real = linkkeys_rpc_client::binding::exporter(&tls.conn).unwrap();
            let (exporter, role, seed) = match proof {
                Proof::Good | Proof::ConfirmsClientDomain => {
                    (real, ChannelBindingRole::Server, DOMAIN_SEED)
                }
                Proof::WrongExporter => ([0x5b; 32], ChannelBindingRole::Server, DOMAIN_SEED),
                Proof::WrongRole => (real, ChannelBindingRole::Client, DOMAIN_SEED),
                Proof::KeyNotPinned => (real, ChannelBindingRole::Server, OTHER_SEED),
            };
            let (public_key, private_key) =
                crypto::keypair_from_seed(SigningAlgorithm::MlDsa65, &seed);
            let server_proof = channel_binding::make_proof(
                DOMAIN,
                role,
                &exporter,
                SigningAlgorithm::MlDsa65,
                &public_key,
                &private_key,
            )
            .unwrap();
            let response = ChannelBindResponse {
                server_proof,
                client_domain: (proof == Proof::ConfirmsClientDomain)
                    .then(|| "client.example.test".to_string()),
            };
            let reply = RpcResponse::ok(
                "ChannelBindResponse",
                liblinkkeys::generated::encode_channel_bind_response(&response).unwrap(),
            );
            write_frame(&mut tls, &reply.encode().unwrap()).unwrap();

            // Every frame after the bind is a request. A client that refuses
            // the proof closes the connection, so the read ends here.
            while let Ok(frame) = read_frame(&mut tls) {
                let request = RpcRequest::decode(&frame).unwrap();
                requests.push((request.service.clone(), request.op.clone()));
                let _ = write_frame(&mut tls, &answer(&request).encode().unwrap());
            }
        }
        requests
    });
    (addr, handle)
}

fn fetch(proof: Proof, connections: usize) -> (Result<Vec<DomainPublicKey>, Error>, Seen) {
    let (addr, handle) = spawn_server(proof, connections);
    let dns = Dns {
        tcp: addr.to_string(),
    };
    let result = fetch_domain_keys(&Loopback, &dns, DOMAIN);
    (result, handle.join().unwrap())
}

#[test]
fn good_proof_lets_requests_through() {
    // get-domain-keys and get-revocations, one connection each.
    let (result, requests) = fetch(Proof::Good, 2);
    let keys = result.unwrap_or_else(|e| panic!("expected success, got {e}"));
    assert_eq!(keys.len(), 1);
    assert_eq!(
        requests,
        vec![
            ("DomainKeys".to_string(), "get-domain-keys".to_string()),
            ("DomainKeys".to_string(), "get-revocations".to_string()),
        ]
    );
}

#[test]
fn proof_over_another_exporter_is_refused_and_no_request_is_sent() {
    let (result, requests) = fetch(Proof::WrongExporter, 1);
    assert!(matches!(result, Err(Error::Tls(_))), "{result:?}");
    assert!(
        requests.is_empty(),
        "sent {requests:?} after a relayed proof"
    );
}

#[test]
fn proof_with_the_client_role_is_refused_and_no_request_is_sent() {
    let (result, requests) = fetch(Proof::WrongRole, 1);
    assert!(matches!(result, Err(Error::Tls(_))), "{result:?}");
    assert!(
        requests.is_empty(),
        "sent {requests:?} after a wrong-role proof"
    );
}

#[test]
fn proof_by_a_key_not_in_dns_is_refused_and_no_request_is_sent() {
    let (result, requests) = fetch(Proof::KeyNotPinned, 1);
    assert!(matches!(result, Err(Error::Tls(_))), "{result:?}");
    assert!(
        requests.is_empty(),
        "sent {requests:?} after an unpinned proof"
    );
}

#[test]
fn reply_that_confirms_an_unproved_client_domain_is_refused() {
    let (result, requests) = fetch(Proof::ConfirmsClientDomain, 1);
    assert!(matches!(result, Err(Error::Tls(_))), "{result:?}");
    assert!(
        requests.is_empty(),
        "sent {requests:?} after a bad bind reply"
    );
}
