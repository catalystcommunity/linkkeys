//! A loopback TCP server that speaks the LinkKeys channel binding with the
//! same rustls configuration as the real server. SDKs in other languages use
//! it to check their TLS 1.3 handshake, exporter and `Handshake/bind` against
//! rustls, not only against their own fake servers.
//!
//! ```sh
//! cargo run -p linkkeys-rpc-client --example binding_interop_server -- [cipher]
//! ```
//!
//! `cipher` limits the TLS 1.3 suite: `aes256` (TLS_AES_256_GCM_SHA384),
//! `aes128` (TLS_AES_128_GCM_SHA256) or `chacha` (TLS_CHACHA20_POLY1305_SHA256).
//! Without it the server offers the production order.
//!
//! The server prints one line to stdout when it is ready:
//! `READY port=<port> domain=interop.test fingerprint=<fp>`. The identity is a
//! fixed ML-DSA-65 test key (seed = 32 bytes of 0x42). After the bind, each
//! request gets status 0 with its own payload (an echo). Each connection logs
//! the negotiated suite and group to stderr.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;

use csilgen_transport::rpc::{RpcRequest, RpcResponse};
use liblinkkeys::crypto::{fingerprint, keypair_from_seed, SigningAlgorithm};
use linkkeys_rpc_client::binding::{answer_bind, DomainIdentity};
use zeroize::Zeroizing;

/// One frame: a 4-byte big-endian length, then the bytes.
fn read_frame(stream: &mut impl Read) -> std::io::Result<Vec<u8>> {
    let mut len = [0u8; 4];
    stream.read_exact(&mut len)?;
    let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
    stream.read_exact(&mut body)?;
    Ok(body)
}

fn send_frame(stream: &mut impl Write, body: &[u8]) -> std::io::Result<()> {
    stream.write_all(&(body.len() as u32).to_be_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

const DOMAIN: &str = "interop.test";
const SEED: [u8; 32] = [0x42; 32];

fn server_config(cipher: Option<&str>) -> Arc<rustls::ServerConfig> {
    let mut provider = linkkeys_rpc_client::tls::crypto_provider().as_ref().clone();
    if let Some(cipher) = cipher {
        let wanted = match cipher {
            "aes256" => rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
            "aes128" => rustls::CipherSuite::TLS13_AES_128_GCM_SHA256,
            "chacha" => rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            other => panic!("unknown cipher {other}; use aes256, aes128 or chacha"),
        };
        provider.cipher_suites.retain(|s| s.suite() == wanted);
    }
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = rcgen::CertificateParams::new(vec![DOMAIN.to_string()])
        .unwrap()
        .self_signed(&key_pair)
        .unwrap();
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(key_pair.serialize_der().into());
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key)
        .unwrap();
    Arc::new(config)
}

fn main() {
    let cipher = std::env::args().nth(1);
    let config = server_config(cipher.as_deref());
    let (public_key, private_key) = keypair_from_seed(SigningAlgorithm::MlDsa65, &SEED);
    let identity = Arc::new(DomainIdentity {
        domain: DOMAIN.to_string(),
        algorithm: SigningAlgorithm::MlDsa65,
        public_key: public_key.clone(),
        private_key: Zeroizing::new(private_key),
    });
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    println!(
        "READY port={} domain={DOMAIN} fingerprint={}",
        listener.local_addr().unwrap().port(),
        fingerprint(&public_key)
    );
    for sock in listener.incoming() {
        let Ok(sock) = sock else { continue };
        let config = config.clone();
        let identity = identity.clone();
        std::thread::spawn(move || {
            let conn = rustls::ServerConnection::new(config).unwrap();
            let mut stream = rustls::StreamOwned::new(conn, sock);
            match answer_bind(&mut stream, &identity) {
                Ok(_) => eprintln!(
                    "bind ok: suite={:?} group={:?}",
                    stream.conn.negotiated_cipher_suite().map(|s| s.suite()),
                    stream
                        .conn
                        .negotiated_key_exchange_group()
                        .map(|g| g.name())
                ),
                Err(e) => {
                    eprintln!("bind failed: {e}");
                    return;
                }
            }
            while let Ok(frame) = read_frame(&mut stream) {
                let Ok(request) = RpcRequest::decode(&frame) else {
                    break;
                };
                eprintln!("request {}/{}", request.service, request.op);
                let reply = RpcResponse {
                    id: request.id,
                    status: csilgen_transport::Status::Ok,
                    variant: None,
                    error: None,
                    payload: request.payload,
                };
                if send_frame(&mut stream, &reply.encode().unwrap()).is_err() {
                    break;
                }
            }
        });
    }
}
