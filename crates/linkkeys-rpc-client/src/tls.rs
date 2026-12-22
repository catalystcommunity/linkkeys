// LINKKEYS-TRUST-CRITICAL: a change to this file needs a trust approval. See docs/trust-change-control.md.
//! TLS for the LinkKeys TCP protocol port (docs/post-quantum-migration.md §2.1).
//!
//! The TLS certificate carries NO trust. Each server makes a throwaway
//! self-signed certificate at startup, and no party pins it. A side that
//! speaks for a domain proves it after the handshake with a channel binding
//! proof (`crate::binding`): a signature by one of the domain's DNS-pinned
//! signing keys over the TLS 1.3 exporter value of this session.
//!
//! TLS still does two jobs here: it encrypts the session (key exchange
//! `X25519MLKEM768`, else `X25519`), and it gives both sides one exporter
//! value that a man in the middle cannot share across its two sessions.
//!
//! One crypto provider (aws-lc-rs) serves every TLS config on this port, on
//! both sides. TLS 1.3 only: TLS 1.2 has no RFC 8446 exporter.

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{aws_lc_rs, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use std::sync::{Arc, OnceLock};

/// The crypto provider of the protocol port: aws-lc-rs, with only the hybrid
/// post-quantum group and its classical fallback, in that order of
/// preference.
pub fn crypto_provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| {
            Arc::new(CryptoProvider {
                kx_groups: vec![
                    aws_lc_rs::kx_group::X25519MLKEM768,
                    aws_lc_rs::kx_group::X25519,
                ],
                ..aws_lc_rs::default_provider()
            })
        })
        .clone()
}

/// Install the full aws-lc-rs provider as the process default rustls 0.23
/// provider, for libraries that build their own config from the default
/// (reqwest without a built-in provider). It keeps every key-exchange group
/// (the hybrid group first, then X25519, P-256 and P-384), so outbound HTTPS
/// still reaches hosts that offer only NIST groups. The protocol port never
/// uses the default: its configs take [`crypto_provider`] explicitly.
/// Idempotent: only the first call installs; a provider that another caller
/// installed first stays.
pub fn install_default_provider() {
    static INSTALLED: OnceLock<()> = OnceLock::new();
    INSTALLED.get_or_init(|| {
        let _ = CryptoProvider::install_default(aws_lc_rs::default_provider());
    });
}

/// The client TLS config of the protocol port. It is the same for every peer
/// (the certificate is not pinned), so it is built once.
///
/// It accepts any server certificate: see [`UnpinnedServerCert`] for why
/// this is safe and for the rule that it depends on.
pub fn client_config() -> Arc<rustls::ClientConfig> {
    static CONFIG: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            let provider = crypto_provider();
            let config = rustls::ClientConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("the aws-lc-rs provider supports TLS 1.3")
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(UnpinnedServerCert { provider }))
                .with_no_client_auth();
            Arc::new(config)
        })
        .clone()
}

/// Make the server TLS config of the protocol port: a fresh, throwaway
/// self-signed ECDSA P-256 certificate for `domain`. The key is made here and
/// is never stored. It is not a domain key and no party pins it.
///
/// The server does not request client certificates: a client domain
/// authenticates with its channel binding proof.
pub fn throwaway_server_config(
    domain: &str,
) -> Result<Arc<rustls::ServerConfig>, Box<dyn std::error::Error + Send + Sync>> {
    let (cert, key) = throwaway_certificate(domain)?;
    let config = rustls::ServerConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)?;
    Ok(Arc::new(config))
}

/// A self-signed ECDSA P-256 certificate for `domain` with a fresh key.
fn throwaway_certificate(
    domain: &str,
) -> Result<(CertificateDer<'static>, PrivateKeyDer<'static>), rcgen::Error> {
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let mut params = rcgen::CertificateParams::new(vec![domain.to_string()])?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, domain);
    let cert = params.self_signed(&key_pair)?;
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_pair.serialize_der()));
    Ok((cert.der().clone(), key))
}

/// Server certificate verifier that accepts every certificate, with no pin
/// and no CA.
///
/// # Why this is safe
///
/// The certificate does not authenticate the server on this port. The
/// channel binding proof does: after the handshake the server signs the TLS
/// 1.3 exporter value of THIS session with one of its DNS-pinned domain
/// signing keys, and the client checks that signature against the
/// fingerprints it resolved for the domain. A man in the middle terminates
/// two TLS sessions with two different exporter values, and it cannot sign
/// the exporter of the client's session with a key of the domain. So it can
/// complete this handshake, but it cannot pass the binding.
///
/// The handshake signature is still verified with the provider's algorithms
/// ([`ServerCertVerifier::verify_tls13_signature`]): the server must hold the
/// private key of the certificate it sent. That keeps the TLS key schedule
/// sound; it does not identify anyone.
///
/// # The rule this depends on
///
/// A client MUST NOT send any request on a connection before it has verified
/// the server's binding proof. Until then the peer is anonymous. The client
/// in this crate ([`crate::BoundConnection::open`]) sends only the bind frame
/// first, and it returns a connection only after the proof verifies.
#[derive(Debug)]
pub struct UnpinnedServerCert {
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for UnpinnedServerCert {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        // No trust decision here: see the type's doc comment.
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        // The config allows TLS 1.3 only.
        Err(rustls::Error::General(
            "TLS 1.2 is not allowed on the LinkKeys protocol port".to_string(),
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    fn handshake_pair(
        server_config: Arc<rustls::ServerConfig>,
        client_config: Arc<rustls::ClientConfig>,
    ) -> Result<rustls::ClientConnection, rustls::Error> {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let conn = rustls::ServerConnection::new(server_config).unwrap();
            let mut tls = rustls::StreamOwned::new(conn, stream);
            let mut buf = [0u8; 2];
            if tls.read_exact(&mut buf).is_ok() {
                let _ = tls.write_all(b"ok");
                let _ = tls.flush();
            }
        });
        let stream = std::net::TcpStream::connect(addr).unwrap();
        let conn =
            rustls::ClientConnection::new(client_config, ServerName::try_from("a.test").unwrap())
                .unwrap();
        let mut tls = rustls::StreamOwned::new(conn, stream);
        let result = tls.write_all(b"hi").and_then(|_| {
            let mut buf = [0u8; 2];
            tls.read_exact(&mut buf)
        });
        let _ = server.join();
        match result {
            Ok(()) => Ok(tls.conn),
            Err(e) => Err(rustls::Error::General(e.to_string())),
        }
    }

    #[test]
    fn throwaway_handshake_is_tls13_with_hybrid_pq_group() {
        let conn = handshake_pair(throwaway_server_config("a.test").unwrap(), client_config())
            .expect("handshake with a throwaway certificate");
        assert_eq!(
            conn.protocol_version(),
            Some(rustls::ProtocolVersion::TLSv1_3)
        );
        assert_eq!(
            conn.negotiated_key_exchange_group().map(|g| g.name()),
            Some(rustls::NamedGroup::X25519MLKEM768)
        );
    }

    #[test]
    fn each_throwaway_certificate_has_a_fresh_key() {
        let (a, _) = throwaway_certificate("a.test").unwrap();
        let (b, _) = throwaway_certificate("a.test").unwrap();
        assert_ne!(a, b);
    }
}
