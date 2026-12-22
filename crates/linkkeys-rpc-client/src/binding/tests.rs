use super::*;
use liblinkkeys::crypto::{fingerprint, generate_keypair};
use std::net::{TcpListener, TcpStream};
use std::sync::mpsc;

type ServerStream = rustls::StreamOwned<rustls::ServerConnection, TcpStream>;

fn identity(domain: &str, algorithm: SigningAlgorithm) -> DomainIdentity {
    let (public_key, private_key) = generate_keypair(algorithm);
    DomainIdentity {
        domain: domain.to_string(),
        algorithm,
        public_key,
        private_key: Zeroizing::new(private_key),
    }
}

/// One-connection fake server with a throwaway certificate. `serve` runs on
/// the accepted TLS stream; what it returns goes back through the channel.
fn spawn_server<T: Send + 'static>(
    serve: impl FnOnce(&mut ServerStream) -> T + Send + 'static,
) -> (std::net::SocketAddr, mpsc::Receiver<T>) {
    let config = crate::tls::throwaway_server_config("server.test").unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let (sock, _) = listener.accept().unwrap();
        let conn = rustls::ServerConnection::new(config).unwrap();
        let mut stream = rustls::StreamOwned::new(conn, sock);
        let _ = tx.send(serve(&mut stream));
    });
    (addr, rx)
}

/// After the bind: the next frame, or `None` when the client sent none.
fn next_request(stream: &mut ServerStream) -> Option<RpcRequest> {
    let frame = read_frame(stream).ok()?;
    RpcRequest::decode(&frame).ok()
}

fn reply_ok(stream: &mut ServerStream, payload: Vec<u8>) {
    let reply = RpcResponse {
        id: None,
        status: csilgen_transport::Status::Ok,
        variant: None,
        error: None,
        payload,
    };
    send_frame(stream, &reply.encode().unwrap()).unwrap();
}

fn open(
    addr: std::net::SocketAddr,
    fingerprints: &[String],
    identity: Option<&DomainIdentity>,
) -> Result<BoundConnection<TcpStream>, ClientError> {
    let sock = TcpStream::connect(addr).unwrap();
    BoundConnection::open(sock, "server.test", fingerprints, identity)
}

#[test]
fn bind_verifies_the_server_and_then_sends_the_request() {
    let server = identity("server.test", SigningAlgorithm::MlDsa65);
    let pinned = vec![fingerprint(&server.public_key)];
    let (addr, seen) = spawn_server(move |stream| {
        answer_bind(stream, &server).unwrap();
        let request = next_request(stream).expect("a request after the bind");
        reply_ok(stream, b"pong".to_vec());
        (request.service, request.op)
    });

    let mut conn = open(addr, &pinned, None).expect("the bind succeeds");
    assert_eq!(conn.server_domain(), "server.test");
    assert_eq!(conn.client_domain(), None);
    assert_eq!(
        conn.negotiated_group(),
        Some(rustls::NamedGroup::X25519MLKEM768)
    );
    let reply = conn.call("Hello", "hello", Vec::new(), None).unwrap();
    assert_eq!(reply.payload, b"pong");
    assert_eq!(
        seen.recv().unwrap(),
        ("Hello".to_string(), "hello".to_string())
    );
}

#[test]
fn wrong_fingerprints_refuse_before_any_request() {
    let server = identity("server.test", SigningAlgorithm::MlDsa65);
    let other = identity("server.test", SigningAlgorithm::MlDsa65);
    let pinned = vec![fingerprint(&other.public_key)];
    let (addr, seen) = spawn_server(move |stream| {
        answer_bind(stream, &server).unwrap();
        next_request(stream).is_some()
    });

    let err = open(addr, &pinned, None)
        .err()
        .expect("the bind is refused");
    assert!(matches!(err, ClientError::Binding(_)), "{err}");
    assert!(
        !seen.recv().unwrap(),
        "the client must send no request to an unproven server"
    );
}

#[test]
fn empty_fingerprint_set_is_refused_before_the_handshake() {
    let (addr, _seen) = spawn_server(|_| ());
    let err = open(addr, &[], None).err().unwrap();
    assert!(matches!(err, ClientError::Binding(_)), "{err}");
}

#[test]
fn a_proof_from_another_session_is_refused() {
    let server = identity("server.test", SigningAlgorithm::MlDsa65);
    let pinned = vec![fingerprint(&server.public_key)];

    // Session 1: an honest bind. The server keeps the proof that it sent.
    let first = server.clone();
    let (addr, captured) = spawn_server(move |stream| {
        read_frame(stream).unwrap();
        let proof = first
            .prove(ChannelBindingRole::Server, &exporter(&stream.conn).unwrap())
            .unwrap();
        let response = ChannelBindResponse {
            server_proof: proof.clone(),
            client_domain: None,
        };
        reply_ok(
            stream,
            liblinkkeys::generated::encode_channel_bind_response(&response).unwrap(),
        );
        proof
    });
    open(addr, &pinned, None).expect("session 1 binds");
    let replayed = captured.recv().unwrap();

    // Session 2: a relay that sends the captured proof again.
    let (addr, seen) = spawn_server(move |stream| {
        read_frame(stream).unwrap();
        let response = ChannelBindResponse {
            server_proof: replayed,
            client_domain: None,
        };
        reply_ok(
            stream,
            liblinkkeys::generated::encode_channel_bind_response(&response).unwrap(),
        );
        next_request(stream).is_some()
    });
    let err = open(addr, &pinned, None)
        .err()
        .expect("the replay is refused");
    assert!(matches!(err, ClientError::Binding(_)), "{err}");
    assert!(!seen.recv().unwrap());
}

#[test]
fn the_client_proof_covers_this_session_and_needs_confirmation() {
    let server = identity("server.test", SigningAlgorithm::MlDsa65);
    let client = identity("client.test", SigningAlgorithm::MlDsa65);
    let pinned = vec![fingerprint(&server.public_key)];
    let client_pins = vec![fingerprint(&client.public_key)];
    let (addr, seen) = spawn_server(move |stream| {
        let proof = answer_bind(stream, &server)
            .unwrap()
            .expect("a client proof");
        let exporter = exporter(&stream.conn).unwrap();
        channel_binding::verify_proof(
            &proof,
            ChannelBindingRole::Client,
            Some("client.test"),
            &exporter,
            &client_pins,
        )
        .map_err(|e| e.to_string())
    });

    // `answer_bind` confirms no client domain, so the client refuses.
    let err = open(addr, &pinned, Some(&client))
        .err()
        .expect("an unconfirmed client domain is refused");
    assert!(matches!(err, ClientError::Binding(_)), "{err}");
    assert_eq!(seen.recv().unwrap(), Ok("client.test".to_string()));
}

#[test]
fn an_ed25519_domain_key_still_proves_the_server() {
    // During the migration window a domain's active signing key may still be
    // Ed25519, because that is what its DNS pins.
    let server = identity("server.test", SigningAlgorithm::Ed25519);
    let pinned = vec![fingerprint(&server.public_key)];
    let (addr, _seen) = spawn_server(move |stream| {
        answer_bind(stream, &server).unwrap();
    });
    let result = open(addr, &pinned, None);
    // Ed25519 verification follows the wall clock: refused after the sunset.
    if liblinkkeys::crypto::classical_accepted_at(&liblinkkeys::timestamp::now_whole_milliseconds())
    {
        let conn = result.expect("an Ed25519 proof verifies before the sunset");
        assert_eq!(conn.server_domain(), "server.test");
    } else {
        assert!(
            result.is_err(),
            "an Ed25519 proof is refused after the sunset"
        );
    }
}

#[test]
fn a_server_error_on_bind_is_returned() {
    let pinned = vec!["00".repeat(32)];
    let (addr, _seen) = spawn_server(|stream| {
        read_frame(stream).unwrap();
        let reply =
            RpcResponse::transport_error(csilgen_transport::Status::Unauthenticated, "refused");
        send_frame(stream, &reply.encode().unwrap()).unwrap();
    });
    let err = open(addr, &pinned, None).err().unwrap();
    assert!(matches!(err, ClientError::ServerError { .. }), "{err}");
}

#[test]
fn identity_debug_never_shows_the_private_key() {
    let id = identity("client.test", SigningAlgorithm::MlDsa65);
    let shown = format!("{id:?}");
    assert!(!shown.contains(&format!("{:?}", &id.private_key[..])));
    assert!(shown.contains(&fingerprint(&id.public_key)));
}
