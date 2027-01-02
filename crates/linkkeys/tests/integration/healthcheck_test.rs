//! `linkkeys healthcheck` against the real server, and against servers that are
//! not ready.

use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::{Child, Command, Output};
use std::time::{Duration, Instant};

fn linkkeys(args: &[&str], port: u16, disable_tls: bool) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_linkkeys"));
    command
        .args(args)
        .env("HTTPS_PORT", port.to_string())
        .env("DISABLE_TLS", disable_tls.to_string())
        // A proxy setting must not send the check to another host.
        .env("ALL_PROXY", "http://127.0.0.1:1")
        .env("NO_PROXY", "")
        .env_remove("DOMAIN_NAME")
        .env_remove("LINKKEYS_SERVER");
    command
}

fn healthcheck(port: u16, disable_tls: bool) -> Output {
    linkkeys(&["healthcheck", "--local-http"], port, disable_tls)
        .output()
        .unwrap()
}

/// `linkkeys healthcheck` over TCP, with no database access.
fn tcp_healthcheck(args: &[&str], fingerprints: &str) -> Command {
    let mut command = linkkeys(&["healthcheck"], 1, true);
    command
        .args(args)
        .env("LINKKEYS_FINGERPRINTS", fingerprints)
        .env("LINKKEYS_ALLOW_PRIVATE_PEERS", "true")
        .env("DATABASE_BACKEND", "sqlite")
        .env("DATABASE_URL", "/nonexistent/linkkeys.db")
        .env("DOMAIN_KEY_PASSPHRASE", "not-the-server-passphrase");
    command
}

/// `linkkeys healthcheck --http --server` for an HTTPS port.
fn https_healthcheck(port: u16, allow_invalid_certs: bool) -> Output {
    let server = format!("127.0.0.1:{port}");
    linkkeys(&["healthcheck", "--http", "--server", &server], 1, true)
        .env("NO_PROXY", "127.0.0.1")
        .env("ALLOW_INVALID_CERTS", allow_invalid_certs.to_string())
        .output()
        .unwrap()
}

/// `linkkeys healthcheck --http --server http://` for a plain HTTP port.
fn plain_http_healthcheck(port: u16) -> Output {
    let server = format!("http://127.0.0.1:{port}");
    linkkeys(&["healthcheck", "--http", "--server", &server], 1, false)
        .env("NO_PROXY", "127.0.0.1")
        .env_remove("ALLOW_INVALID_CERTS")
        .output()
        .unwrap()
}

fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn assert_ready_server_passes(disable_tls: bool) {
    let dir = std::env::temp_dir().join(format!("linkkeys-healthcheck-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir(&dir).unwrap();
    let port = free_port();
    let tcp_port = free_port();
    let with_database = |args: &[&str]| {
        let mut command = linkkeys(args, port, disable_tls);
        command
            .env("DATABASE_BACKEND", "sqlite")
            .env("DATABASE_URL", dir.join("test.db"))
            .env("DOMAIN_NAME", "health.example")
            .env("DOMAIN_KEY_PASSPHRASE", "healthcheck-test")
            .env("TCP_PORT", tcp_port.to_string());
        command
    };
    assert!(with_database(&["domain", "init"])
        .output()
        .unwrap()
        .status
        .success());
    let keys = with_database(&["domain", "list-keys"]).output().unwrap();
    let fingerprints = String::from_utf8(keys.stdout)
        .unwrap()
        .lines()
        .filter(|line| line.split_whitespace().nth(1) == Some("sign"))
        .filter_map(|line| line.split_whitespace().last())
        .collect::<Vec<_>>()
        .join(",");
    let server = Server(with_database(&["serve"]).spawn().unwrap());

    let deadline = Instant::now() + Duration::from_secs(60);
    let mut result = healthcheck(port, disable_tls);
    while !result.status.success() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(200));
        result = healthcheck(port, disable_tls);
    }
    let address = format!("127.0.0.1:{tcp_port}");
    let to_server = ["--server", address.as_str()];
    let remote = tcp_healthcheck(&to_server, &fingerprints).output().unwrap();
    let with_domain = [&to_server[..], &["--domain", "health.example"]].concat();
    let with_domain = tcp_healthcheck(&with_domain, &fingerprints)
        .output()
        .unwrap();
    // No flag: the address is LINKKEYS_SERVER, not the one of DOMAIN_NAME.
    let from_env = tcp_healthcheck(&[], &fingerprints)
        .env("LINKKEYS_SERVER", "127.0.0.1")
        .env("TCP_PORT", tcp_port.to_string())
        .env("DOMAIN_NAME", "health.invalid")
        .output()
        .unwrap();
    let wrong_key = tcp_healthcheck(&to_server, &"0".repeat(64))
        .output()
        .unwrap();
    let https = (!disable_tls).then(|| {
        (
            https_healthcheck(port, true),
            https_healthcheck(port, false),
        )
    });
    let plain_http = plain_http_healthcheck(port);
    drop(server);
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(result.status.success(), "{result:?}");

    assert!(remote.status.success(), "{remote:?}");
    assert!(with_domain.status.success(), "{with_domain:?}");
    assert!(from_env.status.success(), "{from_env:?}");
    if let Some((accepted, refused)) = https {
        assert!(accepted.status.success(), "{accepted:?}");
        assert_eq!(refused.status.code(), Some(1));
    }
    // Plain HTTP passes only for a server without TLS.
    assert_eq!(plain_http.status.success(), disable_tls, "{plain_http:?}");
    assert_eq!(wrong_key.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&wrong_key.stderr).contains("not DNS-pinned"));

    let stopped = tcp_healthcheck(&to_server, &fingerprints).output().unwrap();
    assert_eq!(stopped.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&stopped.stderr).contains("connection error"));

    let stopped = healthcheck(port, disable_tls);
    assert_eq!(stopped.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&stopped.stderr).contains("could not connect"));
}

#[test]
fn healthcheck_passes_for_a_ready_https_server() {
    assert_ready_server_passes(false);
}

#[test]
fn healthcheck_passes_for_a_ready_http_server() {
    assert_ready_server_passes(true);
}

/// A server that answers each request with `response`.
fn answer_with(response: &'static [u8]) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let _ = stream.read(&mut [0; 1024]);
            let _ = stream.write_all(response);
        }
    });
    port
}

#[test]
fn healthcheck_passes_only_for_a_true_result() {
    let passes = healthcheck(
        answer_with(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n\xa1fresult\xf5"),
        true,
    );
    assert!(passes.status.success(), "{passes:?}");

    let refused: [(&[u8], &str); 5] = [
        (
            b"HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n\xa1fresult\xf5",
            "status 503",
        ),
        (
            b"HTTP/1.1 303 See Other\r\nLocation: /\r\nConnection: close\r\n\r\n",
            "status 303",
        ),
        (
            b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n\xa1fresult\xf4",
            "the result is false",
        ),
        (
            b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n",
            "not a check result",
        ),
        (
            b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n<html></html>",
            "not a check result",
        ),
    ];
    for (response, reason) in refused {
        let result = healthcheck(answer_with(response), true);
        assert_eq!(result.status.code(), Some(1));
        let stderr = String::from_utf8_lossy(&result.stderr).to_string();
        assert!(stderr.contains(reason), "{stderr}");
    }
}

/// The error of a check that cannot pass. It names the address that the check
/// used and, over TCP, the domain whose keys it asked for. The names are in
/// `.invalid`, so no DNS record or server can exist for them.
fn target_error(args: &[&str], linkkeys_server: bool, domain_name: bool) -> String {
    let mut command = linkkeys(&["healthcheck"], 1, false);
    command
        .args(args)
        .env_remove("LINKKEYS_FINGERPRINTS")
        .env_remove("TCP_PORT");
    if linkkeys_server {
        command.env("LINKKEYS_SERVER", "env-server.invalid");
    }
    if domain_name {
        command.env("DOMAIN_NAME", "own.invalid");
    }
    let output = command.output().unwrap();
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    String::from_utf8(output.stderr).unwrap()
}

const DOMAIN: [&str; 2] = ["--domain", "flag.invalid"];
const SERVER: [&str; 2] = ["--server", "flag-server.invalid:1"];

#[test]
fn healthcheck_over_tcp_uses_the_address_and_keys_of_its_target() {
    let both = [DOMAIN, SERVER].concat();
    // (flags, LINKKEYS_SERVER set, DOMAIN_NAME set, address, domain of the keys)
    let cases: [(&[&str], bool, bool, &str, &str); 10] = [
        (&DOMAIN, false, false, "flag.invalid:4987", "flag.invalid"),
        (&DOMAIN, true, true, "flag.invalid:4987", "flag.invalid"),
        (&SERVER, false, false, SERVER[1], "flag-server.invalid"),
        (&SERVER, true, true, SERVER[1], "flag-server.invalid"),
        (&both, false, false, SERVER[1], "flag.invalid"),
        (&both, true, true, SERVER[1], "flag.invalid"),
        (&[], false, true, "own.invalid:4987", "own.invalid"),
        (
            &[],
            true,
            false,
            "env-server.invalid:4987",
            "env-server.invalid",
        ),
        (&[], true, true, "env-server.invalid:4987", "own.invalid"),
        (&[], false, false, "localhost:4987", "localhost"),
    ];
    for (args, linkkeys_server, domain_name, address, keys) in cases {
        let error = target_error(args, linkkeys_server, domain_name);
        let case = format!("{args:?} {linkkeys_server} {domain_name}: {error}");
        assert!(error.contains(&format!("Not ready: {address}: ")), "{case}");
        assert!(
            error.contains(&format!("resolution for {keys}: ")),
            "{case}"
        );
    }
}

#[test]
fn healthcheck_over_http_uses_the_address_of_its_target() {
    let both = [DOMAIN, SERVER].concat();
    // (flags, LINKKEYS_SERVER set, DOMAIN_NAME set, address)
    let cases: [(&[&str], bool, bool, &str); 9] = [
        (&DOMAIN, false, false, "https://flag.invalid/readiness"),
        (&DOMAIN, true, true, "https://flag.invalid/readiness"),
        (
            &SERVER,
            false,
            false,
            "https://flag-server.invalid:1/readiness",
        ),
        (
            &SERVER,
            true,
            true,
            "https://flag-server.invalid:1/readiness",
        ),
        (
            &both,
            false,
            false,
            "https://flag-server.invalid:1/readiness",
        ),
        (&both, true, true, "https://flag-server.invalid:1/readiness"),
        (&[], false, true, "https://own.invalid/readiness"),
        (&[], true, false, "https://env-server.invalid/readiness"),
        (&[], true, true, "https://own.invalid/readiness"),
    ];
    for (flags, linkkeys_server, domain_name, address) in cases {
        let args = [&["--http"], flags].concat();
        let error = target_error(&args, linkkeys_server, domain_name);
        assert!(
            error.contains(&format!("Not ready: {address}: ")),
            "{args:?} {linkkeys_server} {domain_name}: {error}"
        );
    }
    for server in ["http://flag.invalid:1", "https://flag.invalid:1"] {
        let error = target_error(&["--http", "--server", server], true, true);
        assert!(
            error.contains(&format!("Not ready: {server}/readiness: ")),
            "{error}"
        );
    }
    let error = target_error(&["--http"], false, false);
    assert!(error.contains("no server to check"), "{error}");
}

/// A container has DOMAIN_NAME, and its check must stay on this machine.
#[test]
fn local_http_healthcheck_ignores_the_variables_and_refuses_a_target() {
    for args in [&["--local-http"][..], &["--local-http", "--http"]] {
        for variables in [false, true] {
            let error = target_error(args, variables, variables);
            assert!(
                error.contains("Not ready: https://127.0.0.1:1/readiness: "),
                "{args:?} {variables}: {error}"
            );
        }
    }
    for target in [DOMAIN, SERVER] {
        let args = [&["healthcheck", "--local-http"], &target[..]].concat();
        let output = linkkeys(&args, 1, false).output().unwrap();
        assert_eq!(output.status.code(), Some(2), "{output:?}");
    }
}

/// The listener never accepts, so the connection opens but no answer comes.
#[test]
fn local_http_healthcheck_gives_up_on_a_server_that_does_not_answer() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let start = Instant::now();
    let checks = [false, true].map(|disable_tls| {
        linkkeys(&["healthcheck", "--local-http"], port, disable_tls)
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap()
    });
    for mut check in checks {
        // Kill a check that hangs, so that the test fails and does not hang too.
        while check.try_wait().unwrap().is_none() {
            if start.elapsed() > Duration::from_secs(20) {
                check.kill().unwrap();
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let output = check.wait_with_output().unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("timed out"), "{stderr}");
    }
}
