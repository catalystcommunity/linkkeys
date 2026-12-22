//! `linkkeys device ...`: sign in without a browser.
//!
//! The device talks to the home domain of the account over TCP CSIL-RPC. TLS
//! is bound to the key fingerprints that the domain publishes in its
//! `_linkkeys` DNS record (or to `LINKKEYS_FINGERPRINTS`): the server must
//! prove one of those keys in the channel bind before any request is sent. The server address
//! is `--server`, else the `tcp=` endpoint of the `_linkkeys_apis` DNS record,
//! else `<domain>:<default port>`. The keys of the domain come from
//! `DomainKeys/get-domain-keys` on the same connection and are pinned to the
//! same fingerprints, so the CLI checks the domain signatures on the
//! enrollment record and on the status.

use super::{DeviceCommands, EXIT_BROWSER_SIGN_IN_REQUIRED, EXIT_NO_CONFIRMATION};
use liblinkkeys::claims::DomainKeySet;
use liblinkkeys::timestamp::Rfc3339 as _;
use linkkeys_device::{
    DeviceStore, EnrollOptions, Enrollment, Error, KeyProtection, Reply, SignInRequestDescription,
    Transport, TransportError,
};
use std::io::{IsTerminal, Read};
use zeroize::Zeroizing;

const TOKEN_ENV: &str = "LINKKEYS_DEVICE_TOKEN";
const PASSPHRASE_ENV: &str = "LINKKEYS_DEVICE_PASSPHRASE";

/// The pinned TCP client of the CLI as a device transport.
struct PinnedTcp {
    addr: String,
    hostname: String,
    fingerprints: Vec<String>,
}

impl Transport for PinnedTcp {
    fn call(&self, service: &str, op: &str, payload: Vec<u8>) -> Result<Reply, TransportError> {
        linkkeys_rpc_client::call(
            &self.addr,
            &self.hostname,
            &self.fingerprints,
            None,
            service,
            op,
            payload,
            None,
        )
        .map(|reply| Reply {
            variant: reply.variant,
            payload: reply.payload,
        })
        .map_err(|e| match e {
            linkkeys_rpc_client::ClientError::ServerError { status, message } => {
                TransportError::Server { status, message }
            }
            other => TransportError::Failed(other.to_string()),
        })
    }
}

fn fail(message: impl std::fmt::Display) -> ! {
    eprintln!("Error: {message}");
    std::process::exit(1);
}

/// The `tcp=` endpoint of the `_linkkeys_apis` record of `domain`.
async fn dns_tcp_endpoint(domain: &str) -> Option<String> {
    let name = liblinkkeys::dns::linkkeys_apis_dns_name(domain);
    let records = linkkeys::net::Net::production()
        .dns
        .txt_lookup(&name)
        .await
        .ok()?;
    records
        .iter()
        .find_map(|t| liblinkkeys::dns::parse_linkkeys_apis_txt(t).ok())
        .and_then(|apis| apis.tcp)
}

async fn connect(domain: &str, server: Option<&str>) -> PinnedTcp {
    let fingerprints = match std::env::var("LINKKEYS_FINGERPRINTS") {
        Ok(pinned) => pinned
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect(),
        Err(_) => linkkeys::dns::resolve_fingerprints(domain)
            .unwrap_or_else(|e| fail(format!("DNS fingerprint resolution for {domain}: {e}"))),
    };
    if fingerprints.is_empty() {
        fail("LINKKEYS_FINGERPRINTS is set but empty");
    }
    let addr = match server {
        Some(s) => s.to_string(),
        None => match dns_tcp_endpoint(domain).await {
            Some(addr) => addr,
            None => format!("{domain}:{}", liblinkkeys::dns::DEFAULT_TCP_PORT),
        },
    };
    let hostname = linkkeys_rpc_client::extract_hostname(&addr).to_string();
    PinnedTcp {
        addr,
        hostname,
        fingerprints,
    }
}

/// The signing keys of the home domain, pinned to the DNS fingerprints.
fn home_domain_keys(transport: &PinnedTcp, domain: &str) -> DomainKeySet {
    let payload =
        liblinkkeys::generated::encode_empty_request(&liblinkkeys::generated::EmptyRequest {})
            .unwrap_or_else(|e| fail(e));
    let reply = transport
        .call("DomainKeys", "get-domain-keys", payload)
        .unwrap_or_else(|e| fail(format!("could not get the keys of {domain}: {e}")));
    let response = liblinkkeys::generated::decode_get_domain_keys_response(&reply.payload)
        .unwrap_or_else(|e| fail(format!("could not read the keys of {domain}: {e}")));
    if !response.domain.eq_ignore_ascii_case(domain) {
        fail(format!(
            "the server at {} is for domain {}, not {domain}",
            transport.addr, response.domain
        ));
    }
    let keys = liblinkkeys::dns::pin_keys_to_fingerprints(response.keys, &transport.fingerprints);
    if keys.is_empty() {
        fail(format!(
            "no key of {domain} matches its published fingerprints"
        ));
    }
    DomainKeySet {
        domain: response.domain,
        keys,
    }
}

// ---------------------------------------------------------------------------
// Secrets from the terminal
// ---------------------------------------------------------------------------

/// Read one line from the terminal with no echo. Reads `/dev/tty`, so it
/// works also when stdin is a pipe.
#[cfg(unix)]
fn prompt_secret(prompt: &str) -> std::io::Result<Zeroizing<String>> {
    use std::io::{BufRead, Write};
    use std::os::fd::AsRawFd;

    struct EchoGuard {
        fd: i32,
        saved: libc::termios,
    }
    impl Drop for EchoGuard {
        fn drop(&mut self) {
            // SAFETY: `fd` is open for the life of the guard; `saved` came
            // from `tcgetattr` on the same fd.
            unsafe { libc::tcsetattr(self.fd, libc::TCSANOW, &self.saved) };
        }
    }

    let mut tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")?;
    let fd = tty.as_raw_fd();
    // SAFETY: `termios` is plain data; `tcgetattr` fills it for an open fd.
    let mut saved: libc::termios = unsafe { std::mem::zeroed() };
    if unsafe { libc::tcgetattr(fd, &mut saved) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let mut quiet = saved;
    quiet.c_lflag &= !libc::ECHO;
    quiet.c_lflag |= libc::ECHONL;
    // SAFETY: as above.
    if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &quiet) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let guard = EchoGuard { fd, saved };
    tty.write_all(prompt.as_bytes())?;
    tty.flush()?;
    let mut line = Zeroizing::new(String::new());
    std::io::BufReader::new(&tty).read_line(&mut line)?;
    drop(guard);
    let trimmed = Zeroizing::new(line.trim_end_matches(['\r', '\n']).to_string());
    Ok(trimmed)
}

#[cfg(not(unix))]
fn prompt_secret(_prompt: &str) -> std::io::Result<Zeroizing<String>> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "no terminal prompt on this platform",
    ))
}

/// Ask a yes or no question on the terminal. Reads `/dev/tty`, because stdin
/// can carry the signed request. True only for the answer `y` or `yes`. An
/// error when the process has no terminal.
#[cfg(unix)]
fn ask_on_terminal(text: &str) -> std::io::Result<bool> {
    use std::io::{BufRead, Write};
    let mut tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")?;
    tty.write_all(text.as_bytes())?;
    tty.flush()?;
    let mut line = String::new();
    std::io::BufReader::new((&tty).take(256)).read_line(&mut line)?;
    Ok(matches!(
        line.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

#[cfg(not(unix))]
fn ask_on_terminal(_text: &str) -> std::io::Result<bool> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "no terminal prompt on this platform",
    ))
}

fn env_secret(name: &str) -> Option<Zeroizing<String>> {
    std::env::var(name)
        .ok()
        .filter(|v| !v.is_empty())
        .map(Zeroizing::new)
}

/// The enrollment token: env, else stdin when it is not a terminal, else a
/// prompt.
fn read_token() -> Zeroizing<String> {
    if let Some(token) = env_secret(TOKEN_ENV) {
        return Zeroizing::new(token.trim().to_string());
    }
    let token = if !std::io::stdin().is_terminal() {
        let mut text = Zeroizing::new(String::new());
        std::io::stdin()
            .read_to_string(&mut text)
            .unwrap_or_else(|e| fail(format!("could not read the token from stdin: {e}")));
        Zeroizing::new(text.trim().to_string())
    } else {
        prompt_secret("Enrollment token: ").unwrap_or_else(|e| {
            fail(format!(
                "could not read the token ({e}); set {TOKEN_ENV} or give it on stdin"
            ))
        })
    };
    if token.is_empty() {
        fail("the enrollment token is empty");
    }
    token
}

/// The passphrase: env, else a prompt. With `confirm`, the prompt asks two
/// times.
fn read_passphrase(confirm: bool) -> Zeroizing<String> {
    if let Some(p) = env_secret(PASSPHRASE_ENV) {
        return p;
    }
    let ask = |prompt: &str| {
        prompt_secret(prompt).unwrap_or_else(|e| {
            fail(format!(
                "could not read the passphrase ({e}); set {PASSPHRASE_ENV}"
            ))
        })
    };
    let first = ask("Device key passphrase: ");
    if first.is_empty() {
        fail("the passphrase is empty; use --no-passphrase for an unencrypted key");
    }
    if confirm && *ask("Passphrase again: ") != *first {
        fail("the passphrases are not the same");
    }
    first
}

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

fn open_store() -> DeviceStore {
    DeviceStore::open_default().unwrap_or_else(|e| fail(e))
}

/// The enrollment for `domain`: the one for `account`, or the only one.
fn select(store: &DeviceStore, domain: &str, account: Option<&str>) -> Enrollment {
    if let Some(account) = account {
        return store.get(domain, account).unwrap_or_else(|e| fail(e));
    }
    let mut found = store.list_for_domain(domain).unwrap_or_else(|e| fail(e));
    match found.len() {
        1 => found.remove(0),
        0 => fail(format!("this device has no enrollment for {domain}")),
        _ => {
            eprintln!("This device has more than one enrollment for {domain}. Use --account:");
            for e in &found {
                eprintln!("  --account {}{}", e.account_id(), label_suffix(e));
            }
            std::process::exit(2);
        }
    }
}

fn label_suffix(e: &Enrollment) -> String {
    e.label().map(|l| format!(" ({l})")).unwrap_or_default()
}

fn unlock(e: &Enrollment) -> linkkeys_device::UnlockedDevice {
    let passphrase = e.key_encrypted().then(|| read_passphrase(false));
    e.unlock(passphrase.as_ref().map(|p| p.as_bytes()))
        .unwrap_or_else(|err| fail(err))
}

/// Unlock `e`, and when its key is classical (Ed25519, enrolled before the
/// post-quantum migration) replace it with an ML-DSA-65 key first. The new key
/// file gets the same passphrase.
fn unlock_current(
    store: &DeviceStore,
    e: &Enrollment,
    transport: &PinnedTcp,
) -> linkkeys_device::UnlockedDevice {
    let passphrase = e.key_encrypted().then(|| read_passphrase(false));
    let device = e
        .unlock(passphrase.as_ref().map(|p| p.as_bytes()))
        .unwrap_or_else(|err| fail(err));
    if !device.needs_rekey() {
        return device;
    }
    eprintln!(
        "This device key is classical ({}). Replacing it with a post-quantum key.",
        e.algorithm().as_str()
    );
    let keys = home_domain_keys(transport, e.domain());
    let protection = match &passphrase {
        Some(p) => KeyProtection::Passphrase(p.as_bytes()),
        None => KeyProtection::Unencrypted,
    };
    let device = device
        .rekey(transport, store, protection, Some(&keys))
        .unwrap_or_else(|err| fail(format!("could not replace the device key: {err}")));
    eprintln!(
        "New device key: device_key_id={}",
        device.enrollment().device_key_id()
    );
    device
}

fn read_signed_request(file: Option<&str>) -> String {
    let text = match file {
        Some(path) => std::fs::read_to_string(path)
            .unwrap_or_else(|e| fail(format!("could not read {path}: {e}"))),
        None => {
            if std::io::stdin().is_terminal() {
                eprintln!("Paste the signed request, then press Ctrl-D:");
            }
            let mut text = String::new();
            std::io::stdin()
                .read_to_string(&mut text)
                .unwrap_or_else(|e| fail(format!("could not read stdin: {e}")));
            text
        }
    };
    let text = text.trim().to_string();
    if text.is_empty() {
        fail("the signed request is empty");
    }
    text
}

/// The text that shows what a signed request asks for. Each value is
/// already safe to show (see [`SignInRequestDescription`]).
fn describe(d: &SignInRequestDescription) -> String {
    let or_none = |s: &str| {
        if s.is_empty() {
            "(none)".to_string()
        } else {
            s.to_string()
        }
    };
    let list = |claims: &[String]| {
        if claims.is_empty() {
            "(none)".to_string()
        } else {
            claims.join(", ")
        }
    };
    let mut text = format!(
        "This request signs you in to an application:\n  \
         Relying party:   {}\n  \
         Application:     {} (id {}, at {})\n  \
         Callback host:   {}\n  \
         Required claims: {}\n  \
         Optional claims: {}\n",
        or_none(&d.relying_party),
        or_none(&d.application_name),
        or_none(&d.application_id),
        or_none(&d.application_domain),
        or_none(&d.callback_host),
        list(&d.required_claims),
        list(&d.optional_claims),
    );
    if d.callback_host_is_unusual {
        text.push_str(
            "  WARNING: The callback URL is not a plain https URL with a plain host name. The \
             host can look like a different name. The command removes tabs, line breaks, and \
             the spaces and control characters at the start and end of the URL. In the host \
             and the port, the command shows each remaining space as \\u{code point}. It shows \
             each other character that is not printable ASCII in the same form.\n",
        );
    }
    if d.claims_not_shown > 0 {
        text.push_str(&format!(
            "  And {} more claim type(s).\n",
            d.claims_not_shown
        ));
    }
    text.push_str(
        "Your home domain checks the signature of the application. Sign in only to an \
         application that you started a sign-in at.\n",
    );
    text
}

/// Show what `signed_request` asks for, and stop unless the user says yes or
/// `yes` is set. Runs before the key is unlocked and before any network use.
fn confirm_sign_in(signed_request: &str, yes: bool) {
    let description =
        linkkeys_device::describe_sign_in_request(signed_request).unwrap_or_else(|e| fail(e));
    let text = describe(&description);
    eprint!("{text}");
    if yes {
        return;
    }
    // When stderr is not the terminal, the person at the terminal must also
    // see what the question is about.
    let question = if std::io::stderr().is_terminal() {
        "Sign in to this application? [y/N] ".to_string()
    } else {
        format!("{text}Sign in to this application? [y/N] ")
    };
    match ask_on_terminal(&question) {
        Ok(true) => {}
        Ok(false) => {
            eprintln!("Not signed in. Nothing was sent to the home domain.");
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!(
                "Error: cannot ask for confirmation, because there is no terminal ({e}). \
                 Nothing was sent to the home domain. To sign in with no terminal, check the \
                 request above, then give --yes."
            );
            std::process::exit(EXIT_NO_CONFIRMATION);
        }
    }
}

pub async fn handle(cmd: DeviceCommands) {
    match cmd {
        DeviceCommands::Enroll {
            domain,
            label,
            no_passphrase,
            server,
        } => {
            let domain = linkkeys_device::normalize_domain(&domain).unwrap_or_else(|e| fail(e));
            let store = open_store();
            let token = read_token();
            let passphrase = (!no_passphrase).then(|| read_passphrase(true));
            let transport = connect(&domain, server.as_deref()).await;
            let keys = home_domain_keys(&transport, &domain);
            let enrollment = linkkeys_device::enroll(
                &store,
                &transport,
                EnrollOptions {
                    domain: &domain,
                    token: &token,
                    key_protection: match &passphrase {
                        Some(p) => KeyProtection::Passphrase(p.as_bytes()),
                        None => KeyProtection::Unencrypted,
                    },
                    label: label.as_deref(),
                    home_domain_keys: Some(&keys),
                },
            )
            .unwrap_or_else(|e| fail(e));
            println!(
                "Enrolled: domain={} account={} device_key_id={}",
                enrollment.domain(),
                enrollment.account_id(),
                enrollment.device_key_id()
            );
            if !enrollment.key_encrypted() {
                eprintln!(
                    "WARNING: the device key is NOT encrypted. Anyone who can read {} as this \
                     OS user can sign in as this account.",
                    enrollment.path().display()
                );
            }
        }
        DeviceCommands::List => {
            let store = open_store();
            let all = store.list().unwrap_or_else(|e| fail(e));
            for e in &all {
                println!(
                    "  {} account={} device_key_id={} label={} protection={} key={}",
                    e.domain(),
                    e.account_id(),
                    e.device_key_id(),
                    e.label().unwrap_or("(none)"),
                    e.protection().as_str(),
                    if e.key_encrypted() {
                        "encrypted"
                    } else {
                        "NOT encrypted"
                    }
                );
            }
            println!("{} enrollment(s) in {}", all.len(), store.path().display());
        }
        DeviceCommands::Token {
            domain,
            account,
            label,
            server,
        } => {
            let store = open_store();
            let e = select(&store, &domain, account.as_deref());
            let transport = connect(e.domain(), server.as_deref()).await;
            let device = unlock_current(&store, &e, &transport);
            let response = device
                .create_enrollment_token(&transport, label.as_deref())
                .unwrap_or_else(|err| fail(err));
            println!("{}", response.token);
            eprintln!(
                "The token is for one new device of account {}. It expires at {}.",
                e.account_id(),
                response.expires_at.to_rfc3339()
            );
        }
        DeviceCommands::Authorize {
            domain,
            account,
            signed_request_file,
            yes,
            server,
        } => {
            let store = open_store();
            let e = select(&store, &domain, account.as_deref());
            let signed_request = read_signed_request(signed_request_file.as_deref());
            confirm_sign_in(&signed_request, yes);
            let transport = connect(e.domain(), server.as_deref()).await;
            let device = unlock_current(&store, &e, &transport);
            match device.authorize(&transport, &signed_request) {
                Ok(url) => println!("{url}"),
                Err(Error::BrowserSignInRequired { code, message }) => {
                    eprintln!("{message}");
                    eprintln!(
                        "Sign in to this application in a browser, then try again \
                         (reason: {}).",
                        code.as_str()
                    );
                    std::process::exit(EXIT_BROWSER_SIGN_IN_REQUIRED);
                }
                Err(Error::HomeSignInRequired { domain, message }) => {
                    eprintln!("{message}");
                    eprintln!(
                        "Sign in to your home domain {domain} in a browser, then try again \
                         (reason: {}).",
                        linkkeys_device::DeviceAuthorizeRefusalCode::SignInRequired.as_str()
                    );
                    std::process::exit(EXIT_BROWSER_SIGN_IN_REQUIRED);
                }
                Err(err) => fail(err),
            }
        }
        DeviceCommands::Status {
            domain,
            account,
            server,
        } => {
            let store = open_store();
            let e = select(&store, &domain, account.as_deref());
            let transport = connect(e.domain(), server.as_deref()).await;
            let keys = home_domain_keys(&transport, e.domain());
            let status = linkkeys_device::enrollment_status(&transport, &e, Some(&keys))
                .unwrap_or_else(|err| fail(err));
            println!(
                "{} account={} device_key_id={} state={}{} checked_at={}",
                e.domain(),
                e.account_id(),
                e.device_key_id(),
                status.state.as_str(),
                status
                    .revoked_at
                    .map(|t| format!(" revoked_at={}", t.to_rfc3339()))
                    .unwrap_or_default(),
                status.checked_at.to_rfc3339()
            );
            if status.state == liblinkkeys::generated::types::DeviceEnrollmentState::Unknown {
                // The home domain gives this one answer for more than one
                // cause, so that it does not show the state of an account.
                eprintln!(
                    "The home domain does not know this enrollment, or the account cannot use \
                     devices now. Ask the administrator of the domain."
                );
            }
        }
        DeviceCommands::Unenroll {
            domain,
            account,
            server,
        } => {
            let store = open_store();
            let e = select(&store, &domain, account.as_deref());
            let device = unlock(&e);
            let transport = connect(e.domain(), server.as_deref()).await;
            let revoked_at = device
                .unenroll(&transport, &store)
                .unwrap_or_else(|err| fail(err));
            println!(
                "Unenrolled: device_key_id={} revoked_at={}",
                e.device_key_id(),
                revoked_at.to_rfc3339()
            );
        }
        DeviceCommands::Remove { domain, account } => {
            let store = open_store();
            let e = select(&store, &domain, account.as_deref());
            store
                .remove(e.domain(), e.account_id())
                .unwrap_or_else(|err| fail(err));
            println!(
                "Local files removed. The enrollment is still valid at {}; revoke it with \
                 `linkkeys account revoke-device {}`.",
                e.domain(),
                e.device_key_id()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Cli, Commands};
    use clap::{CommandFactory, Parser};

    #[test]
    fn the_cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    fn parses(args: &[&str]) -> Commands {
        Cli::try_parse_from(args)
            .unwrap_or_else(|e| panic!("{args:?}: {e}"))
            .command
    }

    #[test]
    fn device_subcommands_parse() {
        use super::super::DeviceCommands as D;
        match parses(&[
            "linkkeys",
            "device",
            "enroll",
            "--domain",
            "example.com",
            "--label",
            "ci",
            "--no-passphrase",
            "--server",
            "idp.example.com:9000",
        ]) {
            Commands::Device(D::Enroll {
                domain,
                label,
                no_passphrase,
                server,
            }) => {
                assert_eq!(domain, "example.com");
                assert_eq!(label.as_deref(), Some("ci"));
                assert!(no_passphrase);
                assert_eq!(server.as_deref(), Some("idp.example.com:9000"));
            }
            _ => panic!("enroll"),
        }
        assert!(matches!(
            parses(&["linkkeys", "device", "list"]),
            Commands::Device(D::List)
        ));
        assert!(matches!(
            parses(&[
                "linkkeys",
                "device",
                "token",
                "--domain",
                "d.example",
                "--account",
                "a",
                "--label",
                "phone"
            ]),
            Commands::Device(D::Token {
                account: Some(_),
                label: Some(_),
                ..
            })
        ));
        assert!(matches!(
            parses(&[
                "linkkeys",
                "device",
                "authorize",
                "--domain",
                "d.example",
                "--signed-request-file",
                "r.txt"
            ]),
            Commands::Device(D::Authorize {
                signed_request_file: Some(_),
                account: None,
                yes: false,
                ..
            })
        ));
        assert!(matches!(
            parses(&[
                "linkkeys",
                "device",
                "authorize",
                "--domain",
                "d.example",
                "--yes"
            ]),
            Commands::Device(D::Authorize { yes: true, .. })
        ));
        assert!(matches!(
            parses(&["linkkeys", "device", "status", "--domain", "d.example"]),
            Commands::Device(D::Status { .. })
        ));
        assert!(matches!(
            parses(&[
                "linkkeys",
                "device",
                "unenroll",
                "--domain",
                "d.example",
                "--account",
                "a"
            ]),
            Commands::Device(D::Unenroll { .. })
        ));
        assert!(matches!(
            parses(&["linkkeys", "device", "remove", "--domain", "d.example"]),
            Commands::Device(D::Remove { .. })
        ));
        // The token is never an argument.
        assert!(Cli::try_parse_from([
            "linkkeys", "device", "enroll", "--domain", "d", "--token", "x"
        ])
        .is_err());
        // The domain is required.
        assert!(Cli::try_parse_from(["linkkeys", "device", "status"]).is_err());
    }

    #[test]
    fn account_device_and_application_claim_subcommands_parse() {
        use super::super::{AccountCommands as A, ClaimCommands as C, PolicyCommands as P};
        assert!(matches!(
            parses(&["linkkeys", "account", "create-device-token", "--label", "x"]),
            Commands::Account(A::CreateDeviceToken { label: Some(_), .. })
        ));
        assert!(matches!(
            parses(&["linkkeys", "account", "list-devices"]),
            Commands::Account(A::ListDevices { .. })
        ));
        assert!(matches!(
            parses(&["linkkeys", "account", "revoke-device", "abc"]),
            Commands::Account(A::RevokeDevice { .. })
        ));
        assert!(matches!(
            parses(&["linkkeys", "policy", "list-application-claim-types"]),
            Commands::Policy(P::ListApplicationClaimTypes { .. })
        ));
        match parses(&[
            "linkkeys",
            "policy",
            "set-application-claim-type",
            "tier",
            "--label",
            "Tier",
            "--value-type",
            "text",
            "--set-by",
            "account-owner",
        ]) {
            Commands::Policy(P::SetApplicationClaimType {
                max_bytes, set_by, ..
            }) => {
                assert_eq!(max_bytes, 33792);
                assert_eq!(set_by, "account-owner");
            }
            _ => panic!("set-application-claim-type"),
        }
        assert!(matches!(
            parses(&[
                "linkkeys",
                "policy",
                "remove-application-claim-type",
                "tier"
            ]),
            Commands::Policy(P::RemoveApplicationClaimType { .. })
        ));
        assert!(matches!(
            parses(&[
                "linkkeys",
                "claim",
                "list-application-claims",
                "u",
                "--application-id",
                "app"
            ]),
            Commands::Claim(C::ListApplicationClaims {
                application_id: Some(_),
                ..
            })
        ));
        assert!(matches!(
            parses(&[
                "linkkeys",
                "claim",
                "set-application-claim",
                "u",
                "app",
                "tier",
                "gold"
            ]),
            Commands::Claim(C::SetApplicationClaim { .. })
        ));
        assert!(matches!(
            parses(&[
                "linkkeys",
                "claim",
                "remove-application-claim",
                "u",
                "app",
                "tier"
            ]),
            Commands::Claim(C::RemoveApplicationClaim { .. })
        ));
    }

    #[test]
    fn admin_device_and_account_application_claim_subcommands_parse() {
        use super::super::{AccountCommands as A, UserCommands as U};
        match parses(&["linkkeys", "user", "list-devices", "u-1"]) {
            Commands::User(U::ListDevices {
                user,
                local: false,
                server: None,
            }) => assert_eq!(user, "u-1"),
            _ => panic!("user list-devices"),
        }
        assert!(matches!(
            parses(&["linkkeys", "user", "list-devices", "alice", "--local"]),
            Commands::User(U::ListDevices { local: true, .. })
        ));
        match parses(&[
            "linkkeys",
            "user",
            "revoke-device",
            "u-1",
            "dk-1",
            "--server",
            "idp.example:4987",
        ]) {
            Commands::User(U::RevokeDevice {
                user_id,
                device_key_id,
                compromise,
                server,
            }) => {
                assert_eq!(user_id, "u-1");
                assert_eq!(device_key_id, "dk-1");
                assert_eq!(compromise, Default::default());
                assert_eq!(server.as_deref(), Some("idp.example:4987"));
            }
            _ => panic!("user revoke-device"),
        }
        assert!(matches!(
            parses(&["linkkeys", "user", "revoke-device-local", "alice", "dk-1"]),
            Commands::User(U::RevokeDeviceLocal { .. })
        ));
        // The local revoke does not go over the network.
        assert!(Cli::try_parse_from([
            "linkkeys",
            "user",
            "revoke-device-local",
            "alice",
            "dk-1",
            "--server",
            "x:1"
        ])
        .is_err());
        // Both arguments are required.
        assert!(Cli::try_parse_from(["linkkeys", "user", "revoke-device", "u-1"]).is_err());

        assert!(matches!(
            parses(&["linkkeys", "account", "list-application-claim-types"]),
            Commands::Account(A::ListApplicationClaimTypes { server: None })
        ));
        assert!(matches!(
            parses(&[
                "linkkeys",
                "account",
                "list-application-claims",
                "--application-id",
                "notes"
            ]),
            Commands::Account(A::ListApplicationClaims {
                application_id: Some(_),
                ..
            })
        ));
        match parses(&[
            "linkkeys",
            "account",
            "set-application-claim",
            "notes",
            "display_name",
            "My Notes",
        ]) {
            Commands::Account(A::SetApplicationClaim {
                application_id,
                claim_type,
                claim_value,
                server: None,
            }) => {
                assert_eq!(application_id, "notes");
                assert_eq!(claim_type, "display_name");
                assert_eq!(claim_value, "My Notes");
            }
            _ => panic!("account set-application-claim"),
        }
        assert!(matches!(
            parses(&[
                "linkkeys",
                "account",
                "remove-application-claim",
                "notes",
                "display_name"
            ]),
            Commands::Account(A::RemoveApplicationClaim { .. })
        ));
        // The account is the caller: no account argument.
        assert!(Cli::try_parse_from([
            "linkkeys",
            "account",
            "set-application-claim",
            "u-1",
            "notes",
            "display_name",
            "x"
        ])
        .is_err());
    }

    #[test]
    fn revoke_compromise_flags_parse_on_each_revoke_command() {
        use super::super::{AccountCommands as A, CompromiseArgs, UserCommands as U};
        let now = time::macros::datetime!(2026-12-19 12:00 UTC);
        let compromise = |args: &[&str]| -> CompromiseArgs {
            match parses(args) {
                Commands::Account(A::RevokeDevice { compromise, .. })
                | Commands::User(U::RevokeDevice { compromise, .. })
                | Commands::User(U::RevokeDeviceLocal { compromise, .. }) => compromise,
                _ => panic!("{args:?}"),
            }
        };

        let since = compromise(&[
            "linkkeys",
            "account",
            "revoke-device",
            "dk-1",
            "--compromised-since",
            "2026-12-12T09:00:00Z",
        ]);
        assert_eq!(
            since.since(now),
            Some(time::macros::datetime!(2026-12-12 09:00 UTC))
        );
        let week = compromise(&[
            "linkkeys",
            "user",
            "revoke-device",
            "u-1",
            "dk-1",
            "--compromised-for",
            "7d",
        ]);
        assert_eq!(week.since(now), Some(now - time::Duration::days(7)));
        let hours = compromise(&[
            "linkkeys",
            "user",
            "revoke-device-local",
            "alice",
            "dk-1",
            "--compromised-for",
            "36h",
        ]);
        assert_eq!(hours.since(now), Some(now - time::Duration::hours(36)));
        for (text, expected) in [
            ("90m", time::Duration::minutes(90)),
            ("2w", time::Duration::weeks(2)),
        ] {
            let parsed = compromise(&[
                "linkkeys",
                "account",
                "revoke-device",
                "dk-1",
                "--compromised-for",
                text,
            ]);
            assert_eq!(parsed.since(now), Some(now - expected), "{text}");
        }
        // No flag: no cascade.
        let none = compromise(&["linkkeys", "account", "revoke-device", "dk-1"]);
        assert_eq!(none.since(now), None);

        let refused = |args: &[&str]| {
            let err = match Cli::try_parse_from(args) {
                Ok(_) => panic!("accepted: {args:?}"),
                Err(e) => e,
            };
            // A usage error exits with code 2.
            assert_eq!(err.exit_code(), 2, "{args:?}");
        };
        // The two flags conflict.
        refused(&[
            "linkkeys",
            "account",
            "revoke-device",
            "dk-1",
            "--compromised-since",
            "2026-12-12T09:00:00Z",
            "--compromised-for",
            "7d",
        ]);
        for bad in [
            "7",
            "d",
            "7y",
            "-7d",
            "0d",
            "7 d",
            "99999999999999999999d",
            "3661d",
        ] {
            refused(&[
                "linkkeys",
                "account",
                "revoke-device",
                "dk-1",
                "--compromised-for",
                bad,
            ]);
        }
        refused(&[
            "linkkeys",
            "account",
            "revoke-device",
            "dk-1",
            "--compromised-since",
            "last tuesday",
        ]);
    }
}
