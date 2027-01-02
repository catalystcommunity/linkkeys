extern crate rocket;

mod cli;

use clap::Parser;
use cli::{
    AccountCommands, ClaimCommands, Cli, Commands, DomainCommands, LocalRpCommands, PinCommands,
    PolicyCommands, RelationCommands, UserCommands,
};
use liblinkkeys::timestamp::Rfc3339 as _;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

#[rocket::main]
async fn main() {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("warn")).init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Serve => {
            log::info!("Starting linkkeys server...");

            // Refuse an unusable configuration before anything opens a
            // socket. The application-key check is the one that matters most:
            // a revocation look-back shorter than a key can live would let a
            // revoked, unexpired key verify clean, and that is not something
            // to discover from a security incident.
            if let Err(error) = linkkeys::services::application_keys::validate_configuration() {
                eprintln!("Application key configuration is unusable: {error}");
                std::process::exit(1);
            }
            if let Err(error) = linkkeys::services::act_as::validate_configuration() {
                eprintln!("Act-as grant configuration is unusable: {error}");
                std::process::exit(1);
            }
            if let Err(error) = linkkeys::services::application_claims::validate_configuration() {
                eprintln!("Application claim configuration is unusable: {error}");
                std::process::exit(1);
            }
            if let Err(error) = linkkeys::services::device::validate_configuration() {
                eprintln!("Device enrollment configuration is unusable: {error}");
                std::process::exit(1);
            }
            if let Err(error) = linkkeys::config::display_name_max_chars_from_env() {
                eprintln!("Display name configuration is unusable: {error}");
                std::process::exit(1);
            }

            let db_pool = linkkeys::db::create_pool();
            let ready_flag = Arc::new(AtomicBool::new(false));
            // Finish all schema and data work before any network service starts.
            linkkeys::db::run_migrations_with_locking(&db_pool);
            run_startup_transforms(&db_pool);
            linkkeys::services::applications::spawn_usage_flusher(Arc::new(db_pool.clone()));
            let ui_configuration = linkkeys::services::ui::load().unwrap_or_else(|error| {
                eprintln!("Runtime UI configuration failed: {}", error.message);
                std::process::exit(1);
            });
            let tcp_server = linkkeys::tcp::TcpServer::new(
                ready_flag.clone(),
                db_pool.clone(),
                linkkeys::net::Net::production(),
                ui_configuration.clone(),
            )
            .unwrap_or_else(|error| {
                eprintln!("TCP server startup failed: {error}");
                std::process::exit(1);
            });
            let _outbox_worker =
                linkkeys::services::notification::start_worker(db_pool.clone(), ready_flag.clone())
                    .unwrap_or_else(|error| {
                        eprintln!("Outbound notification startup failed: {error}");
                        std::process::exit(1);
                    });
            // The TCP server is now an async event loop (one Tokio task per
            // connection, not one OS thread — see
            // crates/linkkeys/src/tcp/mod.rs), so it runs as a task on the
            // SAME runtime `#[rocket::main]` already provides, rather than a
            // dedicated OS thread. Fire-and-forget, matching the previous
            // `thread::spawn` behavior exactly: no shutdown hook existed for
            // this component before, and none is added now.
            tokio::spawn(tcp_server.run());
            linkkeys::services::pq_migration::spawn_watcher(
                db_pool.clone(),
                linkkeys::net::Net::production(),
            );

            linkkeys::web::launch_rocket(db_pool, ready_flag, ui_configuration).await;
        }

        Commands::Healthcheck {
            local_http,
            http,
            domain,
            server,
        } => {
            let result = if local_http {
                linkkeys::healthcheck::check_local_http().await
            } else if http {
                http_healthcheck(domain.as_deref(), server.as_deref()).await
            } else {
                tcp_healthcheck(domain.as_deref(), server.as_deref()).await
            };
            if let Err(error) = result {
                eprintln!("Not ready: {error}");
                std::process::exit(1);
            }
        }

        Commands::Domain(DomainCommands::Init) => domain_init(),
        Commands::Domain(DomainCommands::PqStatus { advance }) => domain_pq_status(advance),
        Commands::Domain(DomainCommands::DnsCheck) => domain_dns_check().await,
        Commands::Domain(DomainCommands::ListKeys) => domain_list_keys(),
        Commands::Domain(DomainCommands::RevokeKey { key_id }) => domain_revoke_key(&key_id),
        Commands::Domain(DomainCommands::ReVouch) => domain_re_vouch(),
        Commands::Domain(DomainCommands::VerifySignatures) => domain_verify_signatures(),
        Commands::Domain(DomainCommands::RevokeKeyRemote { key_id, server }) => {
            domain_revoke_key_remote(&key_id, server.as_deref())
        }
        Commands::User(UserCommands::Create {
            username,
            display_name,
            password,
            api_key,
            application_id,
            admin,
            relation,
        }) => {
            user_create(
                &username,
                &display_name,
                password.as_deref(),
                api_key || application_id.is_some(),
                application_id.as_deref(),
                admin,
                &relation,
            );
        }
        Commands::User(UserCommands::List { local, server }) => {
            if local {
                user_list_local(server.as_deref())
            } else {
                user_list(server.as_deref())
            }
        }
        Commands::User(UserCommands::Update {
            user_id,
            display_name,
            server,
        }) => user_update(&user_id, display_name.as_deref(), server.as_deref()),
        Commands::User(UserCommands::Deactivate { user_id, server }) => {
            user_deactivate(&user_id, server.as_deref())
        }
        Commands::User(UserCommands::DeactivateLocal { user }) => user_deactivate_local(&user),
        Commands::User(UserCommands::Activate { user_id, server }) => {
            user_activate(&user_id, server.as_deref())
        }
        Commands::User(UserCommands::ResetPassword { user_id, server }) => {
            user_reset_password(&user_id, server.as_deref())
        }
        Commands::User(UserCommands::ResetPasswordLocal {
            user,
            password,
            generate,
        }) => user_reset_password_local(&user, password.as_deref(), generate),
        Commands::User(UserCommands::PurgeLocal {
            user,
            force,
            force_admin,
            reason,
        }) => user_purge_local(&user, force, force_admin, &reason),
        Commands::User(UserCommands::Purge {
            user_id,
            reason,
            server,
        }) => user_purge(&user_id, reason.as_deref(), server.as_deref()),
        Commands::User(UserCommands::ListDevices {
            user,
            local,
            server,
        }) => {
            if local {
                user_list_devices_local(&user, server.as_deref())
            } else {
                user_list_devices(&user, server.as_deref())
            }
        }
        Commands::User(UserCommands::RevokeDevice {
            user_id,
            device_key_id,
            compromise,
            server,
        }) => user_revoke_device(&user_id, &device_key_id, &compromise, server.as_deref()),
        Commands::User(UserCommands::RevokeDeviceLocal {
            user,
            device_key_id,
            compromise,
        }) => user_revoke_device_local(&user, &device_key_id, &compromise),
        Commands::User(UserCommands::ListApprovals {
            user,
            local,
            server,
        }) => {
            if local {
                user_list_approvals_local(&user, server.as_deref())
            } else {
                user_list_approvals(&user, server.as_deref())
            }
        }
        Commands::User(UserCommands::RevokeApproval {
            user_id,
            approval_id,
            server,
        }) => user_revoke_approval(&user_id, &approval_id, server.as_deref()),
        Commands::User(UserCommands::RevokeApprovalLocal { user, approval_id }) => {
            user_revoke_approval_local(&user, &approval_id)
        }
        Commands::Claim(ClaimCommands::Set {
            user_id,
            claim_type,
            claim_value,
            expires,
        }) => {
            claim_set(&user_id, &claim_type, &claim_value, expires.as_deref());
        }
        Commands::Claim(ClaimCommands::Remove { claim_id, server }) => {
            claim_remove(&claim_id, server.as_deref())
        }
        Commands::Claim(
            cmd @ (ClaimCommands::ListApplicationClaims { .. }
            | ClaimCommands::SetApplicationClaim { .. }
            | ClaimCommands::RemoveApplicationClaim { .. }),
        ) => handle_application_claim_command(cmd),
        Commands::Relation(cmd) => handle_relation_command(cmd),
        Commands::Account(cmd) => handle_account_command(cmd),
        Commands::Pins(cmd) => handle_pins_command(cmd).await,
        Commands::LocalRp(cmd) => handle_local_rp_command(cmd),
        Commands::Policy(cmd) => handle_policy_command(cmd),
        Commands::Device(cmd) => cli::device::handle(cmd).await,
        Commands::Backup {
            out,
            rotate,
            embed_passphrase,
        } => backup_run(out.as_deref(), rotate, embed_passphrase),
        Commands::Restore {
            in_file,
            key,
            force,
        } => restore_run(in_file.as_deref(), key.as_deref(), force),
    }
}

/// Create an encrypted backup and write it to `--out` (or stdout). The backup
/// key is printed to stderr only when it was just generated or rotated.
fn backup_run(out: Option<&str>, rotate: bool, include_passphrase: bool) {
    let passphrase = get_passphrase();
    let db_pool = pool_with_migrations();

    let result = linkkeys::backup::create_backup(
        &db_pool,
        &passphrase,
        linkkeys::backup::BackupOptions {
            rotate,
            include_passphrase,
        },
    )
    .unwrap_or_else(|e| {
        eprintln!("Backup failed: {e}");
        std::process::exit(1);
    });

    match out {
        Some(path) => {
            std::fs::write(path, &result.ciphertext).unwrap_or_else(|e| {
                eprintln!("Failed to write {path}: {e}");
                std::process::exit(1);
            });
            eprintln!(
                "Backup written to {path} ({} bytes) for domain {}",
                result.ciphertext.len(),
                result.domain
            );
        }
        None => {
            use std::io::Write;
            std::io::stdout()
                .write_all(&result.ciphertext)
                .unwrap_or_else(|e| {
                    eprintln!("Failed to write backup to stdout: {e}");
                    std::process::exit(1);
                });
        }
    }

    if let Some(key) = result.new_key {
        eprintln!();
        eprintln!("==================== BACKUP KEY (SAVE THIS NOW) ====================");
        eprintln!("{}", linkkeys::backup::key_to_hex(&key));
        eprintln!("This is the ONLY way to decrypt your backups. Store it offline");
        eprintln!("(password manager / safe deposit box). It will not be shown again.");
        eprintln!("===================================================================");
    }
}

/// Restore the database from an encrypted backup artifact.
fn restore_run(in_file: Option<&str>, key: Option<&str>, force: bool) {
    let db_pool = pool_with_migrations();

    let key_hex = key
        .map(|s| s.to_string())
        .or_else(|| std::env::var("LINKKEYS_BACKUP_KEY").ok())
        .unwrap_or_else(|| {
            eprintln!("Error: provide --key <hex> or set LINKKEYS_BACKUP_KEY");
            std::process::exit(1);
        });
    let key = linkkeys::backup::key_from_hex(&key_hex).unwrap_or_else(|e| {
        eprintln!("Invalid backup key: {e}");
        std::process::exit(1);
    });

    let bytes = match in_file {
        Some(path) => std::fs::read(path).unwrap_or_else(|e| {
            eprintln!("Failed to read {path}: {e}");
            std::process::exit(1);
        }),
        None => {
            use std::io::Read;
            let mut buf = Vec::new();
            std::io::stdin().read_to_end(&mut buf).unwrap_or_else(|e| {
                eprintln!("Failed to read backup from stdin: {e}");
                std::process::exit(1);
            });
            buf
        }
    };

    let result = linkkeys::backup::restore_backup(
        &db_pool,
        &bytes,
        linkkeys::backup::RestoreOptions { key, force },
    )
    .unwrap_or_else(|e| {
        eprintln!("Restore failed: {e}");
        std::process::exit(1);
    });

    println!("Restored domain: {}", result.domain);
    println!(
        "Recovered signing fingerprints ({}):",
        result.fingerprints.len()
    );
    for fp in &result.fingerprints {
        println!("  {fp}");
    }

    if let Some(bundle_pass) = &result.passphrase_in_bundle {
        match std::env::var("DOMAIN_KEY_PASSPHRASE") {
            Ok(env_pass) if &env_pass == bundle_pass => {}
            Ok(_) => eprintln!(
                "WARNING: the DOMAIN_KEY_PASSPHRASE in this environment does NOT match the \
                 backup's. The restored domain keys will not decrypt until the server runs \
                 with the original passphrase."
            ),
            Err(_) => eprintln!(
                "NOTE: run the server with the DOMAIN_KEY_PASSPHRASE from when this backup was \
                 taken so the restored domain keys decrypt."
            ),
        }
    }

    println!("Restore complete. Confirm the fingerprints above match your _linkkeys DNS record.");
}

/// Run startup TRANSFORMS in order. A transform is an idempotent data operation
/// that must run at least once; unlike a schema migration (diesel-tracked) it is
/// safe to re-run every boot. Each is best-effort: a failure is logged but never
/// aborts the boot. The list is the single source of order.
///
/// (Transforms that had been applied to every deployment from main — legacy
/// claim re-signing, profile backfill, admin split — were removed once universal.)
fn run_startup_transforms(pool: &linkkeys::db::DbPool) {
    match pool.backfill_user_authentication_activity() {
        Ok(count) if count > 0 => {
            log::info!("Backfilled authentication activity for {} user(s)", count)
        }
        Ok(_) => {}
        Err(error) => log::error!("Authentication activity backfill failed: {}", error),
    }
    match pool.seed_default_policies() {
        Ok(n) if n > 0 => log::info!("Seeded {} default claim-type polic(ies)", n),
        Ok(_) => {}
        Err(e) => log::error!("Policy seed transform failed: {}", e),
    }
    linkkeys::services::application_claims::seed_on_startup(pool);
    // Self-heal encryption-key vouches whose tag epoch is stale (they stop
    // verifying on peers after a KEY_VOUCH_TAG change). Idempotent.
    linkkeys::services::domain_keys::revouch_on_startup(pool);
    // Post-quantum key migration: start it on a classical domain, report the
    // DNS record to publish while it is pending, re-key users once active.
    linkkeys::services::pq_migration::run_on_startup(pool);
    // Re-sign claims, consent grants, and key revocations that this domain
    // signed in an older payload format (verifiers accept only the current
    // one). Idempotent; reports what it cannot prove it signed.
    linkkeys::services::signature_upgrade::upgrade_on_startup(pool);
    // Application users past the longest distinct-user window count for nothing.
    linkkeys::services::applications::prune_on_startup(pool);
    // Used and expired device enrollment tokens can never enroll a device.
    linkkeys::db::devices::prune_stale_tokens_on_startup(pool);
}

fn get_passphrase() -> String {
    std::env::var("DOMAIN_KEY_PASSPHRASE").unwrap_or_else(|_| {
        eprintln!("Error: DOMAIN_KEY_PASSPHRASE environment variable is required");
        std::process::exit(1);
    })
}

fn pool_with_migrations() -> linkkeys::db::DbPool {
    let pool = linkkeys::db::create_pool();
    linkkeys::db::run_migrations_with_locking(&pool);
    pool
}

fn store_auth_credential(
    db_pool: &linkkeys::db::DbPool,
    user_id: &str,
    credential_type: &str,
    credential_hash: &str,
) {
    match db_pool {
        #[cfg(feature = "postgres")]
        linkkeys::db::DbPool::Postgres(pool) => {
            let mut conn = pool.get().expect("Failed to get connection");
            let uid: uuid::Uuid = user_id.parse().expect("Invalid user UUID");
            linkkeys::db::auth_credentials::pg::create(
                &mut conn,
                uid,
                credential_type,
                credential_hash,
                None,
                None,
            )
            .expect("Failed to store auth credential");
        }
        #[cfg(feature = "sqlite")]
        linkkeys::db::DbPool::Sqlite(pool) => {
            let mut conn = pool.get().expect("Failed to get connection");
            linkkeys::db::auth_credentials::sqlite::create(
                &mut conn,
                user_id,
                credential_type,
                credential_hash,
                None,
                None,
            )
            .expect("Failed to store auth credential");
        }
    }
}

/// Initialize a domain's keys. Idempotent and strictly additive: it generates
/// only the key *sets* that are entirely absent and never touches keys that
/// already exist. Re-running it on a domain created before split
/// signing/encryption keys backfills the missing encryption key without minting
/// new signing keys (which would be absent from DNS `fp=` and break pinning).
/// A revoked encryption key does not block regeneration — "encryption key
/// present" counts non-revoked keys only.
///
/// Safety: the decision is made from the full key list. If that lookup *fails*
/// we abort rather than generate — "I couldn't find the keys" must never become
/// "there are no keys, so make new ones" and clobber a working domain.
fn domain_init() {
    let passphrase = get_passphrase();
    let db_pool = pool_with_migrations();

    let existing = db_pool.list_all_domain_keys().unwrap_or_else(|e| {
        eprintln!("Failed to read existing domain keys: {e}");
        eprintln!("Refusing to generate keys when the current state is unknown.");
        std::process::exit(1);
    });
    let has_signing = existing.iter().any(|k| k.key_usage == "sign");
    // Revoked encryption keys don't count: a domain whose only encryption key
    // was revoked must be able to regenerate one, or it can never receive
    // sealed tokens again.
    let has_encryption = existing
        .iter()
        .any(|k| k.key_usage == "encrypt" && k.revoked_at.is_none());

    if has_signing {
        println!(
            "Signing keys already present ({} found); leaving them untouched.",
            existing.iter().filter(|k| k.key_usage == "sign").count()
        );
    } else {
        generate_signing_keys(&db_pool, &passphrase);
    }

    if has_encryption {
        println!("Encryption key already present; leaving it untouched.");
    } else {
        generate_and_store_encryption_key(&db_pool, &passphrase);
    }

    println!("Domain init complete.");
}

/// Show the post-quantum migration state (`domain pq-status`), and with
/// `--advance` switch to the pending keys now. A running server notices the
/// switch within a minute and drops its cached keys.
fn domain_pq_status(advance: bool) {
    use linkkeys::services::pq_migration::{self, PqState};
    let db_pool = pool_with_migrations();
    let state = pq_migration::state(&db_pool).unwrap_or_else(|e| {
        eprintln!("Failed to read the migration state: {e}");
        std::process::exit(1);
    });
    let domain = linkkeys::conversions::get_domain_name();
    let dns_name = liblinkkeys::dns::linkkeys_dns_name(&domain);
    match &state {
        PqState::NoKeys => println!("No signing keys. Run `linkkeys domain init`."),
        PqState::Classical => println!(
            "classical: the signing keys are Ed25519. The next `serve` start begins the \
             post-quantum migration."
        ),
        PqState::Pending {
            pending_fingerprints,
        } => {
            println!("pending: new ML-DSA-65 keys wait for DNS.");
            println!("Step 1: set the TXT record at {dns_name} to (old and new keys):");
            println!(
                "  {}",
                pq_migration::dns_record(&pq_migration::transition_fingerprints(
                    &db_pool,
                    pending_fingerprints
                ))
            );
            println!(
                "The server switches {} minutes after it first sees this record. To switch \
                 sooner, wait until the old record's TTL has passed, then run \
                 `linkkeys domain pq-status --advance`.",
                pq_migration::ACTIVATION_DELAY.as_secs() / 60
            );
            println!("Step 2, after the switch: set the record to the new keys only:");
            println!("  {}", pq_migration::dns_record(pending_fingerprints));
        }
        PqState::Active => {
            let keys = db_pool.list_active_domain_keys().unwrap_or_default();
            let fps: Vec<String> = keys
                .iter()
                .filter(|k| k.key_usage == "sign")
                .map(|k| k.fingerprint.clone())
                .collect();
            println!("active: every signing key is ML-DSA-65.");
            println!("TXT record at {dns_name}:");
            println!("  {}", pq_migration::dns_record(&fps));
        }
    }
    if advance {
        if !matches!(state, PqState::Pending { .. }) {
            eprintln!("Nothing is pending; --advance changes nothing.");
            std::process::exit(1);
        }
        let passphrase = get_passphrase();
        match pq_migration::advance(&db_pool, &passphrase) {
            Ok(true) => {
                println!(
                    "Switched: the ML-DSA-65 keys sign now and the classical keys are revoked."
                );
                println!("Step 2: set the TXT record at {dns_name} to the new keys only:");
                let fps: Vec<String> = db_pool
                    .list_active_domain_keys()
                    .unwrap_or_default()
                    .iter()
                    .filter(|k| k.key_usage == "sign")
                    .map(|k| k.fingerprint.clone())
                    .collect();
                println!("  {}", pq_migration::dns_record(&fps));
            }
            Ok(false) => println!("Nothing was pending."),
            Err(e) => {
                eprintln!("Switch failed: {e}");
                std::process::exit(1);
            }
        }
    }
}

/// Re-sign this domain's encryption-key vouches under the current vouch tag
/// (`domain re-vouch`). A vouch is made once, at key creation; when the tag
/// epoch changes (as in 0.14.1), stored vouches stop verifying on current peers
/// and cross-domain logins fail at the encryption step. Idempotent: vouches
/// that already verify are left untouched.
fn domain_re_vouch() {
    let passphrase = get_passphrase();
    let db_pool = pool_with_migrations();
    let results = linkkeys::services::domain_keys::revouch_encryption_keys(&db_pool, &passphrase)
        .unwrap_or_else(|e| {
            eprintln!("Re-vouch failed: {e}");
            std::process::exit(1);
        });
    if results.is_empty() {
        println!("No encryption keys to vouch for. Run `linkkeys domain init` to create one.");
        return;
    }
    for (key_id, outcome) in results {
        match outcome {
            linkkeys::services::domain_keys::RevouchOutcome::AlreadyValid => {
                println!("Encryption key {key_id}: vouch already valid under the current tag.");
            }
            linkkeys::services::domain_keys::RevouchOutcome::Revouched { signed_by_key_id } => {
                println!("Encryption key {key_id}: re-vouched (signed by {signed_by_key_id}).");
            }
            linkkeys::services::domain_keys::RevouchOutcome::Unverifiable => {
                println!(
                    "Encryption key {key_id}: NOT re-vouched. No signing key of this domain \
                     made its stored vouch. Revoke it and run `linkkeys domain init`."
                );
            }
        }
    }
}

/// Report stored records whose signatures do not verify under the current
/// payload format (`domain verify-signatures`). Read-only diagnostic: `serve`
/// re-signs stale records at startup, so this is never an upgrade step.
fn domain_verify_signatures() {
    let db_pool = pool_with_migrations();
    let report = linkkeys::services::signature_upgrade::run(&db_pool, None).unwrap_or_else(|e| {
        eprintln!("Signature check failed: {e}");
        std::process::exit(1);
    });
    for (kind, r) in report.kinds() {
        println!("{kind}: {r}");
        for id in &r.stale {
            println!(
                "  stale (signed here in an older format; the next server start re-signs it): {id}"
            );
        }
        for id in &r.unverifiable {
            println!("  UNVERIFIABLE (no signature of this domain verifies; not changed): {id}");
        }
        for id in &r.foreign {
            println!("  has signatures of other domains (not checked): {id}");
        }
    }
    if report.is_clean() {
        println!("Every record this domain signed verifies under the current format.");
    } else {
        std::process::exit(1);
    }
}

/// The target that DOMAIN_NAME and LINKKEYS_SERVER (a host without a port) give
/// to `healthcheck`. A flag replaces both, because DOMAIN_NAME says which keys to
/// expect and a server from a flag can belong to another domain.
fn healthcheck_env(domain: Option<&str>, server: Option<&str>) -> (Option<String>, Option<String>) {
    if domain.is_some() || server.is_some() {
        return (None, None);
    }
    let var = |name| std::env::var(name).ok();
    (var("DOMAIN_NAME"), var("LINKKEYS_SERVER"))
}

async fn tcp_healthcheck(domain: Option<&str>, server: Option<&str>) -> Result<(), String> {
    use cli::tcp_client;
    let (env_domain, env_server) = healthcheck_env(domain, server);
    let domain = domain.or(env_domain.as_deref());
    let server = match domain {
        Some(domain) if server.is_none() && env_server.is_none() => {
            tcp_client::domain_server_addr(domain).await
        }
        _ => tcp_client::get_server_addr(server),
    };
    let domain = domain.unwrap_or_else(|| linkkeys_rpc_client::extract_hostname(&server));
    tcp_client::send_request_without_identity(&server, domain, "Ops", "readiness", Vec::new())
        .map_err(|error| error.to_string())
        .and_then(|payload| linkkeys::healthcheck::check_result(&payload))
        .map_err(|error| format!("{server}: {error}"))
}

async fn http_healthcheck(domain: Option<&str>, server: Option<&str>) -> Result<(), String> {
    let (env_domain, env_server) = healthcheck_env(domain, server);
    // The DNS record of the domain has the HTTPS port. LINKKEYS_SERVER does not.
    let base = match (server, domain.or(env_domain.as_deref()), env_server) {
        (Some(server), _, _) if server.starts_with("http://") || server.starts_with("https://") => {
            server.to_string()
        }
        (Some(server), _, _) => format!("https://{server}"),
        (None, Some(domain), _) => cli::tcp_client::domain_https_base(domain).await,
        (None, None, Some(server)) => format!("https://{server}"),
        (None, None, None) => {
            return Err("no server to check. Use --domain, --server or --local-http".to_string())
        }
    };
    linkkeys::healthcheck::check_http(&base).await
}

/// List the domain's keys (DB-direct) so an admin can find a key id to revoke.
fn domain_list_keys() {
    let db_pool = pool_with_migrations();
    let keys = db_pool.list_all_domain_keys().unwrap_or_else(|e| {
        eprintln!("Failed to read domain keys: {e}");
        std::process::exit(1);
    });
    if keys.is_empty() {
        println!("No domain keys. Run `linkkeys domain init`.");
        return;
    }
    println!("{:<38} {:<8} {:<10} FINGERPRINT", "ID", "USAGE", "STATUS");
    for k in &keys {
        let status = if k.revoked_at.is_some() {
            "revoked"
        } else {
            "active"
        };
        println!(
            "{:<38} {:<8} {:<10} {}",
            k.id, k.key_usage, status, k.fingerprint
        );
    }
}

/// Revoke a domain key by id (SEC-08). Idempotent; prints the resulting status
/// and, when at least two sibling signing keys remain, produces a sibling-signed
/// revocation certificate (the authenticated, in-band revocation proof) and
/// records it in the audit log.
fn domain_revoke_key(key_id: &str) {
    let db_pool = pool_with_migrations();
    let revoked = match db_pool.revoke_domain_key(key_id) {
        Ok(k) => k,
        Err(diesel::result::Error::NotFound) => {
            eprintln!("No domain key with id {key_id}.");
            std::process::exit(1);
        }
        Err(e) => {
            eprintln!("Failed to revoke key: {e}");
            std::process::exit(1);
        }
    };
    println!(
        "Revoked domain key {} (revoked_at={}).",
        revoked.id,
        revoked
            .revoked_at
            .map(|t| t.to_rfc3339())
            .unwrap_or_else(|| "<none>".to_string())
    );
    println!(
        "Next: remove this key's fingerprint ({}) from the domain's _linkkeys DNS TXT record so peers drop it on their next recheck.",
        revoked.fingerprint
    );

    // Produce the sibling-signed revocation certificate from the remaining active
    // signing keys (the target is now excluded from list_active_domain_keys).
    domain_emit_revocation_cert(&db_pool, &revoked);

    // TODO(proactive re-attestation): track the attestations WE have signed for
    // other domains (which claims, signed with which key, deposited where). On
    // revoking a key, go to each such domain and re-issue those attestations with
    // a replacement key — same subject/value/expiry, a NEW attested_at. Since the
    // two surviving keys already vouch and can prove the replacement, the peer can
    // swap the old claim for the new one seamlessly (everyone keeps their DMV-
    // style attestations without a re-verification round-trip). Needs an
    // outbound-attestation ledger + a re-attest op.
}

/// Build a sibling-signed revocation certificate for `revoked` from the domain's
/// other active signing keys and record it in the audit log. Best-effort: a
/// domain with fewer than two remaining sibling signing keys can't reach quorum,
/// which is logged as guidance, not an error.
fn domain_emit_revocation_cert(
    db_pool: &linkkeys::db::DbPool,
    revoked: &linkkeys::db::models::DomainKey,
) {
    use liblinkkeys::claims::ClaimSigner;
    use liblinkkeys::revocation::{
        build_revocation_certificate, RevocationSpec, REVOCATION_QUORUM,
    };

    let passphrase = get_passphrase();
    let active = db_pool.list_active_domain_keys().unwrap_or_default();
    let signer_keys: Vec<_> = active
        .into_iter()
        .filter(|k| k.key_usage == "sign" && k.id != revoked.id)
        .collect();
    let active_signers =
        linkkeys::claim_signing::active_signers(&signer_keys, passphrase.as_bytes())
            .unwrap_or_default();
    if active_signers.len() < REVOCATION_QUORUM {
        eprintln!(
            "Note: only {} sibling signing key(s) remain; need {} to co-sign a revocation certificate. \
             Revocation is recorded locally and enforced via DNS removal.",
            active_signers.len(),
            REVOCATION_QUORUM
        );
        let _ = db_pool.write_audit(
            "domain_key.revoked",
            Some(&revoked.id),
            Some("cli"),
            Some("no certificate (insufficient sibling keys)"),
        );
        return;
    }

    let domain = linkkeys::conversions::get_domain_name();
    let revoked_at = liblinkkeys::timestamp::whole_seconds(
        revoked
            .revoked_at
            .unwrap_or_else(liblinkkeys::timestamp::now_whole_milliseconds),
    );
    let signers: Vec<ClaimSigner> = active_signers
        .iter()
        .map(|s| ClaimSigner {
            domain: &domain,
            key_id: &s.key_id,
            algorithm: s.algorithm,
            private_key_bytes: &s.private_key,
        })
        .collect();
    let spec = RevocationSpec {
        target_key_id: &revoked.id,
        target_fingerprint: &revoked.fingerprint,
        revoked_at,
    };
    match build_revocation_certificate(&spec, &signers) {
        Ok(cert) => {
            let summary = format!(
                "sibling-signed revocation certificate: {} signatures over key {} (fp {})",
                cert.signatures.len(),
                cert.target_key_id,
                cert.target_fingerprint
            );
            // The on-wire (CSIL CBOR) certificate — the portable, verifiable proof
            // a peer can check against this domain's published key set.
            let cbor = liblinkkeys::generated::encode_revocation_certificate(&cert)
                .unwrap_or_else(|e| exit_encode_failed(e));
            let hex = cbor
                .iter()
                .fold(String::with_capacity(cbor.len() * 2), |mut s, b| {
                    use std::fmt::Write;
                    let _ = write!(s, "{b:02x}");
                    s
                });
            println!("Produced {summary}.");
            println!("Revocation certificate (CBOR hex, publish to peers):\n{hex}");

            // Persist it so peers can pull it via DomainKeys/get-revocations.
            if let Err(e) = db_pool.insert_issued_revocation(
                &revoked.id,
                &revoked.fingerprint,
                revoked_at,
                &cbor,
            ) {
                eprintln!("Warning: failed to store issued revocation: {e}");
            }

            let _ = db_pool.write_audit(
                "domain_key.revoked",
                Some(&revoked.id),
                Some("cli"),
                Some(&summary),
            );
        }
        Err(e) => eprintln!("Could not build revocation certificate: {e}"),
    }
}

/// `domain revoke-key-remote`: CSIL-RPC parity for `domain revoke-key`
/// (`Admin/revoke-domain-key`), for a controller holding an admin-relation
/// API key that isn't running on the box with the domain's own DB/passphrase.
fn domain_revoke_key_remote(key_id: &str, server: Option<&str>) {
    let addr = cli::tcp_client::get_server_addr(server);
    let key = cli::tcp_client::get_api_key();
    let req = liblinkkeys::generated::types::RevokeDomainKeyRequest {
        key_id: key_id.to_string(),
    };

    let resp = tcp_call(
        &addr,
        "Admin",
        "revoke-domain-key",
        &req,
        &key,
        liblinkkeys::generated::encode_revoke_domain_key_request,
        liblinkkeys::generated::decode_revoke_domain_key_response,
    );

    println!(
        "Revoked domain key {} (revoked_at={}).",
        resp.revoked_key.key_id,
        resp.revoked_key
            .revoked_at
            .map(|t| t.to_rfc3339())
            .unwrap_or_else(|| "<none>".to_string())
    );
    if resp.certificate_issued {
        println!("Sibling-signed revocation certificate produced and stored.");
    } else {
        println!(
            "Note: not enough sibling signing keys remain to co-sign a revocation certificate. \
             Revocation is recorded and enforced via DNS removal."
        );
    }
    println!("Next: {}", resp.dns_removal_reminder);
}

/// Handle `linkkeys pins ...` (SEC-01 TOFU pin management). `recheck` is
/// cron-friendly and exits non-zero if any domain is in a mismatch state.
async fn handle_pins_command(cmd: PinCommands) {
    let db_pool = pool_with_migrations();
    match cmd {
        PinCommands::List => {
            let pins = db_pool.list_domain_pins().unwrap_or_else(|e| {
                eprintln!("Failed to read pins: {e}");
                std::process::exit(1);
            });
            if pins.is_empty() {
                println!("No pinned domains yet.");
                return;
            }
            println!("{:<30} {:<28} FINGERPRINTS", "DOMAIN", "LAST CHECKED");
            for p in &pins {
                println!(
                    "{:<30} {:<28} {}",
                    p.domain, p.last_checked_at, p.fingerprints
                );
            }
        }
        PinCommands::Recheck { domain } => {
            let net = linkkeys::net::Net::production();
            let results = match domain {
                Some(d) => {
                    let r = linkkeys::services::pins::recheck_domain(&db_pool, &net, &d).await;
                    vec![(d, r)]
                }
                None => linkkeys::services::pins::recheck_all(&db_pool, &net).await,
            };
            if results.is_empty() {
                println!("No pinned domains to recheck.");
                return;
            }
            let mut mismatch = false;
            for (d, r) in &results {
                match r {
                    Ok(outcome) => {
                        println!("{d}: {outcome:?}");
                        if matches!(outcome, linkkeys::services::pins::PinOutcome::Mismatch) {
                            mismatch = true;
                        }
                    }
                    Err(e) => {
                        eprintln!("{d}: ERROR {e}");
                    }
                }
            }
            if mismatch {
                // Non-zero so cron/monitoring surfaces the mismatch for a human.
                std::process::exit(2);
            }
        }
    }
}

/// Generate the domain's three staggered-expiry ML-DSA-65 signing keys.
fn generate_signing_keys(db_pool: &linkkeys::db::DbPool, passphrase: &str) {
    println!("Generating 3 domain signing keys (ML-DSA-65)...");
    match linkkeys::services::domain_keys::create_signing_keys(db_pool, passphrase) {
        Ok(keys) => {
            for key in keys {
                println!(
                    "  Key {}: fingerprint={} expires={}",
                    key.id,
                    key.fingerprint,
                    key.expires_at.to_rfc3339()
                );
            }
        }
        Err(e) => {
            eprintln!("Failed to create signing keys: {e}");
            std::process::exit(1);
        }
    }
}

/// Generate the domain's X-Wing encryption key (sealed-box recipient), vouched
/// for by one of the signing keys (the signing key signs the encryption key's
/// fingerprint + expiry). Encryption keys are NOT published in DNS — verifiers
/// trust them via this vouch chained to a DNS-pinned signing key.
fn generate_and_store_encryption_key(db_pool: &linkkeys::db::DbPool, passphrase: &str) {
    let signing_keys = db_pool.list_active_domain_keys().unwrap_or_else(|e| {
        eprintln!("Failed to list signing keys: {}", e);
        std::process::exit(1);
    });
    let signer = signing_keys
        .iter()
        .find(|k| k.key_usage == "sign")
        .unwrap_or_else(|| {
            eprintln!("No signing key available to vouch for the encryption key");
            std::process::exit(1);
        });
    match linkkeys::services::domain_keys::create_encryption_key(db_pool, passphrase, signer) {
        Ok(key) => println!(
            "  Encryption key {}: fingerprint={} (vouched by {})",
            key.id, key.fingerprint, signer.id
        ),
        Err(e) => {
            eprintln!("Failed to create the encryption key: {}", e);
            std::process::exit(1);
        }
    }
}

fn user_create(
    username: &str,
    display_name: &str,
    password: Option<&str>,
    api_key: bool,
    application_id: Option<&str>,
    admin: bool,
    relations: &[String],
) {
    if let Some(id) = application_id {
        if !liblinkkeys::application_keys::is_valid_identifier(id) {
            eprintln!("Invalid application id: use 1-128 of A-Z a-z 0-9 - _ .");
            std::process::exit(1);
        }
        if password.is_some() {
            eprintln!("An application account has no password");
            std::process::exit(1);
        }
    }
    // Validate requested relations up front so we fail before creating a user
    // (and its keypairs) we'd then have to reason about half-provisioned.
    for r in relations {
        if !linkkeys::services::authorization::is_grantable_relation(r) {
            eprintln!(
                "Unknown relation '{}'. Valid relations: {}",
                r,
                linkkeys::services::authorization::GRANTABLE_RELATIONS.join(", ")
            );
            std::process::exit(1);
        }
    }
    let passphrase = get_passphrase();
    let db_pool = pool_with_migrations();

    let user = match &db_pool {
        #[cfg(feature = "postgres")]
        linkkeys::db::DbPool::Postgres(pool) => {
            let mut conn = pool.get().expect("Failed to get connection");
            linkkeys::db::users::pg::create(&mut conn, username, display_name, application_id)
        }
        #[cfg(feature = "sqlite")]
        linkkeys::db::DbPool::Sqlite(pool) => {
            let mut conn = pool.get().expect("Failed to get connection");
            linkkeys::db::users::sqlite::create(&mut conn, username, display_name, application_id)
        }
    }
    .unwrap_or_else(|e| {
        eprintln!("Failed to create user: {}", e);
        std::process::exit(1);
    });

    println!("User created: id={}", user.id);

    // Store auth credential
    if api_key {
        let (_, key) =
            linkkeys::services::applications::issue_api_key(&db_pool, &user.id, "default")
                .unwrap_or_else(|e| {
                    eprintln!("Failed to create the API key: {}", e.message);
                    std::process::exit(1);
                });
        println!("API key: {}", key);
        println!("(save this — it will not be shown again)");
    } else {
        let password = match password {
            Some(p) => p.to_string(),
            None => {
                eprint!("Enter password: ");
                let mut input = String::new();
                std::io::stdin()
                    .read_line(&mut input)
                    .expect("Failed to read password");
                input.trim().to_string()
            }
        };

        if password.is_empty() {
            eprintln!("Error: password cannot be empty");
            std::process::exit(1);
        }

        let hash = bcrypt::hash(&password, 12).expect("Failed to hash password");
        store_auth_credential(
            &db_pool,
            &user.id,
            linkkeys::services::auth::CREDENTIAL_TYPE_PASSWORD,
            &hash,
        );
    }

    if let Err(e) =
        linkkeys::services::domain_keys::create_user_keys(&db_pool, &passphrase, &user.id)
    {
        eprintln!("Failed to create user keys: {e}");
        std::process::exit(1);
    }

    // Grant --admin (kept for compatibility) plus any explicit --relation values.
    // De-duplicated so `--admin --relation admin` doesn't hit the unique index.
    let mut to_grant: Vec<&str> = Vec::new();
    if admin {
        to_grant.push("admin");
    }
    for r in relations {
        if !to_grant.contains(&r.as_str()) {
            to_grant.push(r.as_str());
        }
    }
    for relation in to_grant {
        grant_relation_local(&db_pool, &user.id, relation);
    }
}

/// Grant `relation` to `user_id` on the current domain, DB-direct and idempotent.
/// Shared by `user create --relation/--admin` and `relation grant-local`; the
/// caller is responsible for validating the relation name first (both do).
fn grant_relation_local(db_pool: &linkkeys::db::DbPool, user_id: &str, relation: &str) {
    let domain = linkkeys::conversions::get_domain_name();
    match db_pool.grant_relation_idempotent("user", user_id, relation, "domain", &domain) {
        Ok(true) => println!(
            "Relation granted: {} -> {} on domain {}",
            user_id, relation, domain
        ),
        Ok(false) => println!(
            "Relation already present: {} -> {} on domain {}",
            user_id, relation, domain
        ),
        Err(e) => {
            eprintln!("Failed to grant relation '{}': {}", relation, e);
            std::process::exit(1);
        }
    }
}

/// Resolve a user by username (preferred) or UUID, for DB-direct CLI paths.
fn resolve_local_user_id(db_pool: &linkkeys::db::DbPool, ident: &str) -> String {
    if let Ok(u) = db_pool.find_user_by_username(ident) {
        return u.id;
    }
    if let Ok(u) = db_pool.find_user_by_id(ident) {
        return u.id;
    }
    eprintln!(
        "No user found matching '{}' (tried username, then UUID)",
        ident
    );
    std::process::exit(1);
}

fn is_protected_admin_account(
    db_pool: &linkkeys::db::DbPool,
    user: &linkkeys::db::models::User,
) -> bool {
    let domain = linkkeys::conversions::get_domain_name();
    match db_pool.is_protected_admin_user(&user.id, &domain) {
        Ok(protected) => protected,
        Err(e) => {
            eprintln!("Failed to inspect protected-admin status: {}", e);
            std::process::exit(1);
        }
    }
}

fn generated_password() -> String {
    use rand::distributions::{Alphanumeric, DistString};
    Alphanumeric.sample_string(&mut rand::thread_rng(), 32)
}

fn read_password_from_stdin(prompt: &str) -> String {
    eprint!("{prompt}");
    let mut password = String::new();
    std::io::stdin()
        .read_line(&mut password)
        .expect("Failed to read password");
    password.trim().to_string()
}

fn user_list_local(server: Option<&str>) {
    if server.is_some() {
        eprintln!("Error: --local cannot be combined with --server");
        std::process::exit(1);
    }
    let db_pool = pool_with_migrations();
    let users = db_pool.list_all_users().unwrap_or_else(|e| {
        eprintln!("Failed to list users: {}", e);
        std::process::exit(1);
    });

    for user in &users {
        let mut status = Vec::new();
        if !user.is_active {
            status.push("deactivated");
        }
        if user.is_admin_account {
            status.push("admin-account");
        }
        if user.purged_at.is_some() {
            status.push("purged");
        }
        let status = if status.is_empty() {
            String::new()
        } else {
            format!(" [{}]", status.join(", "))
        };
        println!(
            "  {} {} ({}){}",
            user.id, user.username, user.display_name, status
        );
    }
    println!("{} user(s)", users.len());
}

fn user_deactivate_local(user_ident: &str) {
    let db_pool = pool_with_migrations();
    let user_id = resolve_local_user_id(&db_pool, user_ident);
    let user = db_pool.find_user_by_id(&user_id).unwrap_or_else(|e| {
        eprintln!("Failed to load user: {}", e);
        std::process::exit(1);
    });
    if user.purged_at.is_some() {
        eprintln!("User is already purged: {} {}", user.id, user.username);
        std::process::exit(1);
    }

    let req = liblinkkeys::generated::types::DeactivateUserRequest {
        user_id: user_id.clone(),
    };
    let resp = linkkeys::services::admin::deactivate_user(&db_pool, req).unwrap_or_else(|e| {
        eprintln!("Failed to deactivate user: {}", e.message);
        std::process::exit(1);
    });
    let _ = db_pool.write_audit(
        "user.deactivated.local",
        Some(&user_id),
        Some("local-cli"),
        Some("credentials revoked"),
    );
    println!("User deactivated: {} {}", resp.user.id, resp.user.username);
}

fn user_reset_password_local(user_ident: &str, password: Option<&str>, generate: bool) {
    if generate && password.is_some() {
        eprintln!("Error: use either --password or --generate, not both");
        std::process::exit(1);
    }
    let db_pool = pool_with_migrations();
    let user_id = resolve_local_user_id(&db_pool, user_ident);
    let new_password = if generate {
        generated_password()
    } else {
        password
            .map(ToString::to_string)
            .unwrap_or_else(|| read_password_from_stdin("Enter new password: "))
    };
    if new_password.is_empty() {
        eprintln!("Error: password cannot be empty");
        std::process::exit(1);
    }

    let req = liblinkkeys::generated::types::ResetPasswordRequest {
        user_id: user_id.clone(),
        new_password: new_password.clone(),
    };
    let resp = linkkeys::services::admin::reset_password(&db_pool, req).unwrap_or_else(|e| {
        eprintln!("Failed to reset password: {}", e.message);
        std::process::exit(1);
    });
    if !resp.success {
        eprintln!("Password reset failed.");
        std::process::exit(1);
    }

    let _ = db_pool.write_audit(
        "user.password_reset.local",
        Some(&user_id),
        Some("local-cli"),
        Some(if generate {
            "generated"
        } else {
            "operator-provided"
        }),
    );
    println!("Password reset successfully.");
    if generate {
        println!("Generated password: {}", new_password);
        println!("(save this — it will not be shown again)");
    }
}

fn user_purge_local(user_ident: &str, force: bool, force_admin: bool, reason: &str) {
    if !force {
        eprintln!("Error: purge-local is irreversible; pass --force to confirm");
        std::process::exit(1);
    }
    if reason.trim().is_empty() {
        eprintln!("Error: --reason cannot be empty");
        std::process::exit(1);
    }

    let db_pool = pool_with_migrations();
    let user_id = resolve_local_user_id(&db_pool, user_ident);
    let user = db_pool.find_user_by_id(&user_id).unwrap_or_else(|e| {
        eprintln!("Failed to load user: {}", e);
        std::process::exit(1);
    });
    if user.purged_at.is_some() {
        eprintln!("User is already purged: {} {}", user.id, user.username);
        std::process::exit(1);
    }
    if is_protected_admin_account(&db_pool, &user) && !force_admin {
        eprintln!(
            "Refusing to purge protected admin account {} {}; pass --force-admin to override",
            user.id, user.username
        );
        std::process::exit(1);
    }

    let summary = db_pool
        .purge_user_tombstone(&user_id, Some(reason.trim()))
        .unwrap_or_else(|e| {
            eprintln!("Failed to purge user: {}", e);
            std::process::exit(1);
        });
    let detail = format!(
        "username={} credentials_revoked={} keys_revoked={} claims_revoked={} relations_removed={} profiles_deleted={} consent_grants_deleted={} release_prefs_deleted={} email_verifications_deleted={} reviews_resolved={} local_rp_claim_tickets_deleted={} reason={}",
        user.username,
        summary.credentials_revoked,
        summary.keys_revoked,
        summary.claims_revoked,
        summary.relations_removed,
        summary.profiles_deleted,
        summary.consent_grants_deleted,
        summary.release_prefs_deleted,
        summary.email_verifications_deleted,
        summary.reviews_resolved,
        summary.local_rp_claim_tickets_deleted,
        reason.trim()
    );
    let _ = db_pool.write_audit(
        "user.purged.local",
        Some(&summary.user.id),
        Some("local-cli"),
        Some(&detail),
    );

    println!(
        "User purged to tombstone: {} {}",
        summary.user.id, summary.user.username
    );
    println!(
        "Revoked: {} credential(s), {} key(s), {} claim(s); removed {} relation(s); deleted {} local RP claim ticket(s)",
        summary.credentials_revoked,
        summary.keys_revoked,
        summary.claims_revoked,
        summary.relations_removed,
        summary.local_rp_claim_tickets_deleted
    );
}

// --- TCP-based command handlers ---

/// Exit with a message when a value has no CBOR wire form (for example, a
/// timestamp outside UTC years 0001 to 9999).
fn exit_encode_failed(e: liblinkkeys::generated::codec::CsilCborError) -> ! {
    eprintln!("Error: could not encode the request: {e}");
    std::process::exit(1);
}

/// Encode `req` with the CSIL codec, send it over TCP to the given service/op,
/// and decode the response — exiting with a message on any transport or decode
/// error. Centralizes the uniform CLI error handling for the typed admin/account
/// calls.
fn tcp_call<Req, Resp>(
    addr: &str,
    service: &str,
    op: &str,
    req: &Req,
    api_key: &str,
    encode: impl Fn(&Req) -> Result<Vec<u8>, liblinkkeys::generated::codec::CsilCborError>,
    decode: impl Fn(&[u8]) -> Result<Resp, liblinkkeys::generated::codec::CsilCborError>,
) -> Resp {
    let payload = encode(req).unwrap_or_else(|e| exit_encode_failed(e));
    let resp_bytes = cli::tcp_client::send_request(addr, service, op, payload, Some(api_key))
        .unwrap_or_else(|e| {
            eprintln!("Error: {}", e);
            std::process::exit(1);
        });
    decode(&resp_bytes).unwrap_or_else(|e| {
        eprintln!("Error: {}", e);
        std::process::exit(1);
    })
}

fn user_list(server: Option<&str>) {
    let addr = cli::tcp_client::get_server_addr(server);
    let key = cli::tcp_client::get_api_key();
    // Preserve this CLI command's existing behavior of listing every user,
    // tombstoned ones included, rather than picking up list-users' new
    // default of excluding purged users.
    let req = liblinkkeys::generated::types::ListUsersRequest {
        offset: None,
        limit: None,
        include_purged: Some(true),
    };

    let resp = tcp_call(
        &addr,
        "Admin",
        "list-users",
        &req,
        &key,
        liblinkkeys::generated::encode_list_users_request,
        liblinkkeys::generated::decode_list_users_response,
    );

    for user in &resp.users {
        let status = if user.is_active { "" } else { " [deactivated]" };
        println!(
            "  {} {} ({}){}",
            user.id, user.username, user.display_name, status
        );
    }
    println!("{} user(s)", resp.users.len());
}

fn user_update(user_id: &str, display_name: Option<&str>, server: Option<&str>) {
    let addr = cli::tcp_client::get_server_addr(server);
    let key = cli::tcp_client::get_api_key();
    let req = liblinkkeys::generated::types::UpdateUserRequest {
        user_id: user_id.to_string(),
        display_name: display_name.map(|s| s.to_string()),
    };

    let resp = tcp_call(
        &addr,
        "Admin",
        "update-user",
        &req,
        &key,
        liblinkkeys::generated::encode_update_user_request,
        liblinkkeys::generated::decode_update_user_response,
    );

    println!(
        "User updated: {} {} ({})",
        resp.user.id, resp.user.username, resp.user.display_name
    );
}

fn user_deactivate(user_id: &str, server: Option<&str>) {
    let addr = cli::tcp_client::get_server_addr(server);
    let key = cli::tcp_client::get_api_key();
    let req = liblinkkeys::generated::types::DeactivateUserRequest {
        user_id: user_id.to_string(),
    };

    let resp = tcp_call(
        &addr,
        "Admin",
        "deactivate-user",
        &req,
        &key,
        liblinkkeys::generated::encode_deactivate_user_request,
        liblinkkeys::generated::decode_deactivate_user_response,
    );

    println!("User deactivated: {} {}", resp.user.id, resp.user.username);
}

fn user_activate(user_id: &str, server: Option<&str>) {
    let addr = cli::tcp_client::get_server_addr(server);
    let key = cli::tcp_client::get_api_key();
    let req = liblinkkeys::generated::types::ActivateUserRequest {
        user_id: user_id.to_string(),
    };

    let resp = tcp_call(
        &addr,
        "Admin",
        "activate-user",
        &req,
        &key,
        liblinkkeys::generated::encode_activate_user_request,
        liblinkkeys::generated::decode_activate_user_response,
    );

    println!("User activated: {} {}", resp.user.id, resp.user.username);
}

fn user_purge(user_id: &str, reason: Option<&str>, server: Option<&str>) {
    let addr = cli::tcp_client::get_server_addr(server);
    let key = cli::tcp_client::get_api_key();
    let req = liblinkkeys::generated::types::PurgeUserRequest {
        user_id: user_id.to_string(),
        reason: reason.map(|r| r.to_string()),
    };

    let resp = tcp_call(
        &addr,
        "Admin",
        "purge-user",
        &req,
        &key,
        liblinkkeys::generated::encode_purge_user_request,
        liblinkkeys::generated::decode_purge_user_response,
    );

    println!(
        "User purged to tombstone: {} {}",
        resp.user.id, resp.user.username
    );
    println!(
        "Revoked: {} credential(s), {} key(s), {} claim(s); removed {} relation(s); deleted {} local RP claim ticket(s)",
        resp.credentials_revoked,
        resp.keys_revoked,
        resp.claims_revoked,
        resp.relations_removed,
        resp.local_rp_claim_tickets_deleted
    );
}

fn user_reset_password(user_id: &str, server: Option<&str>) {
    let addr = cli::tcp_client::get_server_addr(server);
    let key = cli::tcp_client::get_api_key();

    eprint!("Enter new password: ");
    let mut password = String::new();
    std::io::stdin()
        .read_line(&mut password)
        .expect("Failed to read password");
    let password = password.trim().to_string();
    if password.is_empty() {
        eprintln!("Error: password cannot be empty");
        std::process::exit(1);
    }

    let req = liblinkkeys::generated::types::ResetPasswordRequest {
        user_id: user_id.to_string(),
        new_password: password,
    };

    let resp = tcp_call(
        &addr,
        "Admin",
        "reset-password",
        &req,
        &key,
        liblinkkeys::generated::encode_reset_password_request,
        liblinkkeys::generated::decode_reset_password_response,
    );

    if resp.success {
        println!("Password reset successfully.");
    } else {
        eprintln!("Password reset failed.");
        std::process::exit(1);
    }
}

fn claim_remove(claim_id: &str, server: Option<&str>) {
    let addr = cli::tcp_client::get_server_addr(server);
    let key = cli::tcp_client::get_api_key();
    let req = liblinkkeys::generated::types::RemoveClaimRequest {
        claim_id: claim_id.to_string(),
    };

    let resp = tcp_call(
        &addr,
        "Admin",
        "remove-claim",
        &req,
        &key,
        liblinkkeys::generated::encode_remove_claim_request,
        liblinkkeys::generated::decode_remove_claim_response,
    );

    if resp.success {
        println!("Claim removed.");
    } else {
        eprintln!("Claim removal failed.");
        std::process::exit(1);
    }
}

fn handle_relation_command(cmd: RelationCommands) {
    match cmd {
        RelationCommands::GrantLocal { user, relation } => {
            if !linkkeys::services::authorization::is_grantable_relation(&relation) {
                eprintln!(
                    "Unknown relation '{}'. Valid relations: {}",
                    relation,
                    linkkeys::services::authorization::GRANTABLE_RELATIONS.join(", ")
                );
                std::process::exit(1);
            }
            let db_pool = pool_with_migrations();
            let user_id = resolve_local_user_id(&db_pool, &user);
            grant_relation_local(&db_pool, &user_id, &relation);
        }
        RelationCommands::Grant {
            subject_type,
            subject_id,
            relation,
            object_type,
            object_id,
            server,
        } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();
            let req = liblinkkeys::generated::types::GrantRelationRequest {
                subject_type,
                subject_id,
                relation,
                object_type,
                object_id,
            };

            let resp = tcp_call(
                &addr,
                "Admin",
                "grant-relation",
                &req,
                &key,
                liblinkkeys::generated::encode_grant_relation_request,
                liblinkkeys::generated::decode_grant_relation_response,
            );

            let r = &resp.relation;
            println!(
                "Relation granted: id={} ({} {} -> {} {} {})",
                r.id, r.subject_type, r.subject_id, r.relation, r.object_type, r.object_id
            );
        }
        RelationCommands::Remove {
            relation_id,
            server,
        } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();
            let req = liblinkkeys::generated::types::RemoveRelationRequest {
                relation_id: relation_id.to_string(),
            };

            let resp = tcp_call(
                &addr,
                "Admin",
                "remove-relation",
                &req,
                &key,
                liblinkkeys::generated::encode_remove_relation_request,
                liblinkkeys::generated::decode_remove_relation_response,
            );

            if resp.success {
                println!("Relation removed.");
            } else {
                eprintln!("Relation removal failed.");
                std::process::exit(1);
            }
        }
        RelationCommands::List {
            subject_type,
            subject_id,
            object_type,
            object_id,
            server,
        } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();
            let req = liblinkkeys::generated::types::ListRelationsRequest {
                subject_type,
                subject_id,
                object_type,
                object_id,
            };

            let resp = tcp_call(
                &addr,
                "Admin",
                "list-relations",
                &req,
                &key,
                liblinkkeys::generated::encode_list_relations_request,
                liblinkkeys::generated::decode_list_relations_response,
            );

            for r in &resp.relations {
                let removed = r
                    .removed_at
                    .as_ref()
                    .map(|t| format!(" [removed {}]", t))
                    .unwrap_or_default();
                println!(
                    "  {} ({} {} -> {} {} {}){}",
                    r.id,
                    r.subject_type,
                    r.subject_id,
                    r.relation,
                    r.object_type,
                    r.object_id,
                    removed
                );
            }
            println!("{} relation(s)", resp.relations.len());
        }
        RelationCommands::Check {
            user_id,
            relation,
            object_type,
            object_id,
            server,
        } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();
            let req = liblinkkeys::generated::types::CheckPermissionRequest {
                user_id: user_id.clone(),
                relation: relation.clone(),
                object_type: object_type.clone(),
                object_id: object_id.clone(),
            };

            let resp = tcp_call(
                &addr,
                "Admin",
                "check-permission",
                &req,
                &key,
                liblinkkeys::generated::encode_check_permission_request,
                liblinkkeys::generated::decode_check_permission_response,
            );

            if resp.allowed {
                println!(
                    "ALLOWED: user {} has {} on {} {}",
                    user_id, relation, object_type, object_id
                );
            } else {
                println!(
                    "DENIED: user {} does not have {} on {} {}",
                    user_id, relation, object_type, object_id
                );
            }
        }
    }
}

/// First 16 hex chars of a fingerprint, for compact display (design doc:
/// "show a short prefix (first 16 hex chars) with the full value available on
/// demand").
fn short_fingerprint(fp: &str) -> &str {
    &fp[..fp.len().min(16)]
}

/// Human-readable rendering of one `AdminLocalRp`: short + full fingerprint,
/// app name (flagged as unverified/app-chosen, same as the consent UI),
/// status, first/last seen, and admin notes. Metadata drift itself is only
/// detected transiently at login time (`crate::services::local_rp::
/// record_login_attempt`, logged there) and is not persisted, so there is no
/// historical diff to show here — only the most recently reported values and
/// the first/last-seen timestamps admins can use to judge freshness.
fn print_local_rp(rp: &liblinkkeys::generated::types::AdminLocalRp) {
    println!(
        "  {} [{}] app=\"{}\" (unverified, app-chosen)",
        short_fingerprint(&rp.fingerprint),
        rp.status.as_str(),
        rp.app_name
    );
    println!("    fingerprint:   {}", rp.fingerprint);
    if let Some(hint) = &rp.local_domain_hint {
        println!("    domain hint:   {}", hint);
    }
    println!("    first seen:    {}", rp.created_at.to_rfc3339());
    println!(
        "    last seen:     {}",
        rp.last_seen_at
            .map(|t| t.to_rfc3339())
            .unwrap_or_else(|| "never".to_string())
    );
    if let Some(notes) = &rp.admin_notes {
        println!("    admin notes:   {}", notes);
    }
}

fn handle_local_rp_command(cmd: LocalRpCommands) {
    match cmd {
        LocalRpCommands::List {
            status,
            offset,
            limit,
            server,
        } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();
            let req = liblinkkeys::generated::types::ListLocalRpsRequest {
                offset,
                limit,
                status: status.as_deref().map(|s| {
                    cli_label(
                        "status",
                        s,
                        liblinkkeys::generated::types::LocalRpStatus::from_label,
                    )
                }),
            };

            let resp = tcp_call(
                &addr,
                "Admin",
                "list-local-rps",
                &req,
                &key,
                liblinkkeys::generated::encode_list_local_rps_request,
                liblinkkeys::generated::decode_list_local_rps_response,
            );

            for rp in &resp.local_rps {
                print_local_rp(rp);
            }
            println!("{} local RP(s)", resp.local_rps.len());
        }
        LocalRpCommands::Get {
            fingerprint,
            server,
        } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();
            let req = liblinkkeys::generated::types::GetLocalRpRequest { fingerprint };

            let resp = tcp_call(
                &addr,
                "Admin",
                "get-local-rp",
                &req,
                &key,
                liblinkkeys::generated::encode_get_local_rp_request,
                liblinkkeys::generated::decode_get_local_rp_response,
            );

            print_local_rp(&resp.local_rp);
        }
        LocalRpCommands::Approve {
            fingerprint,
            admin_notes,
            server,
        } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();
            let req = liblinkkeys::generated::types::ApproveLocalRpRequest {
                fingerprint,
                admin_notes,
            };

            let resp = tcp_call(
                &addr,
                "Admin",
                "approve-local-rp",
                &req,
                &key,
                liblinkkeys::generated::encode_approve_local_rp_request,
                liblinkkeys::generated::decode_approve_local_rp_response,
            );

            println!("Local RP approved:");
            print_local_rp(&resp.local_rp);
        }
        LocalRpCommands::Deny {
            fingerprint,
            admin_notes,
            server,
        } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();
            let req = liblinkkeys::generated::types::DenyLocalRpRequest {
                fingerprint,
                admin_notes,
            };

            let resp = tcp_call(
                &addr,
                "Admin",
                "deny-local-rp",
                &req,
                &key,
                liblinkkeys::generated::encode_deny_local_rp_request,
                liblinkkeys::generated::decode_deny_local_rp_response,
            );

            println!("Local RP denied:");
            print_local_rp(&resp.local_rp);
        }
        LocalRpCommands::Revoke {
            fingerprint,
            admin_notes,
            server,
        } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();
            let req = liblinkkeys::generated::types::RevokeLocalRpRequest {
                fingerprint,
                admin_notes,
            };

            let resp = tcp_call(
                &addr,
                "Admin",
                "revoke-local-rp",
                &req,
                &key,
                liblinkkeys::generated::encode_revoke_local_rp_request,
                liblinkkeys::generated::decode_revoke_local_rp_response,
            );

            println!(
                "Local RP revoked (outstanding claim tickets deleted; app sessions already minted are the app's own to manage):"
            );
            print_local_rp(&resp.local_rp);
        }
        LocalRpCommands::GetPolicy { server } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();
            let req = liblinkkeys::generated::types::GetLocalRpPolicyRequest {};

            let resp = tcp_call(
                &addr,
                "Admin",
                "get-local-rp-policy",
                &req,
                &key,
                liblinkkeys::generated::encode_get_local_rp_policy_request,
                liblinkkeys::generated::decode_get_local_rp_policy_response,
            );

            println!("Local RP policy: {}", resp.policy.as_str());
        }
        LocalRpCommands::SetPolicy { policy, server } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();
            let req = liblinkkeys::generated::types::SetLocalRpPolicyRequest {
                policy: cli_label(
                    "policy",
                    &policy,
                    liblinkkeys::generated::types::LocalRpPolicy::from_label,
                ),
            };

            let resp = tcp_call(
                &addr,
                "Admin",
                "set-local-rp-policy",
                &req,
                &key,
                liblinkkeys::generated::encode_set_local_rp_policy_request,
                liblinkkeys::generated::decode_set_local_rp_policy_response,
            );

            println!("Local RP policy set: {}", resp.policy.as_str());
        }
        LocalRpCommands::PurgeTickets { server } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();
            let req = liblinkkeys::generated::types::PurgeLocalRpTicketsRequest {};

            let resp = tcp_call(
                &addr,
                "Admin",
                "purge-local-rp-tickets",
                &req,
                &key,
                liblinkkeys::generated::encode_purge_local_rp_tickets_request,
                liblinkkeys::generated::decode_purge_local_rp_tickets_response,
            );

            println!("Purged {} expired claim ticket(s)", resp.purged_count);
        }
    }
}

/// Human-readable rendering of one `ClaimTypePolicy` registry entry.
fn print_claim_type(p: &liblinkkeys::generated::types::ClaimTypePolicy) {
    let mut flags = Vec::new();
    if p.user_settable {
        flags.push("user-settable");
    }
    if p.default_auto_sign {
        flags.push("auto-sign");
    }
    if p.requires_approval {
        flags.push("approval");
    }
    if p.unique_value == Some(true) {
        flags.push("unique");
    }
    if p.suggested {
        flags.push("suggested");
    }
    println!(
        "  {} [{}] value={} set={} sign={} max_bytes={}{}",
        p.claim_type,
        p.label,
        p.value_type.as_str(),
        p.set_rule.as_str(),
        p.signing_rule.as_str(),
        p.max_bytes,
        if flags.is_empty() {
            String::new()
        } else {
            format!(" ({})", flags.join(", "))
        }
    );
}

/// A CSIL enum value from a command-line label. A hyphen is read as an
/// underscore, so `admin-approval-required` and `admin_approval_required` are
/// the same. Exits with an error for an unknown label.
fn cli_label<T>(what: &str, label: &str, parse: fn(&str) -> Option<T>) -> T {
    parse(&label.replace('-', "_")).unwrap_or_else(|| {
        eprintln!("Unknown {what}: {label}");
        std::process::exit(2);
    })
}

fn handle_policy_command(cmd: PolicyCommands) {
    match cmd {
        PolicyCommands::ListClaimTypes { server } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();
            let req = liblinkkeys::generated::types::EmptyRequest {};

            let resp = tcp_call(
                &addr,
                "Admin",
                "list-claim-types",
                &req,
                &key,
                liblinkkeys::generated::encode_empty_request,
                liblinkkeys::generated::decode_list_claim_types_response,
            );

            for ct in &resp.claim_types {
                print_claim_type(ct);
            }
            println!("{} claim type(s)", resp.claim_types.len());
        }
        PolicyCommands::SetClaimType {
            claim_type,
            label,
            description,
            value_type,
            max_bytes,
            set_rule,
            signing_rule,
            user_settable,
            default_auto_sign,
            requires_approval,
            suggested,
            unique_value,
            server,
        } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();
            let req = liblinkkeys::generated::types::SetClaimTypeRequest {
                claim_type,
                label,
                description,
                value_type: cli_label(
                    "value type",
                    &value_type,
                    liblinkkeys::claim_policy::ValueType::from_label,
                ),
                max_bytes,
                set_rule: cli_label(
                    "set rule",
                    &set_rule,
                    liblinkkeys::claim_policy::SetRule::from_label,
                ),
                signing_rule: cli_label(
                    "signing rule",
                    &signing_rule,
                    liblinkkeys::claim_policy::SigningRule::from_label,
                ),
                user_settable,
                default_auto_sign,
                requires_approval,
                suggested,
                unique_value,
            };

            let resp = tcp_call(
                &addr,
                "Admin",
                "set-claim-type",
                &req,
                &key,
                liblinkkeys::generated::encode_set_claim_type_request,
                liblinkkeys::generated::decode_set_claim_type_response,
            );

            println!("Claim type saved:");
            print_claim_type(&resp.claim_type);
        }
        PolicyCommands::RemoveClaimType { claim_type, server } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();
            let req = liblinkkeys::generated::types::RemoveClaimTypeRequest { claim_type };

            let resp = tcp_call(
                &addr,
                "Admin",
                "remove-claim-type",
                &req,
                &key,
                liblinkkeys::generated::encode_remove_claim_type_request,
                liblinkkeys::generated::decode_remove_claim_type_response,
            );

            println!(
                "Claim type removed: {}",
                if resp.success { "ok" } else { "failed" }
            );
        }
        PolicyCommands::SetLabel {
            claim_type,
            locale,
            label,
            description,
            server,
        } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();
            let req = liblinkkeys::generated::types::SetClaimTypeLabelRequest {
                claim_type,
                locale,
                label,
                description,
            };

            let resp = tcp_call(
                &addr,
                "Admin",
                "set-claim-type-label",
                &req,
                &key,
                liblinkkeys::generated::encode_set_claim_type_label_request,
                liblinkkeys::generated::decode_set_claim_type_label_response,
            );

            println!(
                "Translation saved: {} [{}] = \"{}\"",
                resp.label.claim_type, resp.label.locale, resp.label.label
            );
        }
        PolicyCommands::RemoveLabel {
            claim_type,
            locale,
            server,
        } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();
            let req =
                liblinkkeys::generated::types::RemoveClaimTypeLabelRequest { claim_type, locale };

            let resp = tcp_call(
                &addr,
                "Admin",
                "remove-claim-type-label",
                &req,
                &key,
                liblinkkeys::generated::encode_remove_claim_type_label_request,
                liblinkkeys::generated::decode_remove_claim_type_label_response,
            );

            println!(
                "Translation removed: {}",
                if resp.success { "ok" } else { "failed" }
            );
        }
        PolicyCommands::ListTrustedIssuers { server } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();
            let req = liblinkkeys::generated::types::EmptyRequest {};

            let resp = tcp_call(
                &addr,
                "Admin",
                "list-trusted-issuers",
                &req,
                &key,
                liblinkkeys::generated::encode_empty_request,
                liblinkkeys::generated::decode_list_trusted_issuers_response,
            );

            for issuer in &resp.trusted_issuers {
                println!("  {} <- {}", issuer.claim_type, issuer.issuer_domain);
            }
            println!("{} trusted issuer(s)", resp.trusted_issuers.len());
        }
        PolicyCommands::AddTrustedIssuer {
            claim_type,
            issuer_domain,
            server,
        } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();
            let req = liblinkkeys::generated::types::AddTrustedIssuerRequest {
                claim_type,
                issuer_domain,
            };

            let resp = tcp_call(
                &addr,
                "Admin",
                "add-trusted-issuer",
                &req,
                &key,
                liblinkkeys::generated::encode_add_trusted_issuer_request,
                liblinkkeys::generated::decode_add_trusted_issuer_response,
            );

            println!(
                "Trusted issuer added: {} <- {}",
                resp.trusted_issuer.claim_type, resp.trusted_issuer.issuer_domain
            );
        }
        PolicyCommands::RemoveTrustedIssuer {
            claim_type,
            issuer_domain,
            server,
        } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();
            let req = liblinkkeys::generated::types::RemoveTrustedIssuerRequest {
                claim_type,
                issuer_domain,
            };

            let resp = tcp_call(
                &addr,
                "Admin",
                "remove-trusted-issuer",
                &req,
                &key,
                liblinkkeys::generated::encode_remove_trusted_issuer_request,
                liblinkkeys::generated::decode_remove_trusted_issuer_response,
            );

            println!(
                "Trusted issuer removed: {}",
                if resp.success { "ok" } else { "failed" }
            );
        }
        PolicyCommands::ListReleaseRules { server } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();
            let req = liblinkkeys::generated::types::EmptyRequest {};

            let resp = tcp_call(
                &addr,
                "Admin",
                "list-release-rules",
                &req,
                &key,
                liblinkkeys::generated::encode_empty_request,
                liblinkkeys::generated::decode_list_release_rules_response,
            );

            for rule in &resp.release_rules {
                println!(
                    "  {} / {} = {}",
                    rule.audience,
                    rule.claim_type,
                    rule.disposition.as_str()
                );
            }
            println!("{} release rule(s)", resp.release_rules.len());
        }
        PolicyCommands::SetReleaseRule {
            audience,
            claim_type,
            disposition,
            server,
        } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();
            let req = liblinkkeys::generated::types::SetReleaseRuleRequest {
                audience,
                claim_type,
                disposition: cli_label(
                    "disposition",
                    &disposition,
                    liblinkkeys::generated::types::ReleaseDisposition::from_label,
                ),
            };

            let resp = tcp_call(
                &addr,
                "Admin",
                "set-release-rule",
                &req,
                &key,
                liblinkkeys::generated::encode_set_release_rule_request,
                liblinkkeys::generated::decode_set_release_rule_response,
            );

            println!(
                "Release rule saved: {} / {} = {}",
                resp.release_rule.audience,
                resp.release_rule.claim_type,
                resp.release_rule.disposition.as_str()
            );
        }
        PolicyCommands::RemoveReleaseRule {
            audience,
            claim_type,
            server,
        } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();
            let req = liblinkkeys::generated::types::RemoveReleaseRuleRequest {
                audience,
                claim_type,
            };

            let resp = tcp_call(
                &addr,
                "Admin",
                "remove-release-rule",
                &req,
                &key,
                liblinkkeys::generated::encode_remove_release_rule_request,
                liblinkkeys::generated::decode_remove_release_rule_response,
            );

            println!(
                "Release rule removed: {}",
                if resp.success { "ok" } else { "failed" }
            );
        }
        PolicyCommands::ListPendingApprovals { server } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();
            let req = liblinkkeys::generated::types::EmptyRequest {};

            let resp = tcp_call(
                &addr,
                "Admin",
                "list-pending-claim-approvals",
                &req,
                &key,
                liblinkkeys::generated::encode_empty_request,
                liblinkkeys::generated::decode_list_pending_claim_approvals_response,
            );

            for a in &resp.approvals {
                println!(
                    "  {} user={} type={} value={:?} status={}",
                    a.id,
                    a.user_id,
                    a.claim_type,
                    String::from_utf8_lossy(&a.claim_value),
                    a.status.as_str()
                );
            }
            println!("{} pending approval(s)", resp.approvals.len());
        }
        PolicyCommands::ApproveClaim {
            approval_id,
            server,
        } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();
            let req = liblinkkeys::generated::types::ApproveClaimRequest { approval_id };

            let resp = tcp_call(
                &addr,
                "Admin",
                "approve-claim",
                &req,
                &key,
                liblinkkeys::generated::encode_approve_claim_request,
                liblinkkeys::generated::decode_approve_claim_response,
            );

            println!(
                "Claim approved: {}",
                if resp.success { "ok" } else { "failed" }
            );
        }
        PolicyCommands::RejectClaim {
            approval_id,
            server,
        } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();
            let req = liblinkkeys::generated::types::RejectClaimRequest { approval_id };

            let resp = tcp_call(
                &addr,
                "Admin",
                "reject-claim",
                &req,
                &key,
                liblinkkeys::generated::encode_reject_claim_request,
                liblinkkeys::generated::decode_reject_claim_response,
            );

            println!(
                "Claim rejected: {}",
                if resp.success { "ok" } else { "failed" }
            );
        }
        PolicyCommands::ListApplicationClaimTypes { server } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();
            let req = liblinkkeys::generated::types::EmptyRequest {};

            let resp = tcp_call(
                &addr,
                "Admin",
                "list-application-claim-types",
                &req,
                &key,
                liblinkkeys::generated::encode_empty_request,
                liblinkkeys::generated::decode_list_application_claim_types_response,
            );

            for ct in &resp.claim_types {
                print_application_claim_type(ct);
            }
            println!("{} application claim type(s)", resp.claim_types.len());
        }
        PolicyCommands::SetApplicationClaimType {
            claim_type,
            label,
            description,
            value_type,
            max_bytes,
            set_by,
            server,
        } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();
            let req = liblinkkeys::generated::types::SetApplicationClaimTypeRequest {
                claim_type,
                label,
                description,
                value_type: cli_label(
                    "value type",
                    &value_type,
                    liblinkkeys::claim_policy::ValueType::from_label,
                ),
                max_bytes,
                set_by: cli_label(
                    "setter",
                    &set_by,
                    liblinkkeys::generated::types::ApplicationClaimSetter::from_label,
                ),
            };

            let resp = tcp_call(
                &addr,
                "Admin",
                "set-application-claim-type",
                &req,
                &key,
                liblinkkeys::generated::encode_set_application_claim_type_request,
                liblinkkeys::generated::decode_set_application_claim_type_response,
            );

            println!("Application claim type saved:");
            print_application_claim_type(&resp.claim_type);
        }
        PolicyCommands::RemoveApplicationClaimType { claim_type, server } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();
            let req =
                liblinkkeys::generated::types::RemoveApplicationClaimTypeRequest { claim_type };

            let resp = tcp_call(
                &addr,
                "Admin",
                "remove-application-claim-type",
                &req,
                &key,
                liblinkkeys::generated::encode_remove_application_claim_type_request,
                liblinkkeys::generated::decode_remove_application_claim_type_response,
            );

            println!(
                "Application claim type removed: {}",
                if resp.removed { "ok" } else { "not found" }
            );
        }
        PolicyCommands::IssueAttestation {
            user_id,
            claim_type,
            claim_value,
            server,
        } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();
            let req = liblinkkeys::generated::types::AdminIssueAttestationRequest {
                user_id,
                claim_type,
                claim_value: claim_value.into_bytes(),
            };

            let resp = tcp_call(
                &addr,
                "Admin",
                "admin-issue-attestation",
                &req,
                &key,
                liblinkkeys::generated::encode_admin_issue_attestation_request,
                liblinkkeys::generated::decode_admin_issue_attestation_response,
            );

            println!(
                "Attestation issued: claim_id={} type={} signatures={}",
                resp.claim.claim_id,
                resp.claim.claim_type,
                resp.claim.signatures.len()
            );
        }
    }
}

fn handle_account_command(cmd: AccountCommands) {
    match cmd {
        AccountCommands::ChangePassword { server } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();

            eprint!("Enter current password: ");
            let mut current_password = String::new();
            std::io::stdin()
                .read_line(&mut current_password)
                .expect("Failed to read password");
            let current_password = current_password.trim().to_string();

            eprint!("Enter new password: ");
            let mut password = String::new();
            std::io::stdin()
                .read_line(&mut password)
                .expect("Failed to read password");
            let password = password.trim().to_string();
            if password.is_empty() {
                eprintln!("Error: password cannot be empty");
                std::process::exit(1);
            }

            let req = liblinkkeys::generated::types::ChangePasswordRequest {
                current_password,
                new_password: password,
            };

            let resp = tcp_call(
                &addr,
                "Account",
                "change-password",
                &req,
                &key,
                liblinkkeys::generated::encode_change_password_request,
                liblinkkeys::generated::decode_change_password_response,
            );

            if resp.success {
                println!("Password changed successfully.");
            } else {
                eprintln!("Password change failed.");
                std::process::exit(1);
            }
        }
        AccountCommands::MyInfo { server } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();

            // GetMyInfo has no request fields, send an empty request.
            let req = liblinkkeys::generated::types::EmptyRequest {};

            let resp = tcp_call(
                &addr,
                "Account",
                "get-my-info",
                &req,
                &key,
                liblinkkeys::generated::encode_empty_request,
                liblinkkeys::generated::decode_get_my_info_response,
            );

            println!(
                "User: {} {} ({})",
                resp.user.id, resp.user.username, resp.user.display_name
            );
            if !resp.relations.is_empty() {
                println!("Relations:");
                for r in &resp.relations {
                    println!(
                        "  {} ({} {} -> {} {} {})",
                        r.id, r.subject_type, r.subject_id, r.relation, r.object_type, r.object_id
                    );
                }
            }
            if !resp.claims.is_empty() {
                println!("Claims:");
                for c in &resp.claims {
                    let value = String::from_utf8(c.claim_value.clone())
                        .unwrap_or_else(|_| format!("<{} bytes>", c.claim_value.len()));
                    println!("  {} {}={}", c.claim_id, c.claim_type, value);
                }
            }
        }
        AccountCommands::SetClaim {
            claim_type,
            claim_value,
            server,
        } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();

            let req = liblinkkeys::generated::types::SetMyClaimRequest {
                claim_type,
                claim_value,
            };

            let resp = tcp_call(
                &addr,
                "Account",
                "set-my-claim",
                &req,
                &key,
                liblinkkeys::generated::encode_set_my_claim_request,
                liblinkkeys::generated::decode_set_my_claim_response,
            );

            println!("Outcome: {}", resp.outcome.as_str());
            if let Some(claim) = resp.claim {
                println!("Claim: {} {}", claim.claim_id, claim.claim_type);
            }
        }
        AccountCommands::RemoveClaim { claim_id, server } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();

            let req = liblinkkeys::generated::types::RemoveMyClaimRequest { claim_id };

            let resp = tcp_call(
                &addr,
                "Account",
                "remove-my-claim",
                &req,
                &key,
                liblinkkeys::generated::encode_remove_my_claim_request,
                liblinkkeys::generated::decode_remove_my_claim_response,
            );

            if resp.success {
                println!("Claim removed.");
            } else {
                eprintln!("Claim removal failed.");
                std::process::exit(1);
            }
        }
        AccountCommands::ShareClaim {
            claim_type,
            on,
            off,
            server,
        } => {
            if on == off {
                eprintln!("Error: specify exactly one of --on or --off");
                std::process::exit(1);
            }
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();

            let req = liblinkkeys::generated::types::SetMyClaimSharingRequest {
                claim_type,
                share: on,
            };

            let _resp = tcp_call(
                &addr,
                "Account",
                "set-my-claim-sharing",
                &req,
                &key,
                liblinkkeys::generated::encode_set_my_claim_sharing_request,
                liblinkkeys::generated::decode_set_my_claim_sharing_response,
            );

            println!("Sharing {}.", if on { "enabled" } else { "disabled" });
        }
        AccountCommands::CreateProfile { label, server } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();

            let req = liblinkkeys::generated::types::CreateProfileRequest { label };

            let resp = tcp_call(
                &addr,
                "Account",
                "create-profile",
                &req,
                &key,
                liblinkkeys::generated::encode_create_profile_request,
                liblinkkeys::generated::decode_create_profile_response,
            );

            println!(
                "Profile: {} label={}",
                resp.profile.id,
                resp.profile.label.as_deref().unwrap_or("(none)")
            );
        }
        AccountCommands::RequestVerification {
            issuer_domain,
            claim_types,
            server,
        } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();

            if claim_types.is_empty() {
                eprintln!("Error: at least one --type <claim_type> is required");
                std::process::exit(1);
            }

            let req = liblinkkeys::generated::types::RequestVerificationRequest {
                issuer_domain,
                requested_claim_types: claim_types,
            };

            let resp = tcp_call(
                &addr,
                "Account",
                "request-verification",
                &req,
                &key,
                liblinkkeys::generated::encode_request_verification_request,
                liblinkkeys::generated::decode_request_verification_response,
            );

            let cbor = liblinkkeys::generated::encode_signed_signing_request(&resp.signed_request)
                .unwrap_or_else(|e| exit_encode_failed(e));
            use base64ct::{Base64UrlUnpadded, Encoding as _};
            println!("Signing request bundle (base64url, carry this to the issuer):");
            println!("{}", Base64UrlUnpadded::encode_string(&cbor));
        }
        AccountCommands::CreateDeviceToken { label, server } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();
            let req = liblinkkeys::generated::types::CreateDeviceEnrollmentTokenRequest { label };

            let resp = tcp_call(
                &addr,
                "Account",
                "create-device-enrollment-token",
                &req,
                &key,
                liblinkkeys::generated::encode_create_device_enrollment_token_request,
                liblinkkeys::generated::decode_create_device_enrollment_token_response,
            );

            // The token is shown one time. Only the token goes to stdout, so
            // that it can go through a pipe to `linkkeys device enroll`.
            println!("{}", resp.token);
            eprintln!(
                "The token enrolls one device. It expires at {}.",
                resp.expires_at.to_rfc3339()
            );
        }
        AccountCommands::ListDevices { server } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();
            let req = liblinkkeys::generated::types::EmptyRequest {};

            let resp = tcp_call(
                &addr,
                "Account",
                "list-devices",
                &req,
                &key,
                liblinkkeys::generated::encode_empty_request,
                liblinkkeys::generated::decode_list_devices_response,
            );

            print_devices(&resp);
        }
        AccountCommands::RevokeDevice {
            device_key_id,
            compromise,
            server,
        } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();
            let req = liblinkkeys::generated::types::RevokeDeviceRequest {
                device_key_id,
                compromised_since: compromise.since(liblinkkeys::timestamp::now_whole_seconds()),
            };

            let resp = tcp_call(
                &addr,
                "Account",
                "revoke-device",
                &req,
                &key,
                liblinkkeys::generated::encode_revoke_device_request,
                liblinkkeys::generated::decode_revoke_device_response,
            );

            print_revoked(&resp);
        }
        AccountCommands::ListApprovals { server } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();
            let req = liblinkkeys::generated::types::EmptyRequest {};

            let resp = tcp_call(
                &addr,
                "Account",
                "list-saved-approvals",
                &req,
                &key,
                liblinkkeys::generated::encode_empty_request,
                liblinkkeys::generated::decode_list_saved_approvals_response,
            );

            print_approvals(&resp);
        }
        AccountCommands::RevokeApproval {
            approval_id,
            server,
        } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();
            let req = liblinkkeys::generated::types::RevokeSavedApprovalRequest { approval_id };

            let resp = tcp_call(
                &addr,
                "Account",
                "revoke-saved-approval",
                &req,
                &key,
                liblinkkeys::generated::encode_revoke_saved_approval_request,
                liblinkkeys::generated::decode_revoke_saved_approval_response,
            );

            println!("Approval revoked at {}.", resp.revoked_at.to_rfc3339());
        }
        AccountCommands::ListApplicationClaimTypes { server } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();
            let req = liblinkkeys::generated::types::EmptyRequest {};

            let resp = tcp_call(
                &addr,
                "Account",
                "list-application-claim-types",
                &req,
                &key,
                liblinkkeys::generated::encode_empty_request,
                liblinkkeys::generated::decode_list_application_claim_types_response,
            );

            for ct in &resp.claim_types {
                print_application_claim_type(ct);
            }
            println!("{} application claim type(s)", resp.claim_types.len());
        }
        AccountCommands::ListApplicationClaims {
            application_id,
            server,
        } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();
            let req =
                liblinkkeys::generated::types::ListMyApplicationClaimsRequest { application_id };

            let resp = tcp_call(
                &addr,
                "Account",
                "list-my-application-claims",
                &req,
                &key,
                liblinkkeys::generated::encode_list_my_application_claims_request,
                liblinkkeys::generated::decode_list_application_claims_response,
            );

            for c in &resp.claims {
                print_application_claim(c);
            }
            println!("{} application claim(s)", resp.claims.len());
        }
        AccountCommands::SetApplicationClaim {
            application_id,
            claim_type,
            claim_value,
            server,
        } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();
            let req = liblinkkeys::generated::types::SetMyApplicationClaimRequest {
                application_id,
                claim_type,
                claim_value: claim_value.into_bytes(),
            };

            let resp = tcp_call(
                &addr,
                "Account",
                "set-my-application-claim",
                &req,
                &key,
                liblinkkeys::generated::encode_set_my_application_claim_request,
                liblinkkeys::generated::decode_set_application_claim_response,
            );

            println!("Application claim set:");
            print_application_claim(&resp.claim);
        }
        AccountCommands::RemoveApplicationClaim {
            application_id,
            claim_type,
            server,
        } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();
            let req = liblinkkeys::generated::types::RemoveMyApplicationClaimRequest {
                application_id,
                claim_type,
            };

            let resp = tcp_call(
                &addr,
                "Account",
                "remove-my-application-claim",
                &req,
                &key,
                liblinkkeys::generated::encode_remove_my_application_claim_request,
                liblinkkeys::generated::decode_remove_application_claim_response,
            );

            println!(
                "Application claim removed: {}",
                if resp.removed { "ok" } else { "not found" }
            );
        }
    }
}

/// Human-readable rendering of a device list (`Account/list-devices` and
/// `Admin/list-user-devices`).
fn print_devices(resp: &liblinkkeys::generated::types::ListDevicesResponse) {
    for d in &resp.devices {
        println!(
            "  {} label={} protection={} enrolled_at={} last_used_at={}{}",
            d.device_key_id,
            d.label.as_deref().unwrap_or("(none)"),
            d.protection.as_str(),
            d.enrolled_at.to_rfc3339(),
            d.last_used_at
                .map(|t| t.to_rfc3339())
                .unwrap_or_else(|| "(never)".to_string()),
            d.revoked_at
                .map(|t| format!(" revoked_at={}", t.to_rfc3339()))
                .unwrap_or_default()
        );
        // The device that made the enrollment token for this device. Not
        // shown for a token from a browser session or an API key.
        if let Some(by) = &d.enrolled_by_device_key_id {
            println!("    enrolled_by={by}");
        }
    }
    println!("{} device(s)", resp.devices.len());
}

/// Human-readable rendering of a device revoke (`Account/revoke-device` and
/// `Admin/revoke-user-device`).
fn print_revoked(resp: &liblinkkeys::generated::types::RevokeDeviceResponse) {
    println!("Device revoked at {}.", resp.revoked_at.to_rfc3339());
    if !resp.also_revoked.is_empty() {
        println!(
            "Also revoked {} device(s) that it enrolled, directly or through other devices:",
            resp.also_revoked.len()
        );
        for key in &resp.also_revoked {
            println!("  {key}");
        }
    }
}

/// `user list-devices` (via TCP, `Admin/list-user-devices`).
fn user_list_devices(user_id: &str, server: Option<&str>) {
    let addr = cli::tcp_client::get_server_addr(server);
    let key = cli::tcp_client::get_api_key();
    let req = liblinkkeys::generated::types::ListUserDevicesRequest {
        user_id: user_id.to_string(),
    };
    let resp = tcp_call(
        &addr,
        "Admin",
        "list-user-devices",
        &req,
        &key,
        liblinkkeys::generated::encode_list_user_devices_request,
        liblinkkeys::generated::decode_list_devices_response,
    );
    print_devices(&resp);
}

/// `user list-devices --local`: the same service function as
/// `Admin/list-user-devices`, on the local database.
fn user_list_devices_local(user_ident: &str, server: Option<&str>) {
    if server.is_some() {
        eprintln!("Error: --local cannot be combined with --server");
        std::process::exit(1);
    }
    let db_pool = pool_with_migrations();
    let user_id = resolve_local_user_id(&db_pool, user_ident);
    let req = liblinkkeys::generated::types::ListUserDevicesRequest { user_id };
    let resp =
        linkkeys::services::device::admin_list_user_devices(&db_pool, req).unwrap_or_else(|e| {
            eprintln!("Failed to list devices: {}", e.message);
            std::process::exit(1);
        });
    print_devices(&resp);
}

/// `user revoke-device` (via TCP, `Admin/revoke-user-device`).
fn user_revoke_device(
    user_id: &str,
    device_key_id: &str,
    compromise: &cli::CompromiseArgs,
    server: Option<&str>,
) {
    let addr = cli::tcp_client::get_server_addr(server);
    let key = cli::tcp_client::get_api_key();
    let req = liblinkkeys::generated::types::RevokeUserDeviceRequest {
        user_id: user_id.to_string(),
        device_key_id: device_key_id.to_string(),
        compromised_since: compromise.since(liblinkkeys::timestamp::now_whole_seconds()),
    };
    let resp = tcp_call(
        &addr,
        "Admin",
        "revoke-user-device",
        &req,
        &key,
        liblinkkeys::generated::encode_revoke_user_device_request,
        liblinkkeys::generated::decode_revoke_device_response,
    );
    print_revoked(&resp);
}

/// `user revoke-device-local`: the same service function as
/// `Admin/revoke-user-device`, on the local database.
fn user_revoke_device_local(
    user_ident: &str,
    device_key_id: &str,
    compromise: &cli::CompromiseArgs,
) {
    let db_pool = pool_with_migrations();
    let user_id = resolve_local_user_id(&db_pool, user_ident);
    let now = liblinkkeys::timestamp::now_whole_milliseconds();
    let compromised_since = compromise.since(liblinkkeys::timestamp::whole_seconds(now));
    let req = liblinkkeys::generated::types::RevokeUserDeviceRequest {
        user_id,
        device_key_id: device_key_id.to_string(),
        compromised_since,
    };
    // The service writes the audit record, with the cascade.
    let resp = linkkeys::services::device::admin_revoke_user_device(
        &db_pool,
        &linkkeys::services::device::RevokeActor::LocalCli,
        req,
        now,
    )
    .unwrap_or_else(|e| {
        eprintln!("Failed to revoke device: {}", e.message);
        std::process::exit(1);
    });
    print_revoked(&resp);
}

/// Human-readable rendering of a saved-approval list
/// (`Account/list-saved-approvals` and `Admin/list-user-saved-approvals`).
fn print_approvals(resp: &liblinkkeys::generated::types::ListSavedApprovalsResponse) {
    for a in &resp.approvals {
        println!(
            "  {} audience={} application={} claim_types={} issued_at={} expires_at={}",
            a.approval_id,
            a.audience,
            a.application
                .as_ref()
                .map(|app| format!("{} (account {})", app.application_id, app.subject_user_id))
                .unwrap_or_else(|| "(none)".to_string()),
            if a.claim_types.is_empty() {
                "(none)".to_string()
            } else {
                a.claim_types.join(",")
            },
            a.issued_at.to_rfc3339(),
            a.expires_at.to_rfc3339(),
        );
    }
    println!("{} approval(s)", resp.approvals.len());
}

/// `user list-approvals` (via TCP, `Admin/list-user-saved-approvals`).
fn user_list_approvals(user_id: &str, server: Option<&str>) {
    let addr = cli::tcp_client::get_server_addr(server);
    let key = cli::tcp_client::get_api_key();
    let req = liblinkkeys::generated::types::ListUserSavedApprovalsRequest {
        user_id: user_id.to_string(),
    };
    let resp = tcp_call(
        &addr,
        "Admin",
        "list-user-saved-approvals",
        &req,
        &key,
        liblinkkeys::generated::encode_list_user_saved_approvals_request,
        liblinkkeys::generated::decode_list_saved_approvals_response,
    );
    print_approvals(&resp);
}

/// `user list-approvals --local`: the same service function as
/// `Admin/list-user-saved-approvals`, on the local database.
fn user_list_approvals_local(user_ident: &str, server: Option<&str>) {
    if server.is_some() {
        eprintln!("Error: --local cannot be combined with --server");
        std::process::exit(1);
    }
    let db_pool = pool_with_migrations();
    let user_id = resolve_local_user_id(&db_pool, user_ident);
    let req = liblinkkeys::generated::types::ListUserSavedApprovalsRequest { user_id };
    let resp = linkkeys::services::saved_approvals::admin_list_user_saved_approvals(
        &db_pool,
        req,
        liblinkkeys::timestamp::now_whole_milliseconds(),
    )
    .unwrap_or_else(|e| {
        eprintln!("Failed to list approvals: {}", e.message);
        std::process::exit(1);
    });
    print_approvals(&resp);
}

/// `user revoke-approval` (via TCP, `Admin/revoke-user-saved-approval`).
fn user_revoke_approval(user_id: &str, approval_id: &str, server: Option<&str>) {
    let addr = cli::tcp_client::get_server_addr(server);
    let key = cli::tcp_client::get_api_key();
    let req = liblinkkeys::generated::types::RevokeUserSavedApprovalRequest {
        user_id: user_id.to_string(),
        approval_id: approval_id.to_string(),
    };
    let resp = tcp_call(
        &addr,
        "Admin",
        "revoke-user-saved-approval",
        &req,
        &key,
        liblinkkeys::generated::encode_revoke_user_saved_approval_request,
        liblinkkeys::generated::decode_revoke_saved_approval_response,
    );
    println!("Approval revoked at {}.", resp.revoked_at.to_rfc3339());
}

/// `user revoke-approval-local`: revokes on the local database. The service
/// writes the same audit record as `Admin/revoke-user-saved-approval`, with
/// the actor `local-cli`.
fn user_revoke_approval_local(user_ident: &str, approval_id: &str) {
    let db_pool = pool_with_migrations();
    let user_id = resolve_local_user_id(&db_pool, user_ident);
    let req = liblinkkeys::generated::types::RevokeUserSavedApprovalRequest {
        user_id: user_id.clone(),
        approval_id: approval_id.to_string(),
    };
    let resp = linkkeys::services::saved_approvals::local_revoke_user_saved_approval(
        &db_pool,
        req,
        liblinkkeys::timestamp::now_whole_milliseconds(),
    )
    .unwrap_or_else(|e| {
        eprintln!("Failed to revoke approval: {}", e.message);
        std::process::exit(1);
    });
    println!("Approval revoked at {}.", resp.revoked_at.to_rfc3339());
}

/// Human-readable rendering of one application claim-type registry entry.
fn print_application_claim_type(p: &liblinkkeys::generated::types::ApplicationClaimTypePolicy) {
    println!(
        "  {} [{}] value={} set_by={} max_bytes={}",
        p.claim_type,
        p.label,
        p.value_type.as_str(),
        p.set_by.as_str(),
        p.max_bytes
    );
}

/// Human-readable rendering of one application claim.
fn print_application_claim(c: &liblinkkeys::generated::types::ApplicationClaim) {
    let value = String::from_utf8(c.claim_value.clone())
        .unwrap_or_else(|_| format!("<{} bytes>", c.claim_value.len()));
    println!(
        "  {} app={} {}={} signatures={} expires_at={}",
        c.claim_id,
        c.application.application_id,
        c.claim_type,
        value,
        c.signatures.len(),
        c.expires_at.to_rfc3339()
    );
}

/// `claim list-application-claims`, `set-application-claim`, and
/// `remove-application-claim` (via TCP, `Admin` service).
fn handle_application_claim_command(cmd: ClaimCommands) {
    match cmd {
        ClaimCommands::ListApplicationClaims {
            user_id,
            application_id,
            server,
        } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();
            let req = liblinkkeys::generated::types::ListApplicationClaimsRequest {
                subject_user_id: user_id,
                application_id,
            };

            let resp = tcp_call(
                &addr,
                "Admin",
                "list-application-claims",
                &req,
                &key,
                liblinkkeys::generated::encode_list_application_claims_request,
                liblinkkeys::generated::decode_list_application_claims_response,
            );

            for c in &resp.claims {
                print_application_claim(c);
            }
            println!("{} application claim(s)", resp.claims.len());
        }
        ClaimCommands::SetApplicationClaim {
            user_id,
            application_id,
            claim_type,
            claim_value,
            server,
        } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();
            let req = liblinkkeys::generated::types::SetApplicationClaimRequest {
                subject_user_id: user_id,
                application_id,
                claim_type,
                claim_value: claim_value.into_bytes(),
            };

            let resp = tcp_call(
                &addr,
                "Admin",
                "set-application-claim",
                &req,
                &key,
                liblinkkeys::generated::encode_set_application_claim_request,
                liblinkkeys::generated::decode_set_application_claim_response,
            );

            println!("Application claim set:");
            print_application_claim(&resp.claim);
        }
        ClaimCommands::RemoveApplicationClaim {
            user_id,
            application_id,
            claim_type,
            server,
        } => {
            let addr = cli::tcp_client::get_server_addr(server.as_deref());
            let key = cli::tcp_client::get_api_key();
            let req = liblinkkeys::generated::types::RemoveApplicationClaimRequest {
                subject_user_id: user_id,
                application_id,
                claim_type,
            };

            let resp = tcp_call(
                &addr,
                "Admin",
                "remove-application-claim",
                &req,
                &key,
                liblinkkeys::generated::encode_remove_application_claim_request,
                liblinkkeys::generated::decode_remove_application_claim_response,
            );

            println!(
                "Application claim removed: {}",
                if resp.removed { "ok" } else { "not found" }
            );
        }
        _ => unreachable!("only application claim commands come here"),
    }
}

fn claim_set(user_id: &str, claim_type: &str, claim_value: &str, expires: Option<&str>) {
    let passphrase = get_passphrase();
    let db_pool = pool_with_migrations();

    let domain_keys = db_pool.list_active_domain_keys().unwrap_or_else(|e| {
        eprintln!("Failed to list domain keys: {}", e);
        std::process::exit(1);
    });

    // Sign with every active domain key (>=3 by design) for a quorum of signatures.
    let signers = linkkeys::claim_signing::active_signers(&domain_keys, passphrase.as_bytes())
        .unwrap_or_else(|e| {
            eprintln!("Failed to prepare signing keys: {}", e);
            std::process::exit(1);
        });

    let expires_time = expires.map(|s| {
        liblinkkeys::timestamp::parse_rfc3339(s)
            .unwrap_or_else(|e| {
                eprintln!("Invalid --expires timestamp: {}", e);
                std::process::exit(1);
            })
            // Whole-second normalization so the signed expires_at round-trips
            // byte-identically through pg timestamptz / sqlite text (matches set_claim).
            .replace_nanosecond(0)
            .unwrap()
    });

    let claim_value_bytes = claim_value.as_bytes();
    let claim_id = uuid::Uuid::now_v7().to_string();
    let attested_time = liblinkkeys::timestamp::now_whole_seconds();
    let subject_domain = linkkeys::conversions::get_domain_name();
    let claim = linkkeys::claim_signing::sign_with_active(
        &liblinkkeys::claims::ClaimSpec {
            claim_id: &claim_id,
            claim_type,
            claim_value: claim_value_bytes,
            user_id,
            subject_domain: &subject_domain,
            expires_at: expires_time,
            attested_at: attested_time,
        },
        &signers,
    )
    .unwrap_or_else(|e| {
        eprintln!("Failed to sign claim: {}", e);
        std::process::exit(1);
    });

    match db_pool.create_claim(
        &claim_id,
        user_id,
        claim_type,
        claim_value_bytes,
        &claim.signatures,
        expires_time,
        attested_time,
    ) {
        Ok(stored) => println!(
            "Claim set: id={} type={} signatures={}",
            stored.id,
            stored.claim_type,
            stored.signatures.len()
        ),
        Err(e) => {
            eprintln!("Failed to store claim: {}", e);
            std::process::exit(1);
        }
    }
}

async fn domain_dns_check() {
    use hickory_resolver::TokioResolver;
    use linkkeys::conversions::get_domain_name;

    let domain_name = get_domain_name();
    let db_pool = pool_with_migrations();

    // Get current domain keys for expected fingerprints
    let domain_keys = db_pool.list_active_domain_keys().unwrap_or_else(|e| {
        eprintln!("Failed to list domain keys: {}", e);
        std::process::exit(1);
    });

    // Only SIGNING keys are published in DNS. Encryption keys are trusted via a
    // signing-key vouch carried in the key-fetch, not via DNS fingerprints.
    let fingerprints: Vec<String> = domain_keys
        .iter()
        .filter(|k| k.key_usage == "sign")
        .map(|k| k.fingerprint.clone())
        .collect();

    // Build the expected endpoint values for the `_linkkeys_apis` record.
    // API_HOSTNAME overrides DOMAIN_NAME for the HTTPS URL (when the API is on a
    // subdomain). PUBLIC_PORT overrides HTTPS_PORT for URL construction (when
    // behind a gateway/LB). TCP_HOSTNAME / TCP_PORT locate the protocol service;
    // the TCP port is omitted from the advert when it is the spec default.
    let api_hostname = std::env::var("API_HOSTNAME").unwrap_or_else(|_| domain_name.clone());
    let public_port_name = if std::env::var_os("PUBLIC_PORT").is_some() {
        "PUBLIC_PORT"
    } else {
        "HTTPS_PORT"
    };
    let public_port =
        linkkeys::config::nonzero_u16_env(public_port_name, 8443).unwrap_or_else(|error| {
            eprintln!("DNS check failed: {error}");
            std::process::exit(1);
        });
    let https_value = if public_port == 443 {
        api_hostname.clone()
    } else {
        format!("{}:{}", api_hostname, public_port)
    };

    let tcp_hostname = std::env::var("TCP_HOSTNAME").unwrap_or_else(|_| domain_name.clone());
    let tcp_port =
        linkkeys::config::nonzero_u16_env("TCP_PORT", liblinkkeys::dns::DEFAULT_TCP_PORT)
            .unwrap_or_else(|error| {
                eprintln!("DNS check failed: {error}");
                std::process::exit(1);
            });
    let tcp_value = if tcp_port == liblinkkeys::dns::DEFAULT_TCP_PORT {
        tcp_hostname.clone()
    } else {
        format!("{}:{}", tcp_hostname, tcp_port)
    };

    let apis_name = liblinkkeys::dns::linkkeys_apis_dns_name(&domain_name);
    let trust_name = liblinkkeys::dns::linkkeys_dns_name(&domain_name);

    println!("Domain: {}", domain_name);
    println!();

    // Show expected records.
    let expected_trust = liblinkkeys::dns::build_linkkeys_txt(&fingerprints);
    let expected_apis =
        liblinkkeys::dns::build_linkkeys_apis_txt(Some(&tcp_value), Some(&https_value));
    println!("Expected TXT records:");
    println!("  {} TXT \"{}\"", trust_name, expected_trust);
    println!("  {} TXT \"{}\"", apis_name, expected_apis);
    let warn_if_long = |label: &str, txt: &str| {
        if liblinkkeys::dns::txt_exceeds_single_string(txt) {
            println!(
                "  WARNING: the {} record is {} bytes, over the {}-byte single-string DNS TXT \
                 limit; it must be split into multiple strings, which some resolvers handle \
                 poorly. Consider shorter hostnames, default ports, or fewer keys.",
                label,
                txt.len(),
                liblinkkeys::dns::MAX_TXT_STRING_LEN
            );
        }
    };
    warn_if_long("_linkkeys", &expected_trust);
    warn_if_long("_linkkeys_apis", &expected_apis);
    println!();

    let resolver = TokioResolver::builder_tokio()
        .and_then(|builder| builder.build())
        .unwrap_or_else(|e| {
            eprintln!("  Failed to create DNS resolver: {}", e);
            std::process::exit(1);
        });

    // -- Check the _linkkeys trust-anchor record (fingerprints) --
    println!("DNS lookup: {}", trust_name);
    match resolver.txt_lookup(&trust_name).await {
        Ok(response) => {
            let mut found = false;
            for record in response.answers() {
                let txt_str = record.data.to_string();
                if let Ok(parsed) = liblinkkeys::dns::parse_linkkeys_txt(&txt_str) {
                    found = true;
                    println!("  TXT: \"{}\"", txt_str);
                    println!("    Fingerprints in DNS: {}", parsed.fingerprints.len());
                    for fp in &parsed.fingerprints {
                        let status = if fingerprints.contains(fp) {
                            "OK"
                        } else {
                            "NOT IN DB"
                        };
                        println!("      {} [{}]", fp, status);
                    }
                    let missing: Vec<&String> = fingerprints
                        .iter()
                        .filter(|fp| !parsed.fingerprints.contains(fp))
                        .collect();
                    if !missing.is_empty() {
                        println!("    Missing from DNS ({}):", missing.len());
                        for fp in missing {
                            println!("      {}", fp);
                        }
                    }
                }
            }
            if !found {
                println!("  No valid _linkkeys record found. Add the expected record above.");
            }
        }
        Err(e) => println!(
            "  No TXT records found: {} (add the expected record above)",
            e
        ),
    }
    println!();

    // -- Check the _linkkeys_apis endpoint record (tcp/https) --
    println!("DNS lookup: {}", apis_name);
    match resolver.txt_lookup(&apis_name).await {
        Ok(response) => {
            let mut found = false;
            for record in response.answers() {
                let txt_str = record.data.to_string();
                if let Ok(parsed) = liblinkkeys::dns::parse_linkkeys_apis_txt(&txt_str) {
                    found = true;
                    println!("  TXT: \"{}\"", txt_str);
                    println!("    tcp:   {}", parsed.tcp.as_deref().unwrap_or("(none)"));
                    println!(
                        "    https: {}",
                        parsed.https_base.as_deref().unwrap_or("(none)")
                    );
                }
            }
            if !found {
                println!("  No valid _linkkeys_apis record found. Add the expected record above.");
            }
        }
        Err(e) => println!(
            "  No TXT records found: {} (add the expected record above)",
            e
        ),
    }

    println!();
    println!("Active domain keys: {}", domain_keys.len());
    for dk in &domain_keys {
        println!(
            "  {} fingerprint={} expires={}",
            dk.id, dk.fingerprint, dk.expires_at
        );
    }
}
