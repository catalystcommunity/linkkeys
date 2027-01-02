pub mod device;
pub mod tcp_client;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "linkkeys")]
#[command(about = "An IDP server with TCP and HTTP interfaces", long_about = None)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand)]
pub enum Commands {
    /// Start the server with TCP and HTTP listeners
    Serve,

    /// Check that a server is ready. Exit code 0 means ready, 1 means not ready.
    ///
    /// Asks over the LinkKeys protocol, or over HTTPS with --http. No API key is
    /// necessary. For container health checks, use --local-http.
    ///
    /// --domain is whose keys to expect, and its DNS records give the address.
    /// --server connects to a different address. With --server only, the host is
    /// also the domain. Give both if they are different: for example,
    /// --domain example.com --server linkkeys.example.com:4987.
    ///
    /// Without --domain and --server, uses DOMAIN_NAME, LINKKEYS_SERVER and
    /// TCP_PORT. Either flag replaces all three.
    Healthcheck {
        /// Check the server on this machine, over HTTP(S) with the same
        /// DISABLE_TLS and HTTPS_PORT as `serve`. Does not verify the
        /// certificate.
        #[arg(long, conflicts_with_all = ["domain", "server"])]
        local_http: bool,
        /// Check over HTTPS instead of the LinkKeys protocol. For plain HTTP,
        /// give --server with http://, for example http://192.0.2.10:8080.
        #[arg(long)]
        http: bool,
        /// Domain whose keys the server must prove, for example example.com.
        /// Without --server, its DNS records also give the address.
        #[arg(long)]
        domain: Option<String>,
        /// host:port to connect to: the LinkKeys protocol port, or the HTTPS port
        /// with --http. Without --domain, the host is also the domain.
        #[arg(long)]
        server: Option<String>,
    },

    /// Domain management commands
    #[command(subcommand)]
    Domain(DomainCommands),

    /// User management commands
    #[command(subcommand)]
    User(UserCommands),

    /// Claim management commands
    #[command(subcommand)]
    Claim(ClaimCommands),

    /// Relation management commands
    #[command(subcommand)]
    Relation(RelationCommands),

    /// Account self-service commands
    #[command(subcommand)]
    Account(AccountCommands),

    /// TOFU domain fingerprint pin commands
    #[command(subcommand)]
    Pins(PinCommands),

    /// DNS-less local RP identity admin commands (list/inspect/approve/deny/
    /// revoke). See dns-less-local-rp-design.md.
    #[command(subcommand)]
    LocalRp(LocalRpCommands),

    /// Claim-type registry admin commands (list/set/remove claim types and
    /// their per-locale name translations). These are the same operations
    /// that the browser app's `/app/admin/policy` page uses, for a
    /// controller that holds an admin-relation API key.
    #[command(subcommand)]
    Policy(PolicyCommands),

    /// Sign in without a browser: enroll this device for an account and use
    /// it (via TCP to the home domain of the account).
    ///
    /// The device store is in $LINKKEYS_DEVICE_DIR, or else in the
    /// configuration directory of this OS user (for example
    /// ~/.config/linkkeys/devices).
    ///
    /// Exit codes: 0, success. 1, an error. 2, a usage error (for example an
    /// unknown flag), or more than one enrollment for the domain (give
    /// --account). 3, `authorize` only: a browser sign-in is necessary. 4,
    /// `authorize` only: there is no terminal and no --yes.
    #[command(subcommand)]
    Device(DeviceCommands),

    /// Create an encrypted, storage-agnostic backup of the whole database.
    ///
    /// The artifact is encrypted in-process with a per-domain 256-bit backup key
    /// (shown once on first use / rotation — store it offline). Restoring it
    /// rebuilds the domain with identical signing keys, so public DNS is
    /// unaffected.
    Backup {
        /// Write the encrypted artifact here (default: stdout).
        #[arg(long, short)]
        out: Option<String>,
        /// Rotate the backup key before backing up (prints the new key).
        #[arg(long)]
        rotate: bool,
        /// Embed DOMAIN_KEY_PASSPHRASE in the bundle for single-artifact
        /// recovery. Off by default (SEC-09): a leaked bundle + backup key then
        /// still cannot decrypt the private keys without the separately-held
        /// passphrase. Only pass this if you deliberately want the convenience.
        #[arg(long)]
        embed_passphrase: bool,
    },

    /// Restore the database from an encrypted backup artifact.
    Restore {
        /// Read the encrypted artifact from here (default: stdin).
        #[arg(long = "in", short = 'i')]
        in_file: Option<String>,
        /// The backup key (64 hex chars). Falls back to LINKKEYS_BACKUP_KEY.
        #[arg(long)]
        key: Option<String>,
        /// Overwrite a non-empty database / restore across domains.
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand)]
pub enum DomainCommands {
    /// Initialize domain keys (generates 3 ML-DSA-65 signing keys with staggered
    /// expiration and an X-Wing encryption key)
    Init,
    /// Show the post-quantum migration state and the `_linkkeys` DNS record to
    /// publish. `serve` starts and finishes the migration by itself; this is a
    /// diagnostic.
    PqStatus {
        /// Switch to the pending keys now, without waiting for the server to
        /// see the new DNS record. Use only after the DNS record is changed.
        #[arg(long)]
        advance: bool,
    },
    /// Check DNS TXT records for this domain — shows expected vs actual state
    DnsCheck,
    /// List this domain's keys with their ids, usage, fingerprint, and status
    ListKeys,
    /// Revoke a domain key by id (SEC-08), writing directly to the DB.
    /// Verification stops honoring it; remove its fingerprint from DNS so
    /// peers drop it on their next pin recheck.
    RevokeKey {
        /// The key id to revoke (see `domain list-keys`)
        key_id: String,
    },
    /// Re-sign this domain's encryption-key vouches under the current vouch
    /// tag. Run after an upgrade that changed the tag epoch (e.g. pre-0.14.1
    /// domains), or any time a stored vouch no longer verifies. Idempotent.
    ReVouch,
    /// Diagnostic: report stored records that this domain signed (claims,
    /// consent grants, key revocations) whose signatures do not verify under
    /// the current format. Read-only; `serve` re-signs stale records at
    /// startup. Exits 1 when any record needs attention.
    VerifySignatures,
    /// Revoke a domain key by id (via TCP, admin-relation API key required).
    /// CSIL-RPC parity for `revoke-key`, for a controller that isn't running
    /// on the box holding the domain's own DB/passphrase.
    RevokeKeyRemote {
        /// The key id to revoke (see `domain list-keys`)
        key_id: String,
        #[arg(long)]
        server: Option<String>,
    },
}

#[derive(Subcommand)]
pub enum PinCommands {
    /// Re-resolve DNS and recheck TOFU fingerprint pins (SEC-01). Cron-friendly:
    /// run on an interval (e.g. every 14 days). With no domain, rechecks all
    /// pinned domains. A single-key rotation is accepted; a larger change is
    /// refused and queued for admin review.
    Recheck {
        /// Recheck only this domain (default: all pinned domains)
        domain: Option<String>,
    },
    /// List the currently pinned domains and their fingerprint sets.
    List,
}

#[derive(Subcommand)]
pub enum UserCommands {
    /// Create a new user with 3 keypairs (DB-direct, break-glass)
    Create {
        /// Username (must be unique)
        username: String,
        /// Display name
        display_name: String,
        /// Password (reads from stdin if not provided)
        #[arg(long)]
        password: Option<String>,
        /// Generate an API key instead of prompting for a password
        #[arg(long)]
        api_key: bool,
        /// Make an application account with this application id (1-128 of
        /// A-Z a-z 0-9 - _ .). An application account has API keys only, and
        /// an application on this relying party calls `Rp/*` with it.
        #[arg(long)]
        application_id: Option<String>,
        /// Grant admin relation on this domain (bootstrap)
        #[arg(long)]
        admin: bool,
        /// Grant a specific relation on this domain (repeatable). Least-privilege
        /// alternative to --admin for service keys, e.g. `--relation api_access`
        /// for an RP delegate or `--relation manage_users --relation manage_claims`
        /// for an app-driven IDP. Valid: admin, manage_users, manage_claims,
        /// api_access, issue_claims.
        #[arg(long = "relation")]
        relation: Vec<String>,
    },
    /// List all users (via TCP)
    List {
        /// Read directly from the local database instead of TCP.
        #[arg(long)]
        local: bool,
        #[arg(long)]
        server: Option<String>,
    },
    /// Update a user (via TCP)
    Update {
        /// User UUID
        user_id: String,
        #[arg(long)]
        display_name: Option<String>,
        #[arg(long)]
        server: Option<String>,
    },
    /// Deactivate a user (via TCP)
    Deactivate {
        /// User UUID
        user_id: String,
        #[arg(long)]
        server: Option<String>,
    },
    /// Deactivate a user by username or UUID, writing directly to the DB.
    DeactivateLocal {
        /// User: username or UUID
        user: String,
    },
    /// Reactivate a previously deactivated user (via TCP)
    Activate {
        /// User UUID
        user_id: String,
        #[arg(long)]
        server: Option<String>,
    },
    /// Reset a user's password (via TCP)
    ResetPassword {
        /// User UUID
        user_id: String,
        #[arg(long)]
        server: Option<String>,
    },
    /// Reset a user's password by username or UUID, writing directly to the DB.
    ResetPasswordLocal {
        /// User: username or UUID
        user: String,
        /// New password. Reads from stdin if omitted and --generate is not set.
        #[arg(long)]
        password: Option<String>,
        /// Generate and print a fresh password.
        #[arg(long)]
        generate: bool,
    },
    /// Irreversibly minimize a user while keeping its UUID tombstoned forever.
    PurgeLocal {
        /// User: username or UUID
        user: String,
        /// Required confirmation for irreversible data minimization.
        #[arg(long)]
        force: bool,
        /// Required when purging a protected admin account.
        #[arg(long)]
        force_admin: bool,
        /// Operator-visible audit reason.
        #[arg(long)]
        reason: String,
    },
    /// Irreversibly minimize a user while keeping its UUID tombstoned forever
    /// (via TCP, admin-relation API key required). CSIL-RPC parity for
    /// `purge-local`: refuses an already-purged user or a protected admin
    /// account, with no override lever over the wire (unlike `purge-local`'s
    /// `--force-admin`).
    Purge {
        /// User UUID
        user_id: String,
        /// Operator-visible audit reason, stored on the tombstoned user row.
        #[arg(long)]
        reason: Option<String>,
        #[arg(long)]
        server: Option<String>,
    },
    /// List the devices of an account (via TCP, API key with the
    /// `manage_users` relation). Same data as the device list on the
    /// browser app's account administration page.
    ListDevices {
        /// Account UUID. With --local, a username or a UUID.
        user: String,
        /// Read directly from the local database instead of TCP.
        #[arg(long)]
        local: bool,
        /// host:port of the LinkKeys server. Default: the host in
        /// LINKKEYS_SERVER (or localhost) and the port in TCP_PORT (or the
        /// default TCP port).
        #[arg(long)]
        server: Option<String>,
    },
    /// Revoke a device of an account (via TCP, API key with the `admin`
    /// relation). This is permanent.
    RevokeDevice {
        /// Account UUID
        user_id: String,
        /// The device key id (see `user list-devices`)
        device_key_id: String,
        #[command(flatten)]
        compromise: CompromiseArgs,
        /// host:port of the LinkKeys server. Default: the host in
        /// LINKKEYS_SERVER (or localhost) and the port in TCP_PORT (or the
        /// default TCP port).
        #[arg(long)]
        server: Option<String>,
    },
    /// Revoke a device of an account, writing directly to the DB. This is
    /// permanent. Writes an audit record.
    RevokeDeviceLocal {
        /// Account: username or UUID
        user: String,
        /// The device key id (see `user list-devices --local`)
        device_key_id: String,
        #[command(flatten)]
        compromise: CompromiseArgs,
    },
    /// List the saved approvals of an account (via TCP, API key with the
    /// `manage_users` relation). Only approvals that are not revoked and not
    /// expired.
    ListApprovals {
        /// Account UUID. With --local, a username or a UUID.
        user: String,
        /// Read directly from the local database instead of TCP.
        #[arg(long)]
        local: bool,
        /// host:port of the LinkKeys server. Default: the host in
        /// LINKKEYS_SERVER (or localhost) and the port in TCP_PORT (or the
        /// default TCP port).
        #[arg(long)]
        server: Option<String>,
    },
    /// Revoke a saved approval of an account (via TCP, API key with the
    /// `admin` relation). The next sign-in to that application asks the
    /// person again. Sessions and devices are not changed.
    RevokeApproval {
        /// Account UUID
        user_id: String,
        /// The approval id (see `user list-approvals`)
        approval_id: String,
        /// host:port of the LinkKeys server. Default: the host in
        /// LINKKEYS_SERVER (or localhost) and the port in TCP_PORT (or the
        /// default TCP port).
        #[arg(long)]
        server: Option<String>,
    },
    /// Revoke a saved approval of an account, writing directly to the DB.
    /// Writes an audit record.
    RevokeApprovalLocal {
        /// Account: username or UUID
        user: String,
        /// The approval id (see `user list-approvals --local`)
        approval_id: String,
    },
}

#[derive(Subcommand)]
pub enum ClaimCommands {
    /// Set a claim on a user (DB-direct, break-glass)
    Set {
        /// User UUID
        user_id: String,
        /// Claim type (e.g., "email", "role")
        claim_type: String,
        /// Claim value
        claim_value: String,
        /// Optional expiration (RFC 3339 timestamp)
        #[arg(long)]
        expires: Option<String>,
    },
    /// Remove a claim (via TCP)
    Remove {
        /// Claim UUID
        claim_id: String,
        #[arg(long)]
        server: Option<String>,
    },
    /// List the application claims of an account (via TCP, API key with the
    /// `manage_claims` relation). Without --application-id, the claims of
    /// each application of the account.
    ListApplicationClaims {
        /// Account UUID
        user_id: String,
        /// Show only the claims of this application id.
        #[arg(long)]
        application_id: Option<String>,
        /// host:port of the LinkKeys server. Default: the host in
        /// LINKKEYS_SERVER (or localhost) and the port in TCP_PORT (or the
        /// default TCP port).
        #[arg(long)]
        server: Option<String>,
    },
    /// Set an application claim (via TCP, API key with the `manage_claims`
    /// relation). The home domain signs it. A second set of the same type
    /// replaces the value.
    SetApplicationClaim {
        /// Account UUID
        user_id: String,
        /// Application id of the account
        application_id: String,
        /// The application claim type (see `list-application-claim-types`).
        claim_type: String,
        /// The value of the claim.
        claim_value: String,
        /// host:port of the LinkKeys server. Default: the host in
        /// LINKKEYS_SERVER (or localhost) and the port in TCP_PORT (or the
        /// default TCP port).
        #[arg(long)]
        server: Option<String>,
    },
    /// Remove an application claim (via TCP, API key with the
    /// `manage_claims` relation). A copy that the application already has
    /// stays valid until it expires.
    RemoveApplicationClaim {
        /// Account UUID
        user_id: String,
        /// Application id of the account
        application_id: String,
        /// The application claim type (see `list-application-claim-types`).
        claim_type: String,
        /// host:port of the LinkKeys server. Default: the host in
        /// LINKKEYS_SERVER (or localhost) and the port in TCP_PORT (or the
        /// default TCP port).
        #[arg(long)]
        server: Option<String>,
    },
}

#[derive(Subcommand)]
pub enum RelationCommands {
    /// Grant a relation to a user on this domain, writing directly to the DB
    /// (DB-direct, break-glass — no server/API key needed). Resolves bootstrap's
    /// chicken-and-egg: `relation grant` (via TCP) needs an admin key, but the
    /// first api_access/manage_users key has to be granted before one exists.
    /// Idempotent. Run where the DB lives (e.g. inside the server pod).
    GrantLocal {
        /// User: username or UUID
        user: String,
        /// Relation name: admin, manage_users, manage_claims, api_access, issue_claims
        relation: String,
    },
    /// Grant a relation (via TCP)
    Grant {
        /// Subject type (e.g., "user")
        subject_type: String,
        /// Subject UUID
        subject_id: String,
        /// Relation name (e.g., "admin", "member")
        relation: String,
        /// Object type (e.g., "domain")
        object_type: String,
        /// Object ID
        object_id: String,
        #[arg(long)]
        server: Option<String>,
    },
    /// Remove a relation (via TCP)
    Remove {
        /// Relation UUID
        relation_id: String,
        #[arg(long)]
        server: Option<String>,
    },
    /// List relations (via TCP)
    List {
        #[arg(long)]
        subject_type: Option<String>,
        #[arg(long)]
        subject_id: Option<String>,
        #[arg(long)]
        object_type: Option<String>,
        #[arg(long)]
        object_id: Option<String>,
        #[arg(long)]
        server: Option<String>,
    },
    /// Check if a user has a permission (via TCP)
    Check {
        /// User UUID
        user_id: String,
        /// Relation/permission to check (e.g., "admin")
        relation: String,
        /// Object type (e.g., "domain")
        object_type: String,
        /// Object ID
        object_id: String,
        #[arg(long)]
        server: Option<String>,
    },
}

#[derive(Subcommand)]
pub enum LocalRpCommands {
    /// List DNS-less local RP identities (via TCP), optionally filtered to
    /// one status: pending, approved, denied, revoked.
    List {
        #[arg(long)]
        status: Option<String>,
        #[arg(long)]
        offset: Option<i64>,
        #[arg(long)]
        limit: Option<i64>,
        #[arg(long)]
        server: Option<String>,
    },
    /// Show one local RP identity by its full fingerprint (via TCP)
    Get {
        /// Full fingerprint (hex)
        fingerprint: String,
        #[arg(long)]
        server: Option<String>,
    },
    /// Approve a pending, or previously-denied, local RP fingerprint (via TCP)
    Approve {
        /// Full fingerprint (hex)
        fingerprint: String,
        /// Optional admin note stored on the record
        #[arg(long)]
        admin_notes: Option<String>,
        #[arg(long)]
        server: Option<String>,
    },
    /// Deny a pending local RP fingerprint (via TCP)
    Deny {
        /// Full fingerprint (hex)
        fingerprint: String,
        /// Optional admin note stored on the record
        #[arg(long)]
        admin_notes: Option<String>,
        #[arg(long)]
        server: Option<String>,
    },
    /// Revoke a previously-approved local RP fingerprint (via TCP). Stops
    /// future logins and deletes its outstanding claim tickets; app sessions
    /// already minted are the app's own to manage. Terminal: there is no
    /// un-revoking.
    Revoke {
        /// Full fingerprint (hex)
        fingerprint: String,
        /// Optional admin note stored on the record
        #[arg(long)]
        admin_notes: Option<String>,
        #[arg(long)]
        server: Option<String>,
    },
    /// Show this domain's local-RP admission policy (via TCP). Returns the
    /// effective policy: the stored value, or "admin-approval-required" if
    /// this domain has never set one explicitly.
    GetPolicy {
        #[arg(long)]
        server: Option<String>,
    },
    /// Set this domain's local-RP admission policy (via TCP). One of:
    /// disabled, admin-approval-required, allow-by-default.
    SetPolicy {
        /// disabled | admin-approval-required | allow-by-default
        policy: String,
        #[arg(long)]
        server: Option<String>,
    },
    /// Delete every expired claim-get ticket (via TCP). Intended to be driven
    /// on a schedule by an external controller holding an admin-relation API
    /// key; the server uses its own clock, so there are no parameters.
    PurgeTickets {
        #[arg(long)]
        server: Option<String>,
    },
}

#[derive(Subcommand)]
pub enum PolicyCommands {
    /// List the domain's full claim-type registry (via TCP). Same data as
    /// the registry table on the browser app's `/app/admin/policy` page.
    ListClaimTypes {
        #[arg(long)]
        server: Option<String>,
    },
    /// Create or update a claim-type definition (via TCP). Same operation as
    /// the claim-type form on the browser app's `/app/admin/policy` page.
    SetClaimType {
        /// Claim type id (e.g. "pronouns")
        claim_type: String,
        #[arg(long)]
        label: String,
        #[arg(long)]
        description: Option<String>,
        /// text | url | email | bool | int | float | decimal | date | timestamp | opaque
        #[arg(long)]
        value_type: String,
        #[arg(long, default_value_t = 33792)]
        max_bytes: i64,
        /// user_self | idp_on_request | trusted_issuer_only | admin_only | deny
        #[arg(long)]
        set_rule: String,
        /// self_signed | verified | attested | unsigned
        #[arg(long)]
        signing_rule: String,
        #[arg(long)]
        user_settable: bool,
        #[arg(long)]
        default_auto_sign: bool,
        #[arg(long)]
        requires_approval: bool,
        #[arg(long)]
        suggested: bool,
        #[arg(long)]
        unique_value: Option<bool>,
        #[arg(long)]
        server: Option<String>,
    },
    /// Delete a claim-type definition by id (via TCP).
    RemoveClaimType {
        claim_type: String,
        #[arg(long)]
        server: Option<String>,
    },
    /// List the application claim-type registry (via TCP). Application
    /// claim types are not user claim types.
    ListApplicationClaimTypes {
        /// host:port of the LinkKeys server. Default: the host in
        /// LINKKEYS_SERVER (or localhost) and the port in TCP_PORT (or the
        /// default TCP port).
        #[arg(long)]
        server: Option<String>,
    },
    /// Create or update an application claim type (via TCP).
    SetApplicationClaimType {
        /// Claim type id (e.g. "tier")
        claim_type: String,
        /// The name of the claim type, for people.
        #[arg(long)]
        label: String,
        /// A description of the claim type, for people.
        #[arg(long)]
        description: Option<String>,
        /// text | url | email | bool | int | float | decimal | date | timestamp | opaque
        #[arg(long)]
        value_type: String,
        /// The largest value, in bytes.
        #[arg(long, default_value_t = 33792)]
        max_bytes: i64,
        /// administrator | account_owner
        #[arg(long)]
        set_by: String,
        /// host:port of the LinkKeys server. Default: the host in
        /// LINKKEYS_SERVER (or localhost) and the port in TCP_PORT (or the
        /// default TCP port).
        #[arg(long)]
        server: Option<String>,
    },
    /// Remove an application claim type and each stored claim of that type
    /// (via TCP).
    RemoveApplicationClaimType {
        /// The application claim type (see `list-application-claim-types`).
        claim_type: String,
        /// host:port of the LinkKeys server. Default: the host in
        /// LINKKEYS_SERVER (or localhost) and the port in TCP_PORT (or the
        /// default TCP port).
        #[arg(long)]
        server: Option<String>,
    },
    /// Set a claim-type name translation (via TCP). Fails if `claim_type`
    /// is not already registered.
    SetLabel {
        claim_type: String,
        /// e.g. es-ES, pt-BR
        locale: String,
        #[arg(long)]
        label: String,
        #[arg(long)]
        description: Option<String>,
        #[arg(long)]
        server: Option<String>,
    },
    /// Delete a claim-type name translation (via TCP).
    RemoveLabel {
        claim_type: String,
        locale: String,
        #[arg(long)]
        server: Option<String>,
    },
    /// List every trusted issuer across all claim types (via TCP). Same data
    /// as the trusted-issuers table on the browser app's `/app/admin/policy`
    /// page.
    ListTrustedIssuers {
        #[arg(long)]
        server: Option<String>,
    },
    /// Add a trusted issuer for a claim type (via TCP).
    AddTrustedIssuer {
        claim_type: String,
        issuer_domain: String,
        #[arg(long)]
        server: Option<String>,
    },
    /// Remove a trusted issuer for a claim type (via TCP).
    RemoveTrustedIssuer {
        claim_type: String,
        issuer_domain: String,
        #[arg(long)]
        server: Option<String>,
    },
    /// List every per-audience release rule (via TCP). Same data as the
    /// release-rules table on the browser app's `/app/admin/policy` page.
    ListReleaseRules {
        #[arg(long)]
        server: Option<String>,
    },
    /// Create or update a release rule (via TCP). Audience `*` is the
    /// global default.
    SetReleaseRule {
        audience: String,
        claim_type: String,
        /// forced_allow | forced_deny
        disposition: String,
        #[arg(long)]
        server: Option<String>,
    },
    /// Delete a release rule (via TCP).
    RemoveReleaseRule {
        audience: String,
        claim_type: String,
        #[arg(long)]
        server: Option<String>,
    },
    /// List claims queued for admin approval (via TCP). Same data as the
    /// browser app's `/app/admin/approvals` page.
    ListPendingApprovals {
        #[arg(long)]
        server: Option<String>,
    },
    /// Approve a queued claim: signs it with the domain's active keys and
    /// stores it for the subject (via TCP).
    ApproveClaim {
        /// Approval queue entry id (see `policy list-pending-approvals`)
        approval_id: String,
        #[arg(long)]
        server: Option<String>,
    },
    /// Reject a queued claim without signing anything (via TCP).
    RejectClaim {
        /// Approval queue entry id (see `policy list-pending-approvals`)
        approval_id: String,
        #[arg(long)]
        server: Option<String>,
    },
    /// Issue a signed attestation for one of this domain's own users (via
    /// TCP). Signs `claim_value` with the domain's active keys and stores it
    /// directly for `user_id`.
    IssueAttestation {
        /// Subject user UUID (must be one of this domain's own accounts)
        user_id: String,
        claim_type: String,
        claim_value: String,
        #[arg(long)]
        server: Option<String>,
    },
}

#[derive(Subcommand)]
pub enum AccountCommands {
    /// Change your own password (via TCP)
    ChangePassword {
        #[arg(long)]
        server: Option<String>,
    },
    /// Get your own account info (via TCP)
    MyInfo {
        #[arg(long)]
        server: Option<String>,
    },
    /// Set one of your OWN claim values (via TCP), subject to this domain's
    /// set-rule / user-settable policy for the claim type. Same operation as
    /// the claim "save" button on the browser app's `/app/account` page.
    SetClaim {
        claim_type: String,
        claim_value: String,
        #[arg(long)]
        server: Option<String>,
    },
    /// Remove one of your OWN active claims by id (via TCP). Rejected if the
    /// claim belongs to another user.
    RemoveClaim {
        claim_id: String,
        #[arg(long)]
        server: Option<String>,
    },
    /// Create an additional presentable profile on your OWN account (via
    /// TCP), capped by the operator's MAX_PROFILES_PER_ACCOUNT.
    CreateProfile {
        /// Optional display label for the new profile.
        #[arg(long)]
        label: Option<String>,
        #[arg(long)]
        server: Option<String>,
    },
    /// Pre-approve (or remove pre-approval for) sharing one of your OWN
    /// claim types with ALL audiences (via TCP). This is a STANDING RELEASE
    /// PREFERENCE, not a one-off share: once turned on, matching claims are
    /// released to any relying party without a fresh consent prompt.
    /// Same operation as the claim "share" toggle on the browser app's
    /// `/app/account` page.
    ShareClaim {
        claim_type: String,
        /// Turn sharing on.
        #[arg(long, conflicts_with = "off")]
        on: bool,
        /// Turn sharing off.
        #[arg(long, conflicts_with = "on")]
        off: bool,
        #[arg(long)]
        server: Option<String>,
    },
    /// Mint a signing-request bundle for your OWN account (via TCP),
    /// addressed to an issuer, asking it to attest the given claim types.
    /// Same operation as the verification request on the browser app's
    /// `/app/account` page; the printed base64 encodes the same signed
    /// bundle that the app gives as a code to copy.
    RequestVerification {
        /// Domain to address the request to (the would-be issuer).
        issuer_domain: String,
        /// Claim type to request attestation for (repeatable), e.g.
        /// `--type age_over_21 --type driver_license_number`.
        #[arg(long = "type")]
        claim_types: Vec<String>,
        #[arg(long)]
        server: Option<String>,
    },
    /// Make a one-time token that enrolls a new device for your OWN account
    /// (via TCP). The token is shown one time, on stdout. Give it to the new
    /// device: `linkkeys device enroll` reads it from stdin.
    CreateDeviceToken {
        /// A name for the new device, shown only to you.
        #[arg(long)]
        label: Option<String>,
        /// host:port of the LinkKeys server. Default: the host in
        /// LINKKEYS_SERVER (or localhost) and the port in TCP_PORT (or the
        /// default TCP port).
        #[arg(long)]
        server: Option<String>,
    },
    /// List the devices enrolled for your OWN account (via TCP).
    ListDevices {
        /// host:port of the LinkKeys server. Default: the host in
        /// LINKKEYS_SERVER (or localhost) and the port in TCP_PORT (or the
        /// default TCP port).
        #[arg(long)]
        server: Option<String>,
    },
    /// Revoke a device of your OWN account (via TCP). This is permanent.
    RevokeDevice {
        /// The device key id (see `account list-devices`)
        device_key_id: String,
        #[command(flatten)]
        compromise: CompromiseArgs,
        /// host:port of the LinkKeys server. Default: the host in
        /// LINKKEYS_SERVER (or localhost) and the port in TCP_PORT (or the
        /// default TCP port).
        #[arg(long)]
        server: Option<String>,
    },
    /// List the saved approvals of your OWN account (via TCP): the
    /// applications that you can sign in to without a consent page.
    ListApprovals {
        /// host:port of the LinkKeys server. Default: the host in
        /// LINKKEYS_SERVER (or localhost) and the port in TCP_PORT (or the
        /// default TCP port).
        #[arg(long)]
        server: Option<String>,
    },
    /// Revoke a saved approval of your OWN account (via TCP). The next
    /// sign-in to that application asks you again, also from a device.
    /// Sessions that the application already has are not changed.
    RevokeApproval {
        /// The approval id (see `account list-approvals`)
        approval_id: String,
        /// host:port of the LinkKeys server. Default: the host in
        /// LINKKEYS_SERVER (or localhost) and the port in TCP_PORT (or the
        /// default TCP port).
        #[arg(long)]
        server: Option<String>,
    },
    /// List the application claim types of this domain (via TCP). The
    /// types with set_by=account_owner are the types that you can set.
    ListApplicationClaimTypes {
        /// host:port of the LinkKeys server. Default: the host in
        /// LINKKEYS_SERVER (or localhost) and the port in TCP_PORT (or the
        /// default TCP port).
        #[arg(long)]
        server: Option<String>,
    },
    /// List the application claims of your OWN account (via TCP). Without
    /// --application-id, the claims of each of your applications.
    ListApplicationClaims {
        /// Show only the claims of this application id.
        #[arg(long)]
        application_id: Option<String>,
        /// host:port of the LinkKeys server. Default: the host in
        /// LINKKEYS_SERVER (or localhost) and the port in TCP_PORT (or the
        /// default TCP port).
        #[arg(long)]
        server: Option<String>,
    },
    /// Set an application claim on one of your OWN applications (via TCP).
    /// Only a human account can do this, and only for a type with
    /// set_by=account_owner. The home domain signs the claim. A second set
    /// of the same type replaces the value. Same operation as the
    /// application claim form on the browser app's `/app/account` page.
    SetApplicationClaim {
        /// The application id of your application
        application_id: String,
        /// The application claim type (see `list-application-claim-types`).
        claim_type: String,
        /// The value of the claim.
        claim_value: String,
        /// host:port of the LinkKeys server. Default: the host in
        /// LINKKEYS_SERVER (or localhost) and the port in TCP_PORT (or the
        /// default TCP port).
        #[arg(long)]
        server: Option<String>,
    },
    /// Remove an application claim from one of your OWN applications (via
    /// TCP). The same rules as `set-application-claim` apply. A copy that
    /// the application already has stays valid until it expires.
    RemoveApplicationClaim {
        /// The application id of your application
        application_id: String,
        /// The application claim type (see `list-application-claim-types`).
        claim_type: String,
        /// host:port of the LinkKeys server. Default: the host in
        /// LINKKEYS_SERVER (or localhost) and the port in TCP_PORT (or the
        /// default TCP port).
        #[arg(long)]
        server: Option<String>,
    },
}

/// The "compromised since" time of a device revoke. Without it, the revoke
/// ends only the one device.
#[derive(clap::Args, Debug, Clone, Default, PartialEq)]
pub struct CompromiseArgs {
    /// Use this when another person possibly had the device key. Also
    /// revoke each device that this device enrolled at or after this time,
    /// and each device that those devices enrolled. An RFC 3339 time, for
    /// example 2026-12-12T09:00:00Z. The time is rounded down to whole
    /// seconds. The command refuses a time more than 5 minutes after now.
    /// The cascade does not find devices enrolled before the migration
    /// 2026-12-19-000001_device_enrolled_by: examine `list-devices` and
    /// revoke each device that you do not know, one at a time.
    #[arg(long, value_name = "RFC3339", value_parser = parse_compromised_since)]
    pub compromised_since: Option<time::OffsetDateTime>,
    /// The same as --compromised-since, as a time before now. A number and a
    /// unit: m (minutes), h (hours), d (days), or w (weeks). For example 7d.
    /// The largest value is 3660d. The cascade does not find devices
    /// enrolled before the migration 2026-12-19-000001_device_enrolled_by.
    #[arg(
        long,
        value_name = "DURATION",
        value_parser = parse_compromised_for,
        conflicts_with = "compromised_since"
    )]
    pub compromised_for: Option<time::Duration>,
}

impl CompromiseArgs {
    /// The "compromised since" time, or `None` when neither flag is given.
    pub fn since(&self, now: time::OffsetDateTime) -> Option<time::OffsetDateTime> {
        self.compromised_since
            .or_else(|| self.compromised_for.map(|d| now - d))
    }
}

fn parse_compromised_since(text: &str) -> Result<time::OffsetDateTime, String> {
    liblinkkeys::timestamp::parse_rfc3339(text)
        .map_err(|e| format!("not an RFC 3339 time (example: 2026-12-12T09:00:00Z): {e}"))
}

/// The longest --compromised-for value: about 10 years.
const MAX_COMPROMISED_FOR: time::Duration = time::Duration::days(3660);

fn parse_compromised_for(text: &str) -> Result<time::Duration, String> {
    let usage = "use a number and a unit: m, h, d, or w (example: 7d)";
    let split = text
        .find(|c: char| !c.is_ascii_digit())
        .ok_or_else(|| usage.to_string())?;
    let (number, unit) = text.split_at(split);
    let number: i64 = number.parse().map_err(|_| usage.to_string())?;
    let unit_seconds: i64 = match unit {
        "m" => 60,
        "h" => 3_600,
        "d" => 86_400,
        "w" => 604_800,
        _ => return Err(usage.to_string()),
    };
    if number == 0 {
        return Err("the duration must be more than 0".to_string());
    }
    let duration = number
        .checked_mul(unit_seconds)
        .map(time::Duration::seconds)
        .filter(|d| *d <= MAX_COMPROMISED_FOR)
        .ok_or_else(|| "the duration must be 3660 days or less".to_string())?;
    Ok(duration)
}

/// Exit code when the home domain refuses a device sign-in with a
/// `DeviceAuthorizeRefusal`. For `consent_required` and
/// `more_factors_required`, the user must sign in to the application in a
/// browser. For `sign_in_required`, the user must sign in to the home domain
/// in a browser. The command prints the code as `reason: <code>`.
pub const EXIT_BROWSER_SIGN_IN_REQUIRED: i32 = 3;

/// Exit code of `device authorize` with no terminal to ask on and no
/// `--yes`. Nothing is sent. Not 2: clap uses 2 for a usage error, and a
/// script must be able to tell the two causes apart.
pub const EXIT_NO_CONFIRMATION: i32 = 4;

#[derive(Subcommand)]
pub enum DeviceCommands {
    /// Enroll this device for an account. Makes a new device key.
    ///
    /// The one-time enrollment token comes from $LINKKEYS_DEVICE_TOKEN, or
    /// from stdin when stdin is not a terminal, or else from a prompt. There
    /// is no argument for the token: arguments are visible in process lists
    /// and in shell history.
    ///
    /// The key file is encrypted with a passphrase from
    /// $LINKKEYS_DEVICE_PASSPHRASE, or else from a prompt (asked two times).
    Enroll {
        /// The home domain of the account.
        #[arg(long)]
        domain: String,
        /// A private name for this enrollment, kept only on this device.
        #[arg(long)]
        label: Option<String>,
        /// Do not encrypt the key file. Anyone who can read the file as this
        /// OS user can sign in as the account. Only for unattended machines
        /// (CI, servers).
        #[arg(long)]
        no_passphrase: bool,
        /// host:port of the home domain. Default: the tcp= endpoint in the
        /// _linkkeys_apis DNS record of the domain.
        #[arg(long)]
        server: Option<String>,
    },
    /// List the enrollments on this device (local, no network).
    List,
    /// Make a one-time enrollment token for a NEW device of the same account.
    /// The token goes to stdout one time; the expiry goes to stderr.
    Token {
        /// The home domain of the account.
        #[arg(long)]
        domain: String,
        /// The account id. Needed only when the device has more than one
        /// enrollment for the domain.
        #[arg(long)]
        account: Option<String>,
        /// A name for the new device, shown only to the account.
        #[arg(long)]
        label: Option<String>,
        /// host:port of the home domain. Default: the tcp= endpoint in the
        /// _linkkeys_apis DNS record of the domain.
        #[arg(long)]
        server: Option<String>,
    },
    /// Sign in at an application with no browser. Reads the signed request of
    /// the application (the URL-parameter form) from stdin or from
    /// --signed-request-file, and writes the redirect URL to stdout.
    ///
    /// Before the device signs, the command shows on stderr what the request
    /// asks for: the relying party, the application, the callback host, and
    /// the claims. Then it asks "Sign in to this application? [y/N]" on the
    /// terminal. Only the answer y or yes, in upper or lower case, signs in.
    /// The command ignores spaces before and after the answer. An empty line
    /// or any other answer does not sign in. Sign in only to an application
    /// that you started a sign-in at. A person who gives you a signed request
    /// can get a sign-in to that application as your account.
    ///
    /// Exit code 1: the answer is not y or yes; the command sends nothing.
    /// Exit code 3: the home domain needs a browser sign-in first. Either at
    /// this application (to approve the application, or because the
    /// application needs more sign-in factors than a device gives), or at the
    /// home domain (no person signed in for this account in the renewal
    /// period). The message of the server and the reason code go to stderr.
    /// Exit code 4: there is no terminal and no --yes; the command sends
    /// nothing.
    Authorize {
        /// The home domain of the account.
        #[arg(long)]
        domain: String,
        /// The account id. Needed only when the device has more than one
        /// enrollment for the domain.
        #[arg(long)]
        account: Option<String>,
        /// Read the signed request from this file instead of stdin.
        #[arg(long)]
        signed_request_file: Option<String>,
        /// Do not ask for confirmation. For unattended use, when your own
        /// program got the signed request from its own backend.
        #[arg(long)]
        yes: bool,
        /// host:port of the home domain. Default: the tcp= endpoint in the
        /// _linkkeys_apis DNS record of the domain.
        #[arg(long)]
        server: Option<String>,
    },
    /// Show the enrollment state that the home domain reports.
    Status {
        /// The home domain of the account.
        #[arg(long)]
        domain: String,
        /// The account id. Needed only when the device has more than one
        /// enrollment for the domain.
        #[arg(long)]
        account: Option<String>,
        /// host:port of the home domain. Default: the tcp= endpoint in the
        /// _linkkeys_apis DNS record of the domain.
        #[arg(long)]
        server: Option<String>,
    },
    /// End the enrollment at the home domain, then delete the local files.
    Unenroll {
        /// The home domain of the account.
        #[arg(long)]
        domain: String,
        /// The account id. Needed only when the device has more than one
        /// enrollment for the domain.
        #[arg(long)]
        account: Option<String>,
        /// host:port of the home domain. Default: the tcp= endpoint in the
        /// _linkkeys_apis DNS record of the domain.
        #[arg(long)]
        server: Option<String>,
    },
    /// Delete the local files of an enrollment only. The enrollment stays
    /// valid at the home domain. Revoke it there (`account revoke-device`).
    Remove {
        /// The home domain of the account.
        #[arg(long)]
        domain: String,
        /// The account id. Needed only when the device has more than one
        /// enrollment for the domain.
        #[arg(long)]
        account: Option<String>,
    },
}

#[cfg(test)]
mod saved_approval_cli_tests {
    use super::{AccountCommands as A, Cli, Commands, UserCommands as U};
    use clap::Parser;

    fn parses(args: &[&str]) -> Commands {
        Cli::try_parse_from(args)
            .unwrap_or_else(|e| panic!("{args:?}: {e}"))
            .command
    }

    #[test]
    fn account_approval_subcommands_parse() {
        assert!(matches!(
            parses(&["linkkeys", "account", "list-approvals"]),
            Commands::Account(A::ListApprovals { server: None })
        ));
        match parses(&[
            "linkkeys",
            "account",
            "revoke-approval",
            "ap-1",
            "--server",
            "idp.example:4987",
        ]) {
            Commands::Account(A::RevokeApproval {
                approval_id,
                server,
            }) => {
                assert_eq!(approval_id, "ap-1");
                assert_eq!(server.as_deref(), Some("idp.example:4987"));
            }
            _ => panic!("account revoke-approval"),
        }
        // The approval id is required.
        assert!(Cli::try_parse_from(["linkkeys", "account", "revoke-approval"]).is_err());
    }

    #[test]
    fn admin_approval_subcommands_parse() {
        match parses(&["linkkeys", "user", "list-approvals", "u-1"]) {
            Commands::User(U::ListApprovals {
                user,
                local: false,
                server: None,
            }) => assert_eq!(user, "u-1"),
            _ => panic!("user list-approvals"),
        }
        assert!(matches!(
            parses(&["linkkeys", "user", "list-approvals", "alice", "--local"]),
            Commands::User(U::ListApprovals { local: true, .. })
        ));
        match parses(&["linkkeys", "user", "revoke-approval", "u-1", "ap-1"]) {
            Commands::User(U::RevokeApproval {
                user_id,
                approval_id,
                server: None,
            }) => {
                assert_eq!(user_id, "u-1");
                assert_eq!(approval_id, "ap-1");
            }
            _ => panic!("user revoke-approval"),
        }
        assert!(matches!(
            parses(&["linkkeys", "user", "revoke-approval-local", "alice", "ap-1"]),
            Commands::User(U::RevokeApprovalLocal { .. })
        ));
        // The local revoke does not go over the network.
        assert!(Cli::try_parse_from([
            "linkkeys",
            "user",
            "revoke-approval-local",
            "alice",
            "ap-1",
            "--server",
            "x:1"
        ])
        .is_err());
        // Both arguments are required.
        assert!(Cli::try_parse_from(["linkkeys", "user", "revoke-approval", "u-1"]).is_err());
    }
}
