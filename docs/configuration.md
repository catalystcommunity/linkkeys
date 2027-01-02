# Configuration

You can configure LinkKeys in these ways:

- **Environment variables:** the server and the `linkkeys` CLI read them. See
  [Env Vars](#env-vars).
- **TOML files:** the name, theme, and extensions of the web UI, and the claims
  that a relying party requests. `UI_CONFIG_FILE` and `RP_CLAIMS_CONFIG` give
  their paths. See [Runtime web UI](developing/runtime-web-ui.md#ui-configuration)
  and [rp-claims.example.toml](rp-claims.example.toml).
- **Helm values:** `helm_chart/values.yaml`. The chart makes environment
  variables from them, but it has no value for many of the variables on this
  page, such as the `TCP_HANDSHAKE_*` variables.
- **Command flags:** some CLI flags override a variable. See
  `linkkeys <command> --help`.
- **Admin pages:** claim policies, release policies, and trusted issuers are in
  the database. See [Claim policy and consent](claim-policy-and-consent.md).

## Env Vars

The server reads its variables when it starts. Restart it after a change.

### Rules for values

- **On or off:** write exactly `true` to turn a setting on. Any other value,
  such as `false`, `True`, `yes`, or `1`, turns it off.
- **Empty values:** do not set a variable to an empty value. Remove it instead.
- **Numbers:** write digits only, without a unit. Only the `_RATE_PER_SECOND` and
  `_QUOTA_PER_HOUR` variables accept a decimal, such as `0.5`. With a wrong value,
  the server does not start, or it uses the default. The `PUBLIC_READ_*`
  variables are different: the server starts, but public reads fail.
- **Lists:** the separator is a comma, or a semicolon where the table says so.
- **Host names:** some variables must not contain a port, and some must. The
  tables say which.

A default of "none" means that the function is off or that the list is empty.

### Basic settings

| Variable | Default | Meaning |
|---|---|---|
| `DOMAIN_NAME` | `localhost` | The domain of the identities, for example `example.com`. Set it before you make accounts: it is part of each identity. |
| `DOMAIN_KEY_PASSPHRASE` | none, required | Encrypts the private keys of the domain. Without it the keys cannot be decrypted, so keep a copy. |
| `DATABASE_BACKEND` | `postgres` | `postgres` or `sqlite`. |
| `DATABASE_URL` | `postgres://devuser:devpass@localhost/linkkeys`, or `linkkeys.db` for SQLite | A PostgreSQL connection URL, or the path of the SQLite file. PostgreSQL also reads the standard `PG*` variables for parts that the URL does not have, such as `PGPASSWORD`. |
| `RUST_LOG` | `warn` | The log filter, for example `warn,linkkeys=info`. |

### Addresses, proxy, and TLS

| Variable | Default | Meaning |
|---|---|---|
| `TCP_PORT` | `4987` | The LinkKeys protocol port. The DNS record shows it if it is not `4987`. |
| `HTTPS_PORT` | `8443`, or `8080` with `DISABLE_TLS=true` | The port of the HTTP server. |
| `DISABLE_TLS` | off | Serve plain HTTP. Use it only behind a proxy that terminates TLS. It does not change the LinkKeys protocol port. |
| `API_HOSTNAME` | `DOMAIN_NAME` | The HTTPS host for the DNS record. **Without a port.** |
| `TCP_HOSTNAME` | `DOMAIN_NAME` | The LinkKeys protocol host for the DNS record. **Without a port.** |
| `PUBLIC_PORT` | `HTTPS_PORT`, or `8443` | The HTTPS port for the DNS record. Set `443` behind a proxy. It does not open a port. |
| `PUBLIC_ORIGIN` | none | The HTTPS origin that a browser uses, without a path. Include the port if it is not 443: `https://linkkeys.example.com:8443`. Required for email. Set it also if the server is not at `https://DOMAIN_NAME`: without it, requests for a claim signature tell the issuer to send the claim there. |
| `TRUSTED_PROXY_CIDRS` | none | Proxies whose `X-Forwarded-For` header the server accepts, for all rate limits over HTTPS: a list of CIDRs. Write one address with its prefix, as in `172.16.0.5/32`. **An address without a prefix is ignored, with no warning.** |

`linkkeys domain dns-check` prints the DNS records that these settings give.

### Accounts and sign-in

| Variable | Default | Meaning |
|---|---|---|
| `ENABLE_PASSWORD_AUTH` | `true` | Password sign-in. |
| `ENABLE_SIGNUP` | off | Public registration. Needs password sign-in. |
| `DISPLAY_NAME_MAX_CHARS` | `256` | The longest display name of an account. |
| `MAX_PROFILES_PER_ACCOUNT` | `1` | The most profiles of one account. |
| `HEADLESS` | off | A relying party that serves no person: no browser UI and no password sign-in. |
| `HEADLESS_APPLICATION_RPC` | off | With `HEADLESS=true`, also serve applications that can use only HTTPS. See [Deploy a relying party](DEPLOYING-RP.md). |

### Web UI

See [Runtime web UI](developing/runtime-web-ui.md).

| Variable | Default | Meaning |
|---|---|---|
| `UI_CONFIG_FILE` | none | The path of a TOML file with the name, theme, and extensions. |
| `UI_DIST_DIR` | the built-in UI | A directory that replaces the built-in UI. It must contain `index.html`. |

### Consent and claims

See [Claim policy and consent](claim-policy-and-consent.md) and
[Social trust](social-trust.md).

| Variable | Default | Meaning |
|---|---|---|
| `CONSENT_GRANT_TTL_SECONDS` | `31536000` | How long a saved consent stays valid. |
| `CONSENT_RELEASE_POLICIES` | none | Claims that are always or never released: `audience\|claim_type\|forced_allow` or `audience\|claim_type\|forced_deny`, separated by semicolons. The audience `*` is each domain. Applied at each start. |
| `CONSENT_RELEASE_POLICY_DELETES` | none | Release policies to delete: `audience\|claim_type`, separated by semicolons. Applied at each start, before `CONSENT_RELEASE_POLICIES`. |
| `TRUSTED_ISSUERS` | none | Issuers to trust for a claim type: `claim_type\|issuer_domain`, separated by semicolons. Added at each start, so an issuer that an admin removes comes back. |
| `ATTESTATION_DENY_SUBJECT_DOMAINS` | none | Domains whose subjects this domain does not sign claims for. An exact match: a subdomain is a different domain. |
| `ATTESTATION_DENY_SUBJECT_TLDS` | none | The same, for top-level domains, such as `test,invalid`. |
| `ATTESTED_CLAIM_TTL_SECONDS` | `31536000` | How long a claim that this domain signs for another domain stays valid. |
| `SIGNING_REQUEST_TTL_SECONDS` | `172800` | How long a request for a claim signature stays valid. |
| `ENABLE_HUMAN_ENDORSEMENTS` | off | Let people vouch that a person controls an account (`is_human`). |
| `ENABLE_TRUST_ADMIN` | off | The admin page for trusted accounts. Needs `ENABLE_HUMAN_ENDORSEMENTS`. |

`CONSENT_FORCED_ALLOW` and `CONSENT_FORCED_DENY` are deprecated. Use
`CONSENT_RELEASE_POLICIES`. The server applies them only while the database has no
release policies.

A malformed entry in `CONSENT_RELEASE_POLICIES`, `CONSENT_RELEASE_POLICY_DELETES`,
or `TRUSTED_ISSUERS` is ignored. An entry with too few parts gives no warning.

### Relying party

See [Deploy a relying party](DEPLOYING-RP.md) and
[Application keys](application-keys.md).

| Variable | Default | Meaning |
|---|---|---|
| `RP_CLAIMS_CONFIG` | none | The path of a TOML file with the claims to request at sign-in. Example: [rp-claims.example.toml](rp-claims.example.toml). |
| `RP_DOMAIN_CLAIMS_SIGNED` | none | The path of a file with signed claims about this domain, one base64url value on each line. |
| `RP_ISSUE_CLAIMS` | none | The claim types that this relying party can issue. |
| `RP_CACHE_MAX_AGE_SECONDS` | `3600` | The most a cached answer from another domain can age. |
| `RP_CACHE_REFRESH_AHEAD_SECONDS` | `300` | How long before that age ends the server refreshes an entry. |
| `RP_CACHE_REVOCATION_CHECK_INTERVAL_SECONDS` | `900` | The same limit as the maximum age, for revocation checks only. |
| `RP_CACHE_MAX_ENTRIES` | `10000` | The most entries for each cached resource. |

### Email

Email is on when `SMTP_HOST` is set. Then `SMTP_FROM`, `PUBLIC_ORIGIN`, and
`OUTBOX_ENCRYPTION_KEY` are required. See
[Outbound communications](developing/outbound-communications-and-account-recovery.md).

| Variable | Default | Meaning |
|---|---|---|
| `SMTP_HOST` | none | One host name or IP address. **Without a port or `://`.** |
| `SMTP_PORT` | `587`, `465`, or `25` | The default follows `SMTP_SECURITY`: `starttls`, `tls`, or `plaintext`. |
| `SMTP_SECURITY` | `starttls` | `starttls`, `tls`, or `plaintext`. |
| `SMTP_FROM` | none | The sender, for example `LinkKeys <linkkeys@example.com>`. |
| `SMTP_USERNAME`, `SMTP_PASSWORD` | none | Set both or neither. |
| `SMTP_TLS_BACKEND` | `rustls` | `rustls`, or `native` in a build with the `smtp-native-tls` feature. |
| `SMTP_ALLOW_PLAINTEXT` | off | Required for `plaintext`, which works only with a relay on a loopback address. |
| `SMTP_TIMEOUT_SECONDS` | `30` | The time limit for a connection and for a command. |
| `OUTBOX_ENCRYPTION_KEY` | none | 32 bytes, as 64 hexadecimal characters or as base64url without padding. Make one with `openssl rand -hex 32`. |
| `OUTBOX_MAX_ATTEMPTS` | `8` | The most attempts to send a message. |
| `OUTBOX_LEASE_SECONDS` | `60` | How long a worker holds a message. At least two times `SMTP_TIMEOUT_SECONDS`. |
| `OUTBOX_POLL_MILLISECONDS` | `1000` | How often the worker looks for messages. At least `10`. |

### Application keys and claims

See [Application keys](application-keys.md) and
[Application claims](application-claims.md).

| Variable | Default | Meaning |
|---|---|---|
| `APPLICATION_KEY_ATTESTATION_LIFETIME_SECONDS` | `86400` | The life of one attestation. More than 10 times `APPLICATION_KEY_CLOCK_SKEW_SECONDS`. |
| `APPLICATION_KEY_MAX_LIFETIME_SECONDS` | `31536000` | The longest key life that this domain attests. |
| `APPLICATION_KEY_REVOCATION_WINDOW_SECONDS` | `94608000` | How far back the server reports revocations. At least the sum of the maximum key life, the attestation life, and the clock skew. |
| `APPLICATION_KEY_CLOCK_SKEW_SECONDS` | `300` | The permitted clock difference. |
| `APPLICATION_KEY_CHALLENGE_TTL_SECONDS` | `300` | How long a challenge stays usable. |
| `APPLICATION_KEY_MAX_KEYS_PER_INSTANCE` | `16` | The most keys of one instance. At least `2`. |
| `APPLICATION_KEY_MAX_REVOCATIONS` | `1024` | The most revocations in one response. |
| `APPLICATION_KEY_MAX_RESPONSE_BYTES` | `524288` | The largest public response. |
| `APPLICATION_KEY_RENEWAL_QUOTA_PER_HOUR` | `60` | Renewals for each subject, application, and instance. |
| `APPLICATION_KEY_ADDITION_QUOTA_PER_HOUR` | `10` | New keys for each subject, application, and instance. |
| `APPLICATION_CLAIM_LIFETIME_SECONDS` | `86400` | The life of one signed copy of a claim. At least 60 and at least 10 times `APPLICATION_KEY_CLOCK_SKEW_SECONDS`. At most `2592000`. |

### Devices

See [Device enrollment](device-enrollment.md).

| Variable | Default | Meaning |
|---|---|---|
| `DEVICE_ENROLLMENT_TOKEN_TTL_SECONDS` | `600` | How long an enrollment token stays usable. From `1` to `86400`. |
| `DEVICE_CLOCK_SKEW_SECONDS` | `300` | The permitted clock difference. At most `3600`. |
| `DEVICE_PROOF_MAX_LIFETIME_SECONDS` | `120` | The longest life of a device proof. From `1` to `3600`. |
| `DEVICE_APPROVAL_RENEWAL_SECONDS` | `2592000` | How long after a browser sign-in the devices of an account can sign in. `0` turns the check off. At most `31622400`. |
| `DEVICE_MAX_PER_ACCOUNT` | `50` | The most live devices of one account. From `1` to `1000`. |

### Act-as grants

See [Act-as grants](act-as-grants.md).

| Variable | Default | Meaning |
|---|---|---|
| `ACT_AS_GRANT_DEFAULT_LIFETIME_SECONDS` | `3600` | The lifetime that the consent page selects first. At least `1`, and not more than the maximum. |
| `ACT_AS_GRANT_MAX_LIFETIME_SECONDS` | `86400` | The longest lifetime that a user can choose. |
| `ACT_AS_GRANT_MAX_RENEWAL_WINDOW_SECONDS` | `2592000` | The longest renewal window that a user can choose. `0` turns renewal off. |
| `ACT_AS_CLOCK_SKEW_SECONDS` | `300` | The permitted clock difference. |
| `ACT_AS_REVOKED_KEY_POLICY` | `accept-before-revocation` | `accept-before-revocation` or `refuse-revoked`. |
| `ACT_AS_DENIED_SCOPES` | none | A list of `domain/application/scope` to refuse. `*` is each value of a part. |

### Key caches and revocations

| Variable | Default | Meaning |
|---|---|---|
| `WARM_SIGNER_TTL_SECONDS` | `900` | How long the server keeps a decrypted signing key in memory. |
| `DOMAIN_KEY_SNAPSHOT_TTL_SECONDS` | `60` | How long the server keeps its prepared domain-key response. |
| `PUBKEY_CACHE_TTL_SECONDS` | `300` | How long a cached application-key response stays usable. |
| `PUBKEY_CACHE_NEGATIVE_TTL_SECONDS` | `10` | The same, for an instance that does not exist. |
| `PUBKEY_CACHE_MAX_ENTRIES` | `10000` | The most cached responses. |
| `PUBKEY_CACHE_MAX_BYTES` | `67108864` | The most memory for these responses. |
| `LINKKEYS_REVOCATION_RECENT_DAYS` | `14` | The server tells other domains about its revocations when one is newer than this. |
| `LINKKEYS_REVOCATION_FETCH_DEFAULT_DAYS` | `180` | How far back the server asks another domain for revocations. |

### Rate limits for public reads

These limits apply to requests that need no sign-in, such as reads of domain keys
and application keys, over HTTPS and on the LinkKeys protocol port. When more than
`PUBLIC_READ_DISTINCT_SOURCE_THRESHOLD` sources arrive in one window, all new
sources share the overflow limit. See [Application keys](application-keys.md).

| Variable | Default | Meaning |
|---|---|---|
| `PUBLIC_READ_RATE_PER_MINUTE` | `100` | Requests each minute from one source. |
| `PUBLIC_READ_BURST` | `100` | The burst for one source. |
| `PUBLIC_READ_GLOBAL_RATE_PER_SECOND` | `2000` | Requests each second from all sources. |
| `PUBLIC_READ_GLOBAL_BURST` | `4000` | The burst for all sources. |
| `PUBLIC_READ_OVERFLOW_RATE_PER_SECOND` | `50` | Requests each second from all new sources, above the threshold. |
| `PUBLIC_READ_OVERFLOW_BURST` | `100` | The burst for these sources. |
| `PUBLIC_READ_DISTINCT_SOURCE_THRESHOLD` | `10000` | The number of sources in one window that starts the overflow limit. |
| `PUBLIC_READ_WINDOW_SECONDS` | `60` | The length of the window. |
| `PUBLIC_READ_IPV6_PREFIX` | `64` | IPv6 addresses with the same prefix of this length are one source. From `1` to `128`. |
| `PUBLIC_READ_TRUSTED_PROXIES` | none | **No effect now.** The server checks the format but does not use the list. Use `TRUSTED_PROXY_CIDRS`, which applies to these limits too. |

### LinkKeys protocol port

See [Deploying at scale](deploying-at-scale.md) before you change these.

| Variable | Default | Meaning |
|---|---|---|
| `TCP_MAX_CONNECTIONS` | `200000` | The most open connections. The limit for open files must be higher. |
| `TCP_LISTEN_BACKLOG` | `1024` | Connections that can wait for acceptance. The kernel limit `net.core.somaxconn` also applies. |
| `TCP_IDLE_TIMEOUT_SECONDS` | `1800` | How long a connection can wait between requests. |
| `TCP_IO_TIMEOUT_SECONDS` | `60` | The time limit for one read or write. |
| `TCP_MAX_INFLIGHT_FRAMES` | `8` | Requests of one connection that can wait for processing. |
| `TCP_WRITE_QUEUE_BOUND` | `8` | Responses of one connection that can wait for a slow client. |
| `TCP_HANDSHAKE_TIMEOUT_SECONDS` | `5` | The time limit for a TLS handshake. |
| `TCP_HANDSHAKE_CONCURRENCY` | `512` | TLS handshakes at the same time. |
| `TCP_HANDSHAKE_RATE_PER_MINUTE` | `60` | Handshakes each minute from one source. |
| `TCP_HANDSHAKE_BURST` | `20` | The burst for one source. |
| `TCP_HANDSHAKE_GLOBAL_RATE_PER_SECOND` | `500` | Handshakes each second from all sources. |
| `TCP_HANDSHAKE_GLOBAL_BURST` | `1000` | The burst for all sources. |
| `TCP_HANDSHAKE_OVERFLOW_RATE_PER_SECOND` | `20` | Handshakes each second from all new sources, above the threshold. |
| `TCP_HANDSHAKE_OVERFLOW_BURST` | `40` | The burst for these sources. |
| `TCP_HANDSHAKE_DISTINCT_SOURCE_THRESHOLD` | `10000` | The number of sources in one window that starts the overflow limit. |
| `TCP_HANDSHAKE_WINDOW_SECONDS` | `60` | The length of the window. |
| `TCP_HANDSHAKE_IPV6_PREFIX` | `64` | IPv6 addresses with the same prefix of this length are one source. From `1` to `128`. |
| `TCP_MTLS_DNS_PIN_POSITIVE_TTL_SECONDS` | `300` | How long the server keeps the DNS fingerprints of a client domain. |
| `TCP_MTLS_DNS_PIN_NEGATIVE_TTL_SECONDS` | `30` | How long the server keeps a failed lookup. |
| `TCP_MTLS_DNS_PIN_CACHE_MAX_ENTRIES` | `10000` | The most domains in this cache. |
| `TCP_MTLS_DNS_PIN_MAX_CONCURRENT_REFRESHES` | `16` | Background DNS lookups at the same time. |
| `TCP_MTLS_DNS_SYNC_FALLBACK_CONCURRENCY` | `4` | Connections that can wait for a DNS lookup at the same time. |

### Connections to other servers

These apply to the server and to the `linkkeys` CLI.

| Variable | Default | Meaning |
|---|---|---|
| `LINKKEYS_PRIVATE_PEER_ALLOWLIST` | none | Private addresses that are permitted: a list of `host=address`, such as `linkkeys.example.com=10.20.1.10`. The host is without a port. Other private addresses are refused. |
| `LINKKEYS_ALLOW_PRIVATE_PEERS` | off | Permit each private address. Use it for development only. |
| `ALLOW_INVALID_CERTS` | off | Do not verify the HTTPS certificate in `linkkeys healthcheck --http`. Connections between servers use the LinkKeys protocol, so this does not change them. Use it for development only. |

### The `linkkeys` CLI

| Variable | Default | Meaning |
|---|---|---|
| `LINKKEYS_SERVER` | `localhost` | The server for a command without `--server`. **Without a port:** the port is `TCP_PORT`. The `--server` flag is different: it needs the port, as in `linkkeys.example.com:4987`. |
| `LINKKEYS_FINGERPRINTS` | from DNS | The key fingerprints of the server, separated by commas. They replace the DNS lookup. Commands other than `device` and `healthcheck` look in the DNS record of the server host, so set this if the server is on a subdomain of its domain. |
| `LINKKEYS_API_KEY` | none | The API key for commands over TCP. Required for most of them. |
| `LINKKEYS_BACKUP_KEY` | none | The key for `linkkeys restore`: 64 hexadecimal characters. The `--key` flag replaces it. |
| `LINKKEYS_DEVICE_TOKEN` | none | The token for `linkkeys device enroll`. See [Device enrollment](device-enrollment.md). |
| `LINKKEYS_DEVICE_PASSPHRASE` | none | The passphrase of the device key. |
| `LINKKEYS_DEVICE_DIR` | `linkkeys/devices` in `$XDG_CONFIG_HOME` or `~/.config` | The directory of the device files. The default is in `~/Library/Application Support` on macOS and in `%APPDATA%` on Windows. |

`linkkeys healthcheck` also uses `DOMAIN_NAME`. See `linkkeys healthcheck --help`.

### Variables with no effect

The Helm chart or older documents mention these variables, but the server does
not read them:

- `LOG_LEVEL`: use `RUST_LOG`.
- `ENABLE_API_KEY_AUTH`: API keys are always on.
