# LinkKeys Agent Guidelines

These are permanent workflow guidelines for working in this codebase. They apply regardless of what specific task is being done.

## Architecture Boundaries

- **`liblinkkeys`** is a pure library. No I/O, no database, no network. Protocol types, crypto, serialization, claims logic only. It must remain viable as a WASM target. Other languages and non-server consumers depend on this boundary.
- **`linkkeys`** is the server binary. CLI, database, network, HTTP, TCP all live here. It depends on `liblinkkeys`, never the reverse.
- **CSIL is the source of truth** for types and service interfaces. Generated code goes into `crates/liblinkkeys/src/generated/`. Hand-written code must not duplicate what CSIL defines.
- **Comparisons that ignore case**: usernames, `name@domain` addresses, unique claim values, and email addresses compare with `liblinkkeys::fold` (NFKC + Unicode case folding). The database stores the folded key in its own column (`users.username_key`, `claims.unique_key`); every writer sets it. Never compare these with SQL `lower()` (SQLite folds only ASCII) or with byte equality. Keep the typed value for display and signatures.
- **SQLite compatibility** must be maintained alongside PostgreSQL. Use diesel's multi-backend support or feature-flag-switched builds. Never use Postgres-only SQL in migrations without a SQLite equivalent path. Migrations live in per-backend directories (`migrations/postgres/`, `migrations/sqlite/`).

## Trust-Critical Code

- Code that loads trust anchors or decides trust lives in small, dedicated files that carry the trust-critical marker comment (exact text in `docs/trust-change-control.md` §3.1). Any PR that touches them, or `.reactorcide/`, or `crates/linkkeys/assets/tpm-trust/`, needs a maintainer accept on the coordinator required review `linkkeys-trust-anchors`. When you add the marker to a file, add the file to `.reactorcide/trust-review-paths.txt` in the same PR; CI fails otherwise. See `docs/trust-change-control.md`.
- Make bypasses need a marked file: verifiers return capability types with private constructors; records take those types, never a bare `bool`.
- Never add a local or env bypass to `.reactorcide/plugins/trust_guard.py`.

## Code Generation

- Run `csilgen generate --input csil/linkkeys.csil --target rust --output crates/liblinkkeys/src/generated/` to regenerate types and service traits from CSIL.
- Use the `tools.sh` commands to regenerate: `generate-core` (Rust types and the web UI client), `generate-local-rp-sdks`, and `generate-regular-rp-bindings`. They use the csilgen release in `CSILGEN_VERSION` in `tools.sh` and fail if no binary of that release is found. Change the pin and regenerate all three in the same change. Run `./tools.sh csil-check` to validate and lint the CSIL.
- Generated files are checked in but must be reproducible. Never hand-edit generated files — fix the generator or the CSIL instead. Generated code must also work as emitted (idiomatic, rustfmt-clean, compiles); if it doesn't, that's a csilgen defect to fix there, not something to paper over in this repo.
- If the generator lacks a capability we need, or emits something wrong, file a request in the csilgen repo's inbox — `~/repos/catalystcommunity/csilgen/docs/csilgen-requests/` (one markdown file per request, `Status:` line + the problem from our consumer perspective). That's where csilgen picks up work; do not create a `docs/csilgen-requests/` here.
- Database models (diesel `Queryable`/`Insertable` structs) are in the server crate and may reference generated types from liblinkkeys but are not themselves generated yet. When a diesel generator exists, switch to it.

## Testing

- **All tests must pass at all times.** A failing test is a blocking issue regardless of whether it relates to current work.
- **DataUtils pattern**: Tests run against a real database (Postgres or SQLite), inside a transaction that rolls back. No mocks for the database layer. Test helpers build data hierarchically from a map, filling in defaults for fields the test doesn't care about.
- **Transaction isolation**: Each test gets its own transaction. Tests never see each other's data. This is non-negotiable — it's what makes parallel test execution safe and prevents coupling.
- **Don't couple tests to models**: Tests specify only the fields they care about. When a model gains a new required column, only tests that exercise that column need updating. The DataUtils factory fills defaults for everything else.
- **Dual-database testing**: Tests should be runnable against both Postgres and SQLite. Use `TEST_DATABASE_BACKEND=sqlite` or `TEST_DATABASE_BACKEND=postgres` to switch. CI runs both.
- **One integration-test binary**: the `linkkeys` integration tests are modules of one test binary, `crates/linkkeys/tests/integration/`. Add a new test file there and list it in `main.rs`; do not add a file directly under `crates/linkkeys/tests/`, because each such file links the whole server again. Run them with `cargo nextest run` (or `./tools.sh test`), which gives each test its own process. Many tests set process-wide environment variables and caches, so `cargo test` refuses this binary. Example: `cargo nextest run -p linkkeys --test integration pq_migration_test`. On PostgreSQL each nextest slot uses its own database (`linkkeys_test_slot_<n>`), so two concurrent tests never wait on each other's uncommitted rows.

## Self-Review

- Before considering work complete, review the diff antagonistically. Look for: unnecessary complexity, missing error handling at system boundaries, security issues (OWASP top 10), coupling that violates architecture boundaries, tests that don't actually assert anything meaningful.
- Target: would you give this a 95% on a code review? If not, fix it.

## Commit Discipline

- Agents do not commit. The user commits separately.
- Keep changes focused. Don't fix unrelated things in the same logical change unless they're blocking.
- If tests are failing for unrelated reasons, fix them, but note it clearly so the user can commit separately if desired.

## csilgen Change Requests

When a change to csilgen is needed, drop a markdown file in **the csilgen repo's inbox** — `~/repos/catalystcommunity/csilgen/docs/csilgen-requests/` (NOT anywhere in this repo). That directory is csilgen's documented inbox for requests from consumer repos, so the request is visible to whoever picks it up there. Follow that inbox's README: one file per request, a `Status:` line, and describe the problem from our (consumer) perspective — what's wrong/missing and the observable outcome we need — without prescribing csilgen internals. Include the CSIL that triggers it and a way to verify the fix.

## Environment Variables

Standardized naming:
- `DATABASE_URL` — connection string (runtime + diesel CLI)
- `DATABASE_BACKEND` — `postgres` or `sqlite` (default: `postgres`)
- `TEST_DATABASE_URL` — test connection string
- `TEST_DATABASE_BACKEND` — test backend override
- `LOG_LEVEL`, `TCP_PORT`, `HTTPS_PORT` — server configuration

## Sync/Async Boundary

Generated CSIL traits are synchronous and infallible — they define pure business logic contracts. The server crate adds the fallible/async adapter layer:
- Rocket routes use `spawn_blocking` for diesel calls and return `Result<..., Status>`
- TCP handlers are already synchronous (thread-pool) so diesel calls are natural
- Errors are handled at the server boundary, not in the generated traits

## Error Handling

- Never log sensitive information (keys, claim values, session tokens, credentials).
- At system boundaries (user input, external APIs, network): validate and return helpful errors.
- Internal code: trust the type system and framework guarantees. Don't add defensive checks for impossible states.

## Dependencies

- Every dependency is a liability. Justify each one.
- Prefer standard library where reasonable.
- Security-critical dependencies (crypto, TLS) must be well-maintained and audited crates.
- Exception for post-quantum crypto (`docs/post-quantum-migration.md` §2.3): no pure-Rust ML-DSA or X-Wing crate has an independent audit yet. `liblinkkeys` uses RustCrypto `ml-dsa` and `x-wing` with these mitigations, which must stay:
  - Pin exact versions (`=x.y.z`) in `crates/liblinkkeys/Cargo.toml`.
  - Keep the NIST ACVP and X-Wing vectors (`crates/liblinkkeys/tests/pq_known_answers.rs`) and the cross-check against `fips204` (dev-dependency) passing.
  - Sign in hedged mode in production. Deterministic signing is only for the vector generators (feature `deterministic-signatures`).
  - When an audited crate becomes available, prefer it.
