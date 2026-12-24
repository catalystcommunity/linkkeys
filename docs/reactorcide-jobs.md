# Reactorcide CI

LinkKeys uses native Reactorcide workflows. Reactorcide discovers the
workflow files, selects them by event and path, and runs the job graph. No
lifecycle plugin is necessary.

- Workflow definitions live in `.reactorcide/workflows/`. Each workflow has a
  stable `id` (its security identity), an `on:` trigger block, an optional
  top-level `paths:` filter, and a `jobs:` map.
- Job bodies live in `.reactorcide/jobs/`. A workflow node references one
  with `job_file:`. The node map key is the job name. Secret grants match
  this name.
- Job scripts live in `.reactorcide/jobs/scripts/`.
- Reactorcide prepares the source checkout at `REACTORCIDE_CODE_DIR`
  (default `/job/src`). Jobs do not clone the application source themselves.
- `run_as` declares the deployed worker user. `run_local` only controls local
  execution behavior.

## Workflows

| Workflow file | id | Events | Path filter | Nodes |
| --- | --- | --- | --- | --- |
| `pr.yaml` | `linkkeys-pr` | PR opened/updated | none | conventional-commits → deny, test, test-regular-rp-go, web-ui; trust-guard (independent) |
| `pr-server-image.yaml` | `linkkeys-pr-server-image` | PR opened/updated | `crates/**`, `Cargo.toml`, `Cargo.lock`, `Dockerfile` | server-build-test |
| `pr-demoappsite.yaml` | `linkkeys-pr-demoappsite` | PR opened/updated | `demoappsite/**` | demoappsite-build-test |
| `pr-website.yaml` | `linkkeys-pr-website` | PR opened/updated | `website/**` | website-build-test |
| `release.yaml` | `linkkeys-release` | PR merged | none | release |
| `deploy-server.yaml` | `linkkeys-deploy-server` | push to main | `version/VERSION.txt` | server-build-and-deploy → rp-deploy |
| `arm64.yaml` | `linkkeys-arm64` | push to main | `version/VERSION.txt` | smoke-arm64 |
| `deploy-demoappsite.yaml` | `linkkeys-deploy-demoappsite` | push to main | `demoappsite/version/VERSION.txt` | demoappsite-build-and-deploy |
| `deploy-website.yaml` | `linkkeys-deploy-website` | push to main | `website/content/extra_files/VERSION.txt` | website-build-and-deploy |

All node names carry the `linkkeys-` prefix (for example
`linkkeys-server-build-and-deploy`). These names match the coordinator's
secret grants. Do not rename a node without moving its grant.

## One build for each purpose

- `linkkeys-test` builds the tests one time (`--all-features`), then runs them
  on SQLite and then on PostgreSQL, then runs the doc tests and checks the
  conformance vectors. The worker disks are slow, so the job keeps its
  writes in memory or turns them off:
  - The cargo target directory and the PostgreSQL data directory are in
    memory (`resources.memory_scratch`).
  - PostgreSQL runs with `fsync`, `full_page_writes` and
    `synchronous_commit` off. The cluster is temporary. These settings change
    only what survives a crash, not what a test sees.
  - The build uses `CARGO_PROFILE_DEV_DEBUG=line-tables-only` and
    `CARGO_INCREMENTAL=0` (2.2 GB of output, not 8.3 GB).
  - dpkg does not call fsync (`--force-unsafe-io`), and the PostgreSQL
    package does not make its default cluster.
- The PostgreSQL server installs while the tests build. The vector
  generators build in one cargo step that reuses the test build.
- The crypto crates are optimized in dev and test builds
  (`[profile.dev.package.*]` in `Cargo.toml`). Unoptimized Argon2id and
  ML-DSA used about 90% of the CPU time of the suite.
- On PostgreSQL each nextest slot has its own database
  (`linkkeys_test_slot_<n>`, see `postgres_slot_url` in
  `crates/linkkeys/tests/integration/common/mod.rs`). In one shared database,
  tests waited for each other on the same unique keys.
- The `linkkeys` integration tests are one test binary
  (`crates/linkkeys/tests/integration/`). Run them with `cargo nextest run`:
  each test must have its own process. See
  `crates/linkkeys/tests/integration/main.rs`.
- `linkkeys-deny` only runs `cargo deny`. `linkkeys-server-build-test` checks
  the release build.
- The image jobs build for `linux/amd64` and `linux/arm64` and push one index
  for each tag. The compilers cross-compile on amd64. BuildKit runs only the
  `RUN` steps of the runtime stage under emulation. After a push, the job fails
  when the tag does not have both platforms (`verify_platforms` in
  `.reactorcide/jobs/scripts/buildkit.sh`).
- The cargo registry and the target directory are BuildKit cache mounts, so a
  later image build compiles only what changed.
- The release binaries (`linkkeys-<version>-linux-amd64.tar.gz` and
  `-linux-arm64.tar.gz`) come from the same build as the server image (the
  Dockerfile `artifacts` stage). `linkkeys-server-build-and-deploy` uploads
  them to the GitHub release that `linkkeys-release` creates. The
  `linkkeys-release` job does not compile.
- `linkkeys-smoke-arm64` runs on the arm64 node. It downloads the released
  arm64 binary and makes a domain on SQLite. No other job waits for it: the
  cluster has one arm64 node.

`linkkeys-server-deploy.yaml` is a job body with no workflow. Use it with an
overlay for a manual deploy of another instance.

## Trust-change guard

`linkkeys-trust-guard` finds pull requests that are trust-critical: a change
under `.reactorcide/` or `crates/linkkeys/assets/tpm-trust/`, a change to a
file that carries the trust-critical marker, or a tripwire line (embedded
certificates, `include_bytes!`, and others) anywhere. It never reads git author
fields.

The guard does not authorize. The coordinator required review
`linkkeys-trust-anchors` blocks the merge until a maintainer comments
`/reactorcide accept linkkeys-trust-anchors`. The guard fails a trust-critical
PR that the review would not cover, and a PR whose review list
(`.reactorcide/trust-review-paths.txt`) misses a marked file. The rules,
threats, and GitHub and coordinator settings are in
[trust-change-control.md](trust-change-control.md) §4 and §6. The code is
`.reactorcide/plugins/trust_guard.py`.

In `run-local`, the guard gives the same result as in CI. A local pass does
not replace the accept: only the coordinator posts `Reactorcide Reviews`.

After a change to `trust_guard.py`, run its adversarial tests:
`python3 -I .reactorcide/plugins/trust_guard_test.py`.

## Local Runs

`reactorcide run-local` executes the same workflow files the coordinator
evaluates. The current repository is the default source and trusted CI
directory. Run these before you open a PR:

```bash
reactorcide run-local --event pull_request_updated .reactorcide/workflows/pr.yaml
```

Use `--event` and `--changed-file` to test event and path selection:

```bash
reactorcide run-local --event push \
  --changed-file version/VERSION.txt \
  --dry-run \
  .reactorcide/workflows/deploy-server.yaml
```

Use `--dry-run` to see the resolved node specs without execution. Use
`--max-parallel` to limit concurrent nodes.

If the evaluator container rejects an option (for example
`No such option: --workflow-file`), the default evaluator image is stale.
Pass the newest public image:

```bash
reactorcide run-local \
  --eval-image containers.catalystsquad.com/public/reactorcide/runnerbase:latest \
  --event pull_request_updated \
  .reactorcide/workflows/pr.yaml
```

The build and test jobs run as the Reactorcide runner user so CI can wrap
them with `runnerlib run`. They install OS packages at runtime and set a
`CARGO_TARGET_DIR` outside the working tree, so local runs do not leave
root-owned files there. `linkkeys-test` also needs the runner user because
`initdb` refuses to run as root.

## Side-Effect Gates

Local runs are real CI. A job that pushes to a remote system has an
environment gate for the side effect, not a blanket local disable:

- `linkkeys-release`: set `SKIP_GITHUB=true` for a local run. The gate skips
  the remote reset, the version-bump push, and the GitHub release create.
  The version-bump file edits still run.
- `linkkeys-server-build-and-deploy`: `SKIP_GITHUB=true` skips the upload of
  the release binaries. The image push still runs.

Jobs that read secrets need the local Reactorcide secret store:

```bash
REACTORCIDE_SECRETS_PASSWORD="$(cat ~/.reactorcide-pass)" \
  reactorcide run-local --event push \
  --changed-file version/VERSION.txt \
  .reactorcide/workflows/deploy-server.yaml
```

Deploy workflows executed locally without `--dry-run` deploy for real. For a
local dev-domain redeploy, prefer the operator script:

```bash
~/linkkeys-redeploy.sh --build squizzlezig
```

## Remote-Only Behavior

`linkkeys-conventional-commits` prefers PR diff metadata from Reactorcide.
A local run falls back to `origin/main..HEAD`.

The live IDPs (todandlorna, catalystsquad) are deliberately not deployed by
any workflow. Only the demo RP (`linkkeys-rp-deploy`) rolls automatically,
in lockstep with the demoappsite it backs.
