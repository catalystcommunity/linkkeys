"""Runnerlib lifecycle jobs for the LinkKeys CI workflows.

Job bodies live here as Python rather than as a shell block in a job YAML.
A shell block is re-quoted on its way to the runner's shell, which is how the
Go SDK job once died with

    sh: 43: Syntax error: Unterminated quoted string

*after* its tests had already passed and printed their success line -- so the
reported exit code was the shell's, not the suite's. Commands here run through
`subprocess.run` on an argument list, with no shell involved, so that class of
failure cannot happen.

Wiring: a job YAML sets `REACTORCIDE_CI_JOB` in its `environment:` block, and
that name selects a function from `CI_JOBS` at the bottom of this file.
Runnerlib discovers this file because it is named `plugin_*.py` and lives in
`.reactorcide/plugins/`, and it prefers the TRUSTED CI checkout over the
application source, so a pull request cannot introduce a plugin of its own.
"""

from __future__ import annotations

import hashlib
import os
import platform
import re
import shlex
import shutil
import subprocess
import tarfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Callable, Dict, List, Optional

from src.logging import log_stdout
from src.plugins import Plugin, PluginContext, PluginPhase


CONVENTIONAL_COMMIT_PATTERN = re.compile(
    r"^(feat|fix|docs|style|refactor|perf|test|build|ci|chore|revert)"
    r"(\(.+\))?!?: .+"
)

APT_PACKAGES_BASE = ["pkg-config", "build-essential"]
APT_PACKAGES_DB = ["libpq-dev", "libsqlite3-dev"]
NEXTEST_VERSION = "0.9.154"
NEXTEST_ARCHIVE_SHA256 = {
    "aarch64": "991bd6d0abb41769429936b95e3ae3f925e61a6098cc205d73aca3b1bffabe80",
    "x86_64": "4168dffaa1d41dd9490c7027e4f59fe654d0a139cebcc96bf418d42c7c4b0e31",
}
# The PostgreSQL data directory of the test job. test.yaml puts it in memory
# (memory_scratch).
PG_SCRATCH_DIR = Path("/scratch/pg")
# The generators of the checked-in conformance vectors (liblinkkeys examples).
CONFORMANCE_VECTOR_GENERATORS = (
    "generate_application_key_vectors",
    "generate_application_session_vectors",
    "generate_device_vectors",
    "generate_act_as_vectors",
    "generate_conformance_vectors",
)
# Vitest 5 requires Node 22.12 or newer. Use the current Node 24 LTS release.
NODE_VERSION = "24.21.0"
NODE_ARCHIVE_SHA256 = {
    "arm64": "6ad1325edbdb5649c379b75a237147a666c95d4f9ae8d340fef2d1575d289ad2",
    "x64": "fd8e59d5a511510f6a298afb548f18c7d2b1be404d8b4a27d94fbe49f56cb2d6",
}


def _run(
    command: List[str],
    *,
    cwd: Path,
    env: Optional[Dict[str, str]] = None,
    capture_output: bool = False,
) -> subprocess.CompletedProcess:
    """Run one command with no shell. A non-zero exit raises."""
    log_stdout(f"Running: {shlex.join(command)}")
    return subprocess.run(
        command,
        cwd=cwd,
        check=True,
        text=True,
        capture_output=capture_output,
        env=env,
    )


def _apt_install(packages: List[str], *, cwd: Path, update: bool = True) -> None:
    """Install build dependencies the runner image does not carry."""
    log_stdout("=== Installing system dependencies ===")
    if update:
        _run(["sudo", "apt-get", "update"], cwd=cwd)
    _run(
        [
            "sudo", "apt-get", "install", "-y", "--no-install-recommends",
            # dpkg calls fsync for each file it unpacks. The job container is
            # temporary, and the worker disks are slow.
            "-o", "Dpkg::Options::=--force-unsafe-io",
            *packages,
        ],
        cwd=cwd,
    )


def _apt_install_postgres_server(*, cwd: Path) -> None:
    """Install the PostgreSQL server without its default cluster.

    The package makes and starts a `main` cluster on disk. The test job makes
    its own cluster in memory (`_start_postgres`), so turn that off first.
    """
    drop_in = Path("/tmp/linkkeys-no-main-cluster.conf")
    drop_in.write_text("create_main_cluster = false\n", encoding="utf-8")
    _run(
        ["sudo", "install", "-D", "-m", "0644", str(drop_in),
         "/etc/postgresql-common/createcluster.d/linkkeys-no-main-cluster.conf"],
        cwd=cwd,
    )
    # The package lists are current: `test` updated them before the build.
    _apt_install(["postgresql", "postgresql-client"], cwd=cwd, update=False)


def _node_environment(code_dir: Path) -> Dict[str, str]:
    """Install the pinned Node release and return its environment."""
    machine = platform.machine()
    architecture = {"aarch64": "arm64", "x86_64": "x64"}.get(machine)
    if architecture is None:
        raise RuntimeError(f"Node does not support the CI architecture: {machine}")

    release = f"node-v{NODE_VERSION}-linux-{architecture}"
    archive = Path("/tmp") / f"{release}.tar.xz"
    install_dir = Path("/tmp") / release
    url = f"https://nodejs.org/dist/v{NODE_VERSION}/{archive.name}"

    log_stdout(f"=== Installing Node {NODE_VERSION} ===")
    with urllib.request.urlopen(url, timeout=60) as response, archive.open("wb") as output:
        shutil.copyfileobj(response, output)

    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    expected = NODE_ARCHIVE_SHA256[architecture]
    if digest != expected:
        raise RuntimeError(f"Node archive checksum mismatch for {archive.name}")

    if install_dir.exists():
        shutil.rmtree(install_dir)
    with tarfile.open(archive) as bundle:
        bundle.extractall(Path("/tmp"), filter="data")
    archive.unlink()

    environment = os.environ.copy()
    environment["PATH"] = f"{install_dir / 'bin'}:{environment.get('PATH', '')}"
    _run(["node", "--version"], cwd=code_dir, env=environment)
    _run(["npm", "--version"], cwd=code_dir, env=environment)
    return environment


def _cargo_environment() -> Dict[str, str]:
    """Return an environment with cargo on PATH and a writable target dir.

    The runner image ships a Rust toolchain under /usr/local/cargo. Putting
    both that and the user-local toolchain on PATH replaces the shell version's
    `. $HOME/.cargo/env`, which has no Python equivalent.
    """
    environment = os.environ.copy()
    home = Path(environment.get("HOME", "/home/runner"))
    environment["HOME"] = str(home)
    path_entries = [
        "/usr/local/cargo/bin",
        str(home / ".cargo" / "bin"),
        environment.get("PATH", ""),
    ]
    environment["PATH"] = ":".join(p for p in path_entries if p)
    # A shared target directory inside the pod. Each job is its own ephemeral
    # pod, so this is never shared BETWEEN jobs -- it only keeps the build out
    # of the source tree.
    environment.setdefault("CARGO_TARGET_DIR", "/tmp/linkkeys-target")
    return environment


def _postgres_environment(base: Dict[str, str]) -> Dict[str, str]:
    """Add the versioned PostgreSQL bin directory to PATH."""
    environment = dict(base)
    candidates = sorted(Path("/usr/lib/postgresql").glob("*/bin"))
    if not candidates:
        raise RuntimeError("No PostgreSQL bin directory under /usr/lib/postgresql")
    environment["PATH"] = f"{candidates[-1]}:{environment.get('PATH', '')}"
    return environment


def _git_diff_is_clean(paths: List[str], *, cwd: Path, what: str) -> None:
    """Fail when a checked-in generated artifact no longer matches its source."""
    result = subprocess.run(
        ["git", "diff", "--stat", "--", *paths],
        cwd=cwd,
        check=True,
        text=True,
        capture_output=True,
    )
    if result.stdout.strip():
        raise RuntimeError(
            f"{what} is out of date. Regenerate it and commit the result:\n"
            f"{result.stdout}"
        )


# ---------------------------------------------------------------------------
# Jobs
# ---------------------------------------------------------------------------


def _pr_diff_base(code_dir: Path) -> str:
    """Return the ref that `<base>..HEAD` should use for this pull request."""
    base_url = os.environ.get("REACTORCIDE_BASE_URL", "")
    head_url = os.environ.get(
        "REACTORCIDE_HEAD_URL", os.environ.get("REACTORCIDE_SOURCE_URL", "")
    )
    base_ref = os.environ.get(
        "REACTORCIDE_BASE_REF", os.environ.get("REACTORCIDE_PR_BASE_REF", "main")
    )

    # For a fork pull request the prepared checkout is the PR head. Add the
    # trusted upstream as a second remote so base..HEAD ranges resolve, without
    # executing any CI definition from the fork.
    remote = "origin"
    if base_url and base_url != head_url:
        subprocess.run(
            ["git", "remote", "add", "upstream", base_url],
            cwd=code_dir,
            check=False,
            capture_output=True,
        )
        _run(["git", "fetch", "upstream", base_ref], cwd=code_dir)
        remote = "upstream"

    return os.environ.get("REACTORCIDE_DIFF_BASE") or f"{remote}/{base_ref}"


def conventional_commits(code_dir: Path) -> None:
    """Validate every commit message on the pull request."""
    diff_base = _pr_diff_base(code_dir)

    log_stdout("=== Validating Conventional Commits ===")
    result = _run(
        ["git", "log", f"{diff_base}..HEAD", "--pretty=format:%H %s"],
        cwd=code_dir,
        capture_output=True,
    )

    failures = []
    for line in result.stdout.splitlines():
        if not line.strip():
            continue
        commit_hash, _, message = line.partition(" ")
        if CONVENTIONAL_COMMIT_PATTERN.match(message):
            log_stdout(f"OK: {message}")
        else:
            log_stdout(f"FAIL: {message} ({commit_hash})")
            failures.append(f"{commit_hash} {message}")

    if failures:
        raise RuntimeError(
            "Commit messages must match: type(scope)?: description\n"
            "Valid types: feat, fix, docs, style, refactor, perf, test, build, "
            "ci, chore, revert\n"
            "Offending commits:\n  " + "\n  ".join(failures)
        )

    log_stdout("All commits follow conventional commit format.")


def trust_guard(code_dir: Path) -> None:
    """Fail a trust-critical PR that the required review would not cover.

    The logic is in trust_guard.py next to this file. It is loaded by path
    from this (trusted) checkout, never from the pull request source, and it
    reads the review list from this checkout too.
    """
    import importlib.util

    module_path = Path(__file__).resolve().with_name("trust_guard.py")
    spec = importlib.util.spec_from_file_location("linkkeys_trust_guard", module_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"cannot load {module_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    log_stdout("=== Trust-change guard ===")
    module.run(code_dir, _pr_diff_base(code_dir), dict(os.environ), log_stdout)


def web_ui(code_dir: Path) -> None:
    """Build the embedded web UI and prove the committed assets match it.

    Split out of the SQLite job so it runs in parallel with the Rust work
    instead of adding minutes to the longest job on the critical path.
    """
    ui_dir = code_dir / "web-ui"
    if not ui_dir.is_dir():
        raise RuntimeError(f"web-ui directory not found: {ui_dir}")

    environment = _node_environment(code_dir)

    log_stdout("=== Building the embedded web UI ===")
    _run(["npm", "ci", "--no-audit", "--no-fund"], cwd=ui_dir, env=environment)
    _run(["npm", "run", "build"], cwd=ui_dir, env=environment)

    log_stdout("=== npm audit ===")
    _run(["npm", "audit", "--omit=optional"], cwd=ui_dir, env=environment)

    # crates/linkkeys/assets/ui is checked in and embedded in the binary. If a
    # build changes it, the commit is missing the rebuilt asset.
    _git_diff_is_clean(
        ["crates/linkkeys/assets/ui"],
        cwd=code_dir,
        what="The embedded web UI in crates/linkkeys/assets/ui",
    )


def deny(code_dir: Path) -> None:
    """Audit the dependencies with cargo-deny.

    No compile: the server image build (linkkeys-server-build-test) checks the
    release build, and linkkeys-test builds and runs every test.
    """
    environment = _cargo_environment()
    log_stdout("=== cargo deny ===")
    if subprocess.run(
        ["cargo", "deny", "--version"], cwd=code_dir, env=environment, capture_output=True
    ).returncode != 0:
        _run(["cargo", "install", "cargo-deny", "--locked"], cwd=code_dir, env=environment)
    _run(["cargo", "deny", "check"], cwd=code_dir, env=environment)


def _install_nextest(environment: Dict[str, str], *, cwd: Path) -> None:
    """Install the pinned cargo-nextest release into ~/.cargo/bin.

    The linkkeys integration tests are one test binary, and each test must
    have its own process (crates/linkkeys/tests/integration/main.rs).
    """
    machine = platform.machine()
    expected = NEXTEST_ARCHIVE_SHA256.get(machine)
    if expected is None:
        raise RuntimeError(f"cargo-nextest has no pinned archive for: {machine}")
    name = f"cargo-nextest-{NEXTEST_VERSION}-{machine}-unknown-linux-gnu.tar.gz"
    url = (
        "https://github.com/nextest-rs/nextest/releases/download/"
        f"cargo-nextest-{NEXTEST_VERSION}/{name}"
    )
    archive = Path("/tmp") / name
    log_stdout(f"=== Installing cargo-nextest {NEXTEST_VERSION} ===")
    with urllib.request.urlopen(url, timeout=60) as response, archive.open("wb") as output:
        shutil.copyfileobj(response, output)
    if hashlib.sha256(archive.read_bytes()).hexdigest() != expected:
        raise RuntimeError(f"cargo-nextest archive checksum mismatch for {name}")
    bin_dir = Path(environment["HOME"]) / ".cargo" / "bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    with tarfile.open(archive) as bundle:
        member = bundle.getmember("cargo-nextest")
        if not member.isfile():
            raise RuntimeError("cargo-nextest archive has no cargo-nextest file")
        source = bundle.extractfile(member)
        target = bin_dir / "cargo-nextest"
        with target.open("wb") as output:
            shutil.copyfileobj(source, output)
    target.chmod(0o755)
    archive.unlink()
    _run(["cargo", "nextest", "--version"], cwd=cwd, env=environment)


def _start_postgres(environment: Dict[str, str], *, cwd: Path) -> None:
    """Start a job-local PostgreSQL cluster with the test database.

    The data directory is in memory (PG_SCRATCH_DIR). The cluster lives only
    for this job, so it does not need crash safety: fsync, full page writes
    and the commit flush are off. These settings change only what survives a
    crash of the server or the node. Visibility, locks and constraints are
    the same, so the tests see the same database behavior.

    The tests make one database for each nextest slot from this one (see
    crates/linkkeys/tests/integration/common/mod.rs).
    """
    log_stdout("=== Starting PostgreSQL ===")
    pgdata = PG_SCRATCH_DIR / "data"
    _run(
        ["initdb", "-D", str(pgdata), "--auth=trust", "--username=runner"],
        cwd=cwd,
        env=environment,
    )
    server_options = [
        "-k", "/tmp", "-h", "127.0.0.1", "-p", "5432",
        "-c", "fsync=off",
        "-c", "synchronous_commit=off",
        "-c", "full_page_writes=off",
        # Keep the WAL small: the data directory counts against the memory
        # scratch size.
        "-c", "max_wal_size=256MB",
        "-c", "shared_buffers=512MB",
    ]
    _run(
        ["pg_ctl", "-D", str(pgdata), "-l", str(PG_SCRATCH_DIR / "postgres.log"),
         "-o", shlex.join(server_options), "-w", "start"],
        cwd=cwd,
        env=environment,
    )
    _run(
        ["createdb", "-h", "/tmp", "-U", "runner", "linkkeys_test"],
        cwd=cwd,
        env=environment,
    )


def test(code_dir: Path) -> None:
    """Build the tests one time, then run them on SQLite and on PostgreSQL.

    One feature set (`--all-features`) for both backends, so one compile
    serves both runs. Then check the doc tests and the conformance vectors.
    """
    _apt_install(APT_PACKAGES_BASE + APT_PACKAGES_DB, cwd=code_dir)
    # Each file directly under tests/ is its own test binary, and each one
    # links the whole server again. Keep them in the one integration binary.
    stray = sorted(p.name for p in (code_dir / "crates" / "linkkeys" / "tests").glob("*.rs"))
    if stray:
        raise RuntimeError(
            "Put linkkeys integration tests in crates/linkkeys/tests/integration/ "
            f"and list them in its main.rs, not directly under tests/: {', '.join(stray)}"
        )

    environment = _cargo_environment()
    _install_nextest(environment, cwd=code_dir)
    nextest = ["cargo", "nextest", "run", "--workspace", "--all-features", "--profile", "ci"]

    # The build needs only the client libraries. Install the PostgreSQL
    # server while it runs.
    log_stdout("=== Building tests ===")
    build_command = [*nextest, "--no-run"]
    log_stdout(f"Running: {shlex.join(build_command)}")
    build = subprocess.Popen(build_command, cwd=code_dir, env=environment, text=True)
    try:
        _apt_install_postgres_server(cwd=code_dir)
    except BaseException:
        build.kill()
        build.wait()
        raise
    if build.wait() != 0:
        raise subprocess.CalledProcessError(build.returncode, build_command)
    # The PostgreSQL binaries exist only now.
    environment = _postgres_environment(environment)
    _run(["du", "-sh", environment["CARGO_TARGET_DIR"]], cwd=code_dir, env=environment)

    log_stdout("=== Running tests (SQLite backend) ===")
    _run(nextest, cwd=code_dir, env={**environment, "TEST_DATABASE_BACKEND": "sqlite"})

    _start_postgres(environment, cwd=code_dir)
    log_stdout("=== Running tests (PostgreSQL backend) ===")
    _run(
        nextest,
        cwd=code_dir,
        env={
            **environment,
            "TEST_DATABASE_BACKEND": "postgres",
            "TEST_DATABASE_URL": "postgres://runner@127.0.0.1/linkkeys_test",
        },
    )

    log_stdout("=== Running doc tests ===")
    _run(
        ["cargo", "test", "--workspace", "--all-features", "--doc"],
        cwd=code_dir,
        env=environment,
    )

    # The conformance vectors are checked in and other-language SDKs are
    # validated against them, so they must stay reproducible from the
    # generators. They are deterministic by construction (fixed seeds, fixed
    # timestamps, injected randomness), so regenerating must be a no-op.
    # ML-DSA signs in hedged mode unless `deterministic-signatures` is on, and
    # the generators refuse to run without it. `--all-features` turns it on.
    log_stdout("=== Checking conformance vectors are reproducible ===")
    # One cargo build for all generators, with the same feature set as the
    # tests, so that it reuses the dependencies of the test build. Then run
    # the binaries. One `cargo run` for each generator linked each one in its
    # own step.
    _run(
        [
            "cargo", "build", "--workspace", "--all-features",
            *[f"--example={name}" for name in CONFORMANCE_VECTOR_GENERATORS],
        ],
        cwd=code_dir,
        env=environment,
    )
    examples = Path(environment["CARGO_TARGET_DIR"]) / "debug" / "examples"
    for name in CONFORMANCE_VECTOR_GENERATORS:
        _run([str(examples / name)], cwd=code_dir, env=environment)
    _git_diff_is_clean(
        ["sdks/regular-rp/conformance", "sdks/local-rp/conformance"],
        cwd=code_dir,
        what="The conformance vectors",
    )


def _go_environment() -> Dict[str, str]:
    """Return Go cache paths the configured job user can write.

    These jobs run under a CI profile with `may_run_as_root: false`, but the
    runner image ships `GOPATH=/go`, which the runner user cannot create:

        go: could not create module cache: mkdir /go/pkg: permission denied
    """
    environment = os.environ.copy()
    home = Path(environment.get("HOME", "/home/runner"))
    gopath = home / ".cache" / "go"
    environment["GOPATH"] = str(gopath)
    environment["GOMODCACHE"] = str(gopath / "pkg" / "mod")
    environment["GOCACHE"] = str(home / ".cache" / "go-build")
    for path in (environment["GOMODCACHE"], environment["GOCACHE"]):
        Path(path).mkdir(parents=True, exist_ok=True)
    return environment


def test_regular_rp_go(code_dir: Path) -> None:
    """Test the regular-RP Go SDK against the application-key vectors.

    The suite replays the cross-language conformance vectors in
    `sdks/regular-rp/conformance/`. That replay is the only thing proving the
    Go implementation still agrees with the Rust reference in
    `crates/liblinkkeys/src/application_keys.rs`; a drift there is a silent
    verification difference between two implementations of one protocol.
    """
    sdk_dir = code_dir / "sdks" / "regular-rp" / "go"
    if not sdk_dir.is_dir():
        raise RuntimeError(f"Go SDK directory not found: {sdk_dir}")

    environment = _go_environment()
    _run(["go", "version"], cwd=sdk_dir, env=environment)

    log_stdout("=== gofmt ===")
    formatted = _run(
        ["gofmt", "-l", "."], cwd=sdk_dir, env=environment, capture_output=True
    )
    unformatted = formatted.stdout.strip()
    if unformatted:
        raise RuntimeError(f"gofmt found unformatted files:\n{unformatted}")

    log_stdout("=== go vet ===")
    _run(["go", "vet", "./..."], cwd=sdk_dir, env=environment)

    log_stdout("=== go test (race) ===")
    _run(["go", "test", "./...", "-race"], cwd=sdk_dir, env=environment)


def smoke_arm64(code_dir: Path) -> None:
    """Run the released linux/arm64 binary on an arm64 node.

    The release binaries are cross-compiled on amd64, so no test runs them on
    arm64 before this. Wait for the asset of this version on the GitHub
    release, then make a domain on SQLite: that runs the migrations and makes
    ML-DSA-65 and X-Wing keys.
    """
    if platform.machine() != "aarch64":
        raise RuntimeError(f"smoke-arm64 must run on arm64, not {platform.machine()}")
    version = (code_dir / "version" / "VERSION.txt").read_text().strip()
    if not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version):
        raise RuntimeError("Unexpected version in version/VERSION.txt")
    name = f"linkkeys-{version}-linux-arm64.tar.gz"
    url = f"https://github.com/catalystcommunity/linkkeys/releases/download/v{version}/{name}"

    _apt_install(["libpq5", "libsqlite3-0"], cwd=code_dir)

    log_stdout(f"=== Waiting for {name} ===")
    archive = Path("/tmp") / name
    deadline = time.monotonic() + 50 * 60
    while True:
        try:
            with urllib.request.urlopen(url, timeout=60) as response, archive.open("wb") as output:
                shutil.copyfileobj(response, output)
            break
        except urllib.error.HTTPError as error:
            if error.code != 404 or time.monotonic() > deadline:
                raise
            time.sleep(30)

    work = Path("/tmp/smoke-arm64")
    if work.exists():
        shutil.rmtree(work)
    work.mkdir()
    with tarfile.open(archive) as bundle:
        bundle.extractall(work, filter="data")
    binary = work / "linkkeys"

    environment = os.environ.copy()
    environment.update(
        {
            "DATABASE_BACKEND": "sqlite",
            "DATABASE_URL": str(work / "linkkeys.db"),
            "DOMAIN_NAME": "smoke-arm64.example",
            # A throwaway domain in a throwaway file: not a secret.
            "DOMAIN_KEY_PASSPHRASE": "smoke-arm64-throwaway-passphrase",
        }
    )
    log_stdout("=== Running the arm64 binary ===")
    _run([str(binary), "domain", "init"], cwd=work, env=environment)
    _run([str(binary), "domain", "pq-status"], cwd=work, env=environment)


CI_JOBS: Dict[str, Callable[[Path], None]] = {
    "conventional-commits": conventional_commits,
    "trust-guard": trust_guard,
    "web-ui": web_ui,
    "deny": deny,
    "test": test,
    "test-regular-rp-go": test_regular_rp_go,
    "smoke-arm64": smoke_arm64,
}


class LinkKeysCIJobsPlugin(Plugin):
    """Run one selected LinkKeys CI job after source preparation."""

    def __init__(self):
        super().__init__(name="linkkeys_ci_jobs", priority=50)

    def supported_phases(self):
        return [PluginPhase.POST_SOURCE_PREP]

    def execute(self, context: PluginContext) -> None:
        if context.phase != PluginPhase.POST_SOURCE_PREP:
            return

        job_name = os.environ.get("REACTORCIDE_CI_JOB", "").strip()
        if not job_name:
            return

        job = CI_JOBS.get(job_name)
        if job is None:
            names = ", ".join(sorted(CI_JOBS))
            raise RuntimeError(
                f"Unknown REACTORCIDE_CI_JOB '{job_name}'. Valid jobs: {names}"
            )

        code_dir = Path(context.config.code_dir)
        if not code_dir.is_dir():
            raise RuntimeError(f"Code directory does not exist: {code_dir}")

        log_stdout(f"Starting runnerlib lifecycle job: {job_name}")
        job(code_dir)
        log_stdout(f"Completed runnerlib lifecycle job: {job_name}")
