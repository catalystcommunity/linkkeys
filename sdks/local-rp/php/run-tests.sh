#!/usr/bin/env bash
# Runs this SDK's full test suite with plain PHP (no Composer or PHPUnit).
#
# Requirements: PHP >= 8.1 with ext-ffi, ext-sodium, ext-openssl and
# ext-hash, and OpenSSL >= 3.5 (libssl.so.3) on the system. See README.md,
# "Requirements" and "Testing".
#
# The official php:*-cli images do not include ext-ffi. When this script runs
# as root in such an image, it installs ext-ffi first (this needs network
# access to the Debian mirrors), for example:
#   cd sdks && sudo nerdctl run --rm --network host -v "$(pwd)":/repo -w /repo/local-rp/php php:8.4-cli ./run-tests.sh
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"

if ! command -v php >/dev/null 2>&1; then
  echo "PHP not found on PATH. Install PHP >= 8.1 with ext-ffi/ext-sodium/ext-openssl," >&2
  echo "or run these tests in a container, e.g.:" >&2
  echo "  cd sdks && sudo nerdctl run --rm --network host -v \"\$(pwd)\":/repo -w /repo/local-rp/php php:8.4-cli ./run-tests.sh" >&2
  exit 1
fi

if ! php -m | grep -qix ffi; then
  if [ "$(id -u)" = 0 ] && command -v docker-php-ext-install >/dev/null 2>&1; then
    echo "ext-ffi is missing: installing it in this container." >&2
    if ! { apt-get update -qq >/dev/null && apt-get install -y -qq --no-install-recommends libffi-dev >/dev/null \
        && docker-php-ext-install ffi >/dev/null; }; then
      echo "Could not install ext-ffi. The container needs network access (try --network host)." >&2
      exit 1
    fi
  else
    echo "ext-ffi is missing. This SDK needs it for ML-DSA-65, X-Wing and TLS 1.3 (see README.md)." >&2
    exit 1
  fi
fi

# ffi.enable=1 lets the test scripts use FFI in every SAPI; the SDK's
# OpenSsl class needs it outside the CLI.
PHP=(php -d ffi.enable=1)

fail=0
tests=(
  tests/PqTest.php
  tests/conformance/KeysTest.php
  tests/conformance/EnvelopesTest.php
  tests/conformance/CallbackBoxTest.php
  tests/conformance/ChannelBindingVectorsTest.php
  tests/conformance/DnsTest.php
  tests/conformance/TicketsTest.php
  tests/conformance/UrlParamsTest.php
  tests/conformance/ExpirationsTest.php
  tests/conformance/RevocationsTest.php
  tests/conformance/ClaimsTest.php
  tests/CborTest.php
  tests/IdentityTest.php
  tests/BeginTest.php
  tests/BrowserTest.php
  tests/FlowTest.php
  tests/ActAsTest.php
  tests/ChannelBindingTest.php
)

for t in "${tests[@]}"; do
  echo "--- ${t} ---"
  if ! "${PHP[@]}" "${t}"; then
    fail=1
  fi
done

if [ "${fail}" -ne 0 ]; then
  echo "FAILED: one or more test files reported failures." >&2
  exit 1
fi

echo "All PHP local-RP SDK tests passed."
