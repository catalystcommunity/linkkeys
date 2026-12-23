#!/usr/bin/env bash
set -euo pipefail

echo "================================================"
echo "LinkKeys Demoappsite Build Test"
echo "================================================"

SCRIPTS_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "${REACTORCIDE_REPOROOT:-${REACTORCIDE_CODE_DIR:-/job/src}}"

# shellcheck source=buildkit.sh
. "$SCRIPTS_DIR/buildkit.sh"
buildkit_setup

echo "Building image (test only, no push)..."
buildctl build \
    --frontend dockerfile.v0 \
    --local context=. \
    --local dockerfile=./demoappsite \
    --opt platform="$PLATFORMS" \
    --output "type=image,name=linkkeys-demoappsite-test:build"

echo ""
echo "================================================"
echo "Demoappsite build test passed!"
echo "================================================"
