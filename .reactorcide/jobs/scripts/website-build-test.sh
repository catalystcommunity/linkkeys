#!/usr/bin/env bash
set -euo pipefail

echo "================================================"
echo "LinkKeys Website Build Test"
echo "================================================"

SCRIPTS_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "${REACTORCIDE_REPOROOT:-${REACTORCIDE_CODE_DIR:-/job/src}}/website"

# shellcheck source=buildkit.sh
. "$SCRIPTS_DIR/buildkit.sh"
buildkit_setup

echo "Building image (test only, no push)..."
buildctl build \
    --frontend dockerfile.v0 \
    --local context=. \
    --local dockerfile=. \
    --opt platform="$PLATFORMS" \
    --output "type=image,name=linkkeys-website-test:build"

echo ""
echo "================================================"
echo "Website build test passed!"
echo "================================================"
