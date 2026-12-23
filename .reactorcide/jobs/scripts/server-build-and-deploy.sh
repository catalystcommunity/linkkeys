#!/usr/bin/env bash
set -euo pipefail

echo "================================================"
echo "LinkKeys Server Build and Deploy"
echo "================================================"

SCRIPTS_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "${REACTORCIDE_REPOROOT:-${REACTORCIDE_CODE_DIR:-/job/src}}"

VERSION="$(cat version/VERSION.txt)"
TAG="v${VERSION}"
echo "Building version: ${VERSION}"

# shellcheck source=buildkit.sh
. "$SCRIPTS_DIR/buildkit.sh"
# shellcheck source=release-git.sh
. "$SCRIPTS_DIR/release-git.sh"

buildkit_setup
registry_auth "$REGISTRY_INTERNAL" "$REGISTRY_EXTERNAL"

INTERNAL_IMAGE="${REGISTRY_INTERNAL}/${REGISTRY_INTERNAL_PATH}"
EXTERNAL_IMAGE="${REGISTRY_EXTERNAL}/${REGISTRY_EXTERNAL_PATH}"
NAMES="$(image_names "${VERSION} latest" "$INTERNAL_IMAGE" "$EXTERNAL_IMAGE")"

echo ""
echo "================================================"
echo "Building and pushing ${PLATFORMS}"
echo "================================================"
buildctl build \
    --frontend dockerfile.v0 \
    --local context=. \
    --local dockerfile=. \
    --opt platform="$PLATFORMS" \
    --output "type=image,\"name=${NAMES}\",push=true"

verify_platforms "$REGISTRY_INTERNAL" "$REGISTRY_INTERNAL_PATH" "$VERSION"
if [[ "$INTERNAL_IMAGE" != "$EXTERNAL_IMAGE" ]]; then
    verify_platforms "$REGISTRY_EXTERNAL" "$REGISTRY_EXTERNAL_PATH" "$VERSION"
fi

echo ""
echo "================================================"
echo "Release binaries"
echo "================================================"
# The same build, to the `artifacts` stage: BuildKit uses the layers of the
# image build, so nothing compiles again.
ARTIFACTS_DIR=/tmp/artifacts
RELEASE_DIR=/tmp/release
rm -rf "$ARTIFACTS_DIR" "$RELEASE_DIR"
mkdir -p "$RELEASE_DIR"
buildctl build \
    --frontend dockerfile.v0 \
    --local context=. \
    --local dockerfile=. \
    --opt platform="$PLATFORMS" \
    --opt target=artifacts \
    --output "type=local,dest=${ARTIFACTS_DIR}"

for arch in amd64 arm64; do
    binary="${ARTIFACTS_DIR}/linux_${arch}/linkkeys"
    # A binary of the wrong architecture builds without an error and cannot
    # start, so read the ELF machine field.
    python3 - "$binary" "$arch" <<'END_ELF'
import struct
import sys

path, arch = sys.argv[1], sys.argv[2]
with open(path, "rb") as binary:
    header = binary.read(20)
if header[:4] != b"\x7fELF":
    sys.exit(f"{path} is not an ELF file")
machine = struct.unpack_from("<H", header, 18)[0]
expected = {"amd64": 0x3E, "arm64": 0xB7}[arch]
if machine != expected:
    sys.exit(f"{path}: ELF machine {machine:#x}, expected {expected:#x} for {arch}")
END_ELF
    archive="${RELEASE_DIR}/linkkeys-${VERSION}-linux-${arch}.tar.gz"
    tar -czf "$archive" -C "$(dirname "$binary")" linkkeys
    echo "Built $(basename "$archive")"
done

if [[ "${SKIP_GITHUB:-false}" == "true" ]]; then
    echo "SKIP_GITHUB=true: release binaries left in ${RELEASE_DIR}"
else
    echo "Uploading the release binaries to GitHub release ${TAG}..."
    install_gh_cli
    # The release job creates the GitHub release after GitHub mirrors the tag.
    wait_for_github_release "$TAG"
    GH_TOKEN="$GITHUB_PAT" publish_github_assets "$TAG" "$RELEASE_DIR"/*
fi

echo ""
echo "================================================"
echo "Server image build complete!"
echo "Version:   ${VERSION}"
echo "Platforms: ${PLATFORMS}"
echo "Internal:  ${INTERNAL_IMAGE}:${VERSION}"
echo "External:  ${EXTERNAL_IMAGE}:${VERSION}"
echo "================================================"
