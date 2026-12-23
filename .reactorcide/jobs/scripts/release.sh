#!/bin/sh
set -e

SEMVER_TAGS_VERSION="v0.4.0"

# PWD is set by the caller (release.yaml) to REACTORCIDE_CODE_DIR.

# -------------------------------------------------------------------
# 1. Install semver-tags
# -------------------------------------------------------------------
echo "=== Installing semver-tags ${SEMVER_TAGS_VERSION} ==="
wget -q "https://github.com/catalystcommunity/semver-tags/releases/download/${SEMVER_TAGS_VERSION}/semver-tags.tar.gz" \
  -O /tmp/semver-tags.tar.gz
tar -xzf /tmp/semver-tags.tar.gz -C /tmp
chmod +x /tmp/semver-tags
export PATH="/tmp:$PATH"

if [ "${SKIP_GITHUB:-false}" != true ]; then
  . "$(dirname "$0")/release-git.sh"
  prepare_release_git
fi

# 2. Determine version bump from conventional commits
# -------------------------------------------------------------------
if [ -n "${existing_tag:-}" ]; then
    NEW_TAG=$existing_tag
else
    semver-tags run --dry_run --output_json > /tmp/semver-output.txt
    NEW_TAG=$(python3 - /tmp/semver-output.txt <<'END_PLAN'
import json
import re
import sys
from pathlib import Path

lines = Path(sys.argv[1]).read_text().splitlines()
plan = json.loads(lines[-1])
if plan["New_release_published"] == "true":
    tag = plan["New_release_git_tag"]
    if not re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+", tag):
        raise SystemExit("Unexpected release tag")
    print(tag)
END_PLAN
)
fi
if [ -z "$NEW_TAG" ]; then
    echo "No new release needed."
    exit 0
fi
VERSION="${NEW_TAG#v}"

# The version files this release stamps, kept as one list so the edit and the
# git-add stay in lockstep.
VERSION_FILES="helm_chart/Chart.yaml website/content/extra_files/VERSION.txt demoappsite/helm/Chart.yaml demoappsite/version/VERSION.txt version/VERSION.txt"

# Stamp ${VERSION} into every version file. Deterministic and idempotent, so it
# can be re-applied after re-basing onto a newer main during the push retry.
apply_version_files() {
  sed -i "s/^version: .*/version: ${VERSION}/" helm_chart/Chart.yaml
  sed -i "s/^appVersion: .*/appVersion: \"${VERSION}\"/" helm_chart/Chart.yaml
  echo "${VERSION}" > website/content/extra_files/VERSION.txt
  sed -i "s/^version: .*/version: ${VERSION}/" demoappsite/helm/Chart.yaml
  sed -i "s/^appVersion: .*/appVersion: \"${VERSION}\"/" demoappsite/helm/Chart.yaml
  echo "${VERSION}" > demoappsite/version/VERSION.txt
  echo "${VERSION}" > version/VERSION.txt
}

# -------------------------------------------------------------------
# 3. Update versioned files and push the bump to main
# -------------------------------------------------------------------
echo "=== Updating versioned files to ${VERSION} ==="
apply_version_files

# SKIP_GITHUB=true skips push and release-create; the on-disk file edits still run.
if [ "${SKIP_GITHUB:-false}" = "true" ]; then
  echo "=== SKIP_GITHUB=true: skipping version-bump commit and push ==="
else
  # shellcheck disable=SC2086
  git add ${VERSION_FILES}
  if ! git diff --cached --quiet; then git commit -m "ci: bump version to ${VERSION}"; fi
  if [ -z "${existing_tag:-}" ]; then
    git push --atomic origin HEAD:refs/heads/main "$REACTORCIDE_SHA:refs/tags/$NEW_TAG"
  fi
fi

# -------------------------------------------------------------------
# 4. GitHub release (the image job uploads the binaries)
# -------------------------------------------------------------------
# The release binaries are not built here. The server image job
# (server-build-and-deploy.sh) builds them for linux/amd64 and linux/arm64 in
# the same build as the image, and uploads them to this release.
if [ "${SKIP_GITHUB:-false}" = "true" ]; then
  echo "=== SKIP_GITHUB=true: skipping GitHub release create ==="
else
  echo "=== Creating GitHub release ==="
  install_gh_cli

  wait_for_github_tag "$NEW_TAG"
  GH_TOKEN="$GITHUB_PAT" publish_github_assets "$NEW_TAG"

  echo "=== Released ${NEW_TAG} ==="
fi
