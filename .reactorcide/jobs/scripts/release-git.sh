# Use the evaluated VCSStar commit for release planning. A repeat run can use
# the existing tag and version commit to finish publication on GitHub.
prepare_release_git() {
    native_url=https://vcsstar.catalystsquad.com/catalystcommunity/linkkeys.git
    [ "${REACTORCIDE_CI_SOURCE_URL:?}" = "$native_url" ] &&
        [ "$(git remote get-url --all origin)" = "$native_url" ] &&
        [ "$(git remote get-url --push --all origin)" = "$native_url" ] &&
        [ "$(git rev-parse HEAD)" = "${REACTORCIDE_SHA:?}" ] || {
        echo "Unexpected release origin or commit" >&2
        return 1
    }
    : "${VCSSTAR_GIT_TOKEN:?Missing repository writer}"
    git config --local credential.useHttpPath true
    git config --local --replace-all "credential.$native_url.helper" ""
    git config --local --add "credential.$native_url.helper" \
        '!f() { if test "$1" = get; then printf "username=git\npassword=%s\n" "$VCSSTAR_GIT_TOKEN"; fi; }; f'
    git config --local http.followRedirects false
    git config user.name "Catalyst Community (automation)"
    git config user.email "automation@catalystcommunity.dev"
    if [ "$(git rev-parse --is-shallow-repository)" = true ]; then git fetch --unshallow origin; fi
    git fetch --tags origin '+refs/heads/main:refs/remotes/origin/main'
    existing_tag=$(git tag --points-at "$REACTORCIDE_SHA" | grep -Ex 'v[0-9]+\.[0-9]+\.[0-9]+' || true)
    if [ -n "$existing_tag" ]; then
        [ "$(printf '%s\n' "$existing_tag" | wc -l)" -eq 1 ] || return 1
        bump_sha=$(git log --format=%H --fixed-strings --grep="ci: bump version to ${existing_tag#v}" origin/main |
            while read -r tip; do
                if [ "$(git rev-parse "$tip^")" = "$REACTORCIDE_SHA" ]; then printf '%s\n' "$tip"; fi
            done)
        if [ -n "$bump_sha" ]; then
            git checkout --detach "$bump_sha" || return 1
        fi
        [ "$(cat version/VERSION.txt)" = "${existing_tag#v}" ] || {
            echo "The existing tag has no matching version commit" >&2
            return 1
        }
    elif [ "$(git rev-parse origin/main)" != "$REACTORCIDE_SHA" ]; then
        echo "VCSStar main moved before the release" >&2
        return 1
    fi
}

wait_for_github_tag() {
    github_ref=refs/tags/$1
    attempts=0
    while [ "$attempts" -lt 270 ]; do
        mirrored=$(git ls-remote --refs https://github.com/catalystcommunity/linkkeys.git "$github_ref") || return 1
        if [ "$(printf '%s' "$mirrored" | cut -f1)" = "$REACTORCIDE_SHA" ]; then return 0; fi
        if [ -n "$mirrored" ]; then echo "GitHub tag points to another commit" >&2; return 1; fi
        sleep 10
        attempts=$((attempts + 1))
    done
    echo "Timed out waiting for the GitHub tag" >&2
    return 1
}

publish_github_assets() {
    tag=$1
    shift
    if gh release view "$tag" --repo "$REACTORCIDE_REPO" --json tagName >/dev/null 2>&1; then
        for file in "$@"; do
            if ! gh release view "$tag" --repo "$REACTORCIDE_REPO" --json assets --jq '.assets[].name' | grep -Fxq "$(basename "$file")"; then
                gh release upload "$tag" "$file" --repo "$REACTORCIDE_REPO" || return 1
            fi
        done
        if [ "$(gh release view "$tag" --repo "$REACTORCIDE_REPO" --json isDraft --jq .isDraft)" = true ]; then
            gh release edit "$tag" --repo "$REACTORCIDE_REPO" --draft=false || return 1
        fi
    else
        gh release create "$tag" --verify-tag --repo "$REACTORCIDE_REPO" --title "$tag" --generate-notes "$@"
    fi
}

install_gh_cli() {
    gh_version=2.63.2
    # curl, not wget: the image jobs do not install wget.
    curl -fsSL "https://github.com/cli/cli/releases/download/v${gh_version}/gh_${gh_version}_linux_amd64.tar.gz" -o /tmp/gh.tar.gz
    tar -xzf /tmp/gh.tar.gz -C /tmp
    rm /tmp/gh.tar.gz
    export PATH="/tmp/gh_${gh_version}_linux_amd64/bin:$PATH"
}

# Wait until the GitHub release of the tag exists. The release job creates it;
# the image job uploads the release binaries to it.
wait_for_github_release() {
    attempts=0
    while [ "$attempts" -lt 270 ]; do
        if GH_TOKEN="$GITHUB_PAT" gh release view "$1" --repo "$REACTORCIDE_REPO" --json tagName >/dev/null 2>&1; then
            return 0
        fi
        sleep 10
        attempts=$((attempts + 1))
    done
    echo "Timed out waiting for the GitHub release $1" >&2
    return 1
}
