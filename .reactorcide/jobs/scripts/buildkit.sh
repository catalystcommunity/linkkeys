# Shared parts of the image build jobs. Source this file from a bash script.
#
# The `builder` capability gives a BuildKit sidecar at BUILDKIT_HOST. The
# images are built for both platforms in PLATFORMS. The compilers run on the
# build platform and cross-compile, and BuildKit runs the other arm64 `RUN`
# steps with its own QEMU emulator, so the node needs no setup.

PLATFORMS="linux/amd64,linux/arm64"

# Install the buildctl client and wait for the sidecar.
buildkit_setup() {
    export HOME="${HOME:-/home/runner}"
    LOCAL_BIN="$HOME/.local/bin"
    mkdir -p "$LOCAL_BIN"
    export PATH="$LOCAL_BIN:$PATH"

    if ! command -v buildctl &> /dev/null; then
        echo "Installing buildctl..."
        local version=0.17.3 arch
        case "$(uname -m)" in
            x86_64) arch=amd64 ;;
            aarch64) arch=arm64 ;;
            *) echo "ERROR: no buildctl for $(uname -m)" >&2; return 1 ;;
        esac
        curl -fsSL "https://github.com/moby/buildkit/releases/download/v${version}/buildkit-v${version}.linux-${arch}.tar.gz" -o /tmp/buildkit.tar.gz
        tar -xzf /tmp/buildkit.tar.gz -C "$LOCAL_BIN" --strip-components=1 bin/buildctl
        rm /tmp/buildkit.tar.gz
    fi

    echo "Waiting for builder sidecar..."
    local i
    for i in $(seq 1 30); do
        if buildctl debug info >/dev/null 2>&1; then
            echo "builder sidecar is ready"
            return 0
        fi
        sleep 1
    done
    echo "ERROR: builder sidecar not ready after 30 seconds" >&2
    return 1
}

# Write the registry credentials for buildctl, when the job has them.
registry_auth() {
    if [[ -n "${REGISTRY_USER:-}" ]] && [[ -n "${REGISTRY_PASSWORD:-}" ]]; then
        local auth registries="" registry
        auth=$(printf "%s:%s" "$REGISTRY_USER" "$REGISTRY_PASSWORD" | base64 -w 0)
        mkdir -p "$HOME/.docker"
        for registry in $(printf '%s\n' "$@" | sort -u); do
            registries="${registries:+$registries,}\"${registry}\": {\"auth\": \"${auth}\"}"
        done
        printf '{"auths": {%s}}\n' "$registries" > "$HOME/.docker/config.json"
        chmod 600 "$HOME/.docker/config.json"
        export DOCKER_CONFIG="$HOME/.docker"
        echo "Registry authentication configured"
    fi
}

# Fail when the pushed tag is not one index with every platform in PLATFORMS.
# Arguments: registry host, repository path, tag.
verify_platforms() {
    local host=$1 path=$2 tag=$3
    local curl_auth=()
    if [[ -n "${REGISTRY_USER:-}" ]] && [[ -n "${REGISTRY_PASSWORD:-}" ]]; then
        curl_auth=(-u "${REGISTRY_USER}:${REGISTRY_PASSWORD}")
    fi
    curl -fsS "${curl_auth[@]}" \
        -H "Accept: application/vnd.oci.image.index.v1+json" \
        -H "Accept: application/vnd.docker.distribution.manifest.list.v2+json" \
        "https://${host}/v2/${path}/manifests/${tag}" |
        python3 -c '
import json
import sys

wanted = set(sys.argv[1].split(","))
index = json.load(sys.stdin)
found = {
    "{}/{}".format(m["platform"]["os"], m["platform"]["architecture"])
    for m in index.get("manifests", [])
    if m.get("platform", {}).get("os") != "unknown"
}
missing = wanted - found
if missing:
    sys.exit("missing platforms: " + ", ".join(sorted(missing)))
print("platforms: " + ", ".join(sorted(found)))
' "$PLATFORMS"
}

# The image names for buildctl: each repository with each tag, the repositories
# without duplicates. Arguments: comma-free list of tags, then repositories.
image_names() {
    local tags=$1 names="" repository tag
    shift
    for repository in $(printf '%s\n' "$@" | sort -u); do
        for tag in $tags; do
            names="${names:+$names,}${repository}:${tag}"
        done
    done
    printf '%s' "$names"
}
