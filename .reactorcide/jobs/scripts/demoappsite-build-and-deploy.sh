#!/usr/bin/env bash
set -euo pipefail

echo "================================================"
echo "LinkKeys Demoappsite Build and Deploy"
echo "================================================"

SCRIPTS_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "${REACTORCIDE_REPOROOT:-${REACTORCIDE_CODE_DIR:-/job/src}}"

VERSION="$(cat demoappsite/version/VERSION.txt)"
echo "Building version: ${VERSION}"

# shellcheck source=buildkit.sh
. "$SCRIPTS_DIR/buildkit.sh"
buildkit_setup
LOCAL_BIN="$HOME/.local/bin"

if ! command -v helm &> /dev/null; then
    echo "Installing helm..."
    curl -fsSL https://raw.githubusercontent.com/helm/helm/main/scripts/get-helm-3 | USE_SUDO=false HELM_INSTALL_DIR="$LOCAL_BIN" bash
fi

if ! command -v kubectl &> /dev/null; then
    echo "Installing kubectl..."
    KUBECTL_VERSION=$(curl -fsSL https://dl.k8s.io/release/stable.txt)
    curl -fsSL "https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/amd64/kubectl" -o "$LOCAL_BIN/kubectl"
    chmod +x "$LOCAL_BIN/kubectl"
fi

INTERNAL_IMAGE="${REGISTRY_INTERNAL}/${REGISTRY_INTERNAL_PATH}"

registry_auth "$REGISTRY_INTERNAL" "$REGISTRY_EXTERNAL"

echo ""
echo "================================================"
echo "Building and pushing Docker image"
echo "================================================"
buildctl build \
    --frontend dockerfile.v0 \
    --local context=. \
    --local dockerfile=./demoappsite \
    --opt platform="$PLATFORMS" \
    --output "type=image,\"name=${INTERNAL_IMAGE}:${VERSION},${INTERNAL_IMAGE}:latest\",push=true"

verify_platforms "$REGISTRY_INTERNAL" "$REGISTRY_INTERNAL_PATH" "$VERSION"

echo ""
echo "================================================"
echo "Deploying to Kubernetes"
echo "================================================"

mkdir -p ~/.kube
echo "${KUBECONFIG_CONTENT}" > ~/.kube/config
chmod 600 ~/.kube/config

kubectl create namespace "${K8S_NAMESPACE}" --dry-run=client -o yaml | kubectl apply -f -

kubectl create secret docker-registry regcred \
    --namespace "${K8S_NAMESPACE}" \
    --save-config \
    --dry-run=client \
    --docker-server="${REGISTRY_INTERNAL}" \
    --docker-username="${REGISTRY_USER:-}" \
    --docker-password="${REGISTRY_PASSWORD:-}" \
    -o yaml | kubectl apply -f -

echo "Deploying with Helm (local chart)..."

# Preserve existing RP API key from the cluster secret (if it exists)
EXISTING_RP_KEY=$(kubectl -n "${K8S_NAMESPACE}" get secret "${HELM_RELEASE}" -o jsonpath='{.data.RP_API_KEY}' 2>/dev/null | base64 -d || true)

RUNTIME_VALUES="/tmp/runtime-values.yaml"
cat > "${RUNTIME_VALUES}" <<VALS
image:
  repository: ${INTERNAL_IMAGE}
  tag: "${VERSION}"
VALS

if [[ -n "${EXISTING_RP_KEY}" ]]; then
    cat >> "${RUNTIME_VALUES}" <<VALS
rp:
  apiKey: "${EXISTING_RP_KEY}"
VALS
    echo "Preserved existing RP API key"
fi

DEPLOY_VALUES_ARGS=""
if [[ -f ./deploy/values-demoappsite.yaml ]]; then
    DEPLOY_VALUES_ARGS="-f ./deploy/values-demoappsite.yaml"
fi

helm upgrade \
    --install \
    --create-namespace \
    --namespace "${K8S_NAMESPACE}" \
    "${HELM_RELEASE}" \
    ./demoappsite/helm \
    ${DEPLOY_VALUES_ARGS} \
    -f "${RUNTIME_VALUES}"

rm -f "${RUNTIME_VALUES}"

echo ""
echo "================================================"
echo "Demoappsite deployment complete!"
echo "Version: ${VERSION}"
echo "Domain: linkidspec.com"
echo "================================================"
