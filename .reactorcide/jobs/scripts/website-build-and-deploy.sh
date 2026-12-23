#!/usr/bin/env bash
set -euo pipefail

echo "================================================"
echo "LinkKeys Website Build and Deploy"
echo "================================================"

SCRIPTS_DIR="$(cd "$(dirname "$0")" && pwd)"
cd "${REACTORCIDE_REPOROOT:-${REACTORCIDE_CODE_DIR:-/job/src}}"

VERSION="$(cat website/content/extra_files/VERSION.txt)"
echo "Building version: ${VERSION}"

cd website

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
    --local dockerfile=. \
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

helm repo add catalyst-helm https://raw.githubusercontent.com/catalystcommunity/charts/main
helm repo update

kubectl create namespace "${K8S_NAMESPACE}" --dry-run=client -o yaml | kubectl apply -f -

kubectl create secret docker-registry regcred \
    --namespace "${K8S_NAMESPACE}" \
    --save-config \
    --dry-run=client \
    --docker-server="${REGISTRY_INTERNAL}" \
    --docker-username="${REGISTRY_USER:-}" \
    --docker-password="${REGISTRY_PASSWORD:-}" \
    -o yaml | kubectl apply -f -

echo "Deploying with Helm..."
helm upgrade \
    --install \
    --create-namespace \
    --namespace "${K8S_NAMESPACE}" \
    "${HELM_RELEASE}" \
    "${HELM_CHART}" \
    --version "${HELM_CHART_VERSION}" \
    --set image.repository="${INTERNAL_IMAGE}" \
    --set image.tag="${VERSION}" \
    --set imagePullSecrets[0].name=regcred \
    -f values.yaml

echo ""
echo "================================================"
echo "Website deployment complete!"
echo "Version: ${VERSION}"
echo "================================================"
