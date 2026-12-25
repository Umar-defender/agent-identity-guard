#!/usr/bin/env bash
# Install pinned single-binary tools for agent-identity-guard (step 0.5).
set -euo pipefail
BIN="${TOOLS_BIN:-$HOME/workspace/tools/bin}"
DL="${TOOLS_DL:-$HOME/workspace/tools/dl}"
mkdir -p "$BIN" "$DL"
cd "$DL"

curl -fsSL -o kubectl https://dl.k8s.io/release/v1.31.0/bin/linux/amd64/kubectl
curl -fsSL -o kubectl.sha256 https://dl.k8s.io/release/v1.31.0/bin/linux/amd64/kubectl.sha256
echo "$(cat kubectl.sha256)  kubectl" | sha256sum -c -

curl -fsSL -o kind https://github.com/kubernetes-sigs/kind/releases/download/v0.24.0/kind-linux-amd64
curl -fsSL -o terraform.zip https://releases.hashicorp.com/terraform/1.9.8/terraform_1.9.8_linux_amd64.zip
curl -fsSL -o helm.tar.gz https://get.helm.sh/helm-v3.16.2-linux-amd64.tar.gz
curl -fsSL -o opa https://openpolicyagent.org/downloads/v0.68.0/opa_linux_amd64_static
curl -fsSL -o gitleaks.tar.gz https://github.com/gitleaks/gitleaks/releases/download/v8.21.2/gitleaks_8.21.2_linux_x64.tar.gz
curl -fsSL -O https://github.com/aquasecurity/trivy/releases/download/v0.76.2/trivy_0.76.2_Linux-64bit.tar.gz
curl -fsSL -O https://github.com/aquasecurity/trivy/releases/download/v0.76.2/trivy_0.76.2_checksums.txt
sha256sum --ignore-missing -c trivy_0.76.2_checksums.txt

python3 -c "import zipfile; zipfile.ZipFile('terraform.zip').extractall('.')"
tar xzf helm.tar.gz
tar xzf gitleaks.tar.gz gitleaks
tar xzf trivy_0.76.2_Linux-64bit.tar.gz trivy
install -m755 kubectl kind terraform linux-amd64/helm opa gitleaks trivy "$BIN/"

"$BIN/kubectl" version --client
"$BIN/kind" version
"$BIN/terraform" version | head -1
"$BIN/helm" version --short
"$BIN/opa" version | head -1
"$BIN/gitleaks" version
"$BIN/trivy" --version | head -1
