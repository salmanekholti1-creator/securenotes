#!/usr/bin/env bash
# Installe les outils demandés dans .tools/bin après vérification de leur empreinte SHA-256.
# Usage : scripts/install-tools.sh trivy gitleaks ...
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=scripts/tools.env
source scripts/tools.env
bin="$PWD/.tools/bin"
mkdir -p "$bin"
tmp=$(mktemp -d)
gh=https://github.com

fetch() { # url empreinte fichier
  curl -fsSL --retry 3 -o "$tmp/$3" "$1"
  echo "$2  $tmp/$3" | sha256sum --check --quiet || { echo "EMPREINTE INVALIDE : $1" >&2; exit 1; }
}
from_tar() { tar -xzf "$tmp/$1" -C "$tmp"; install -m 755 "$tmp/$2" "$bin/$3"; }

for tool in "$@"; do
  case $tool in
    trivy)
      fetch "$gh/aquasecurity/trivy/releases/download/v$TRIVY_VERSION/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" "$TRIVY_SHA" trivy.tgz
      from_tar trivy.tgz trivy trivy ;;
    syft)
      fetch "$gh/anchore/syft/releases/download/v$SYFT_VERSION/syft_${SYFT_VERSION}_linux_amd64.tar.gz" "$SYFT_SHA" syft.tgz
      from_tar syft.tgz syft syft ;;
    gitleaks)
      fetch "$gh/gitleaks/gitleaks/releases/download/v$GITLEAKS_VERSION/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" "$GITLEAKS_SHA" gitleaks.tgz
      from_tar gitleaks.tgz gitleaks gitleaks ;;
    actionlint)
      fetch "$gh/rhysd/actionlint/releases/download/v$ACTIONLINT_VERSION/actionlint_${ACTIONLINT_VERSION}_linux_amd64.tar.gz" "$ACTIONLINT_SHA" actionlint.tgz
      from_tar actionlint.tgz actionlint actionlint ;;
    kubeconform)
      fetch "$gh/yannh/kubeconform/releases/download/v$KUBECONFORM_VERSION/kubeconform-linux-amd64.tar.gz" "$KUBECONFORM_SHA" kubeconform.tgz
      from_tar kubeconform.tgz kubeconform kubeconform ;;
    helm)
      fetch "https://get.helm.sh/helm-v$HELM_VERSION-linux-amd64.tar.gz" "$HELM_SHA" helm.tgz
      from_tar helm.tgz linux-amd64/helm helm ;;
    cosign)
      fetch "$gh/sigstore/cosign/releases/download/v$COSIGN_VERSION/cosign-linux-amd64" "$COSIGN_SHA" cosign
      install -m 755 "$tmp/cosign" "$bin/cosign" ;;
    hadolint)
      fetch "$gh/hadolint/hadolint/releases/download/v$HADOLINT_VERSION/hadolint-linux-x86_64" "$HADOLINT_SHA" hadolint
      install -m 755 "$tmp/hadolint" "$bin/hadolint" ;;
    kubectl)
      fetch "https://dl.k8s.io/release/v$KUBECTL_VERSION/bin/linux/amd64/kubectl" "$KUBECTL_SHA" kubectl
      install -m 755 "$tmp/kubectl" "$bin/kubectl" ;;
    terraform)
      fetch "https://releases.hashicorp.com/terraform/$TERRAFORM_VERSION/terraform_${TERRAFORM_VERSION}_linux_amd64.zip" "$TERRAFORM_SHA" tf.zip
      unzip -oq "$tmp/tf.zip" terraform -d "$bin" ;;
    checkov)
      python3 -m venv .tools/checkov
      .tools/checkov/bin/pip install -q "checkov==$CHECKOV_VERSION"
      ln -sf ../checkov/bin/checkov "$bin/checkov" ;;
    *) echo "outil inconnu : $tool" >&2; exit 2 ;;
  esac
  echo "installé : $tool"
done
[ -z "${GITHUB_PATH:-}" ] || echo "$bin" >> "$GITHUB_PATH"
