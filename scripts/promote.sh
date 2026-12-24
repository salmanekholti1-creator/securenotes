#!/usr/bin/env bash
# Promotion GitOps : écrit le digest signé dans la branche « gitops », suivie par Argo CD.
# Usage : scripts/promote.sh <image> <sha256:...>
set -euo pipefail
image=${1:?image requise} digest=${2:?digest requis}
[[ $digest =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "digest invalide" >&2; exit 1; }
source_commit=$(git rev-parse HEAD)
git config user.name "pipeline-devsecops"
git config user.email "pipeline-devsecops@users.noreply.github.com"
if git fetch -q origin gitops 2>/dev/null; then
  git checkout -q -B gitops FETCH_HEAD
  # La branche reprend le chart tel qu'il a été analysé, puis reçoit le nouveau digest.
  git checkout -q "$source_commit" -- deploy/helm
else
  git checkout -q -B gitops
fi
cat > deploy/helm/securenotes/values-production.yaml <<YAML
# Écrit par le pipeline. Retour arrière : git revert de ce commit.
image:
  repository: $image
  digest: $digest
replicas: 2
YAML
git add deploy/helm
git diff --cached --quiet && { echo "Déjà à jour."; exit 0; }
git commit -q -m "Production : ${digest:0:19} (source ${source_commit:0:12})"
git push -q origin gitops
echo "Promu en production : $image@$digest"
