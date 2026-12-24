#!/usr/bin/env bash
# Étapes de la chaîne DevSecOps. La CI et le poste du développeur exécutent exactement ce fichier.
# Usage : scripts/ci.sh <étape> [...]
# Étapes : secrets lint tests tests-securite sast sca iac image dast <url> gate <statique|final>
# Les scanners écrivent un rapport et n'arrêtent pas la chaîne : seul le quality gate décide.
set -euo pipefail
cd "${PROJECT_DIR:-$(dirname "$0")/..}"
# shellcheck source=scripts/tools.env
source scripts/tools.env
R=reports
mkdir -p "$R/durees"
export PATH="$PWD/.tools/bin:$PATH" PYTHONWARNINGS=ignore SEMGREP_SEND_METRICS=off
IMAGE=${IMAGE:-securenotes:ci}
PYTHON=${PYTHON:-python}
PYTEST=${PYTEST:-$PYTHON -m pytest}

trivy_() { trivy --quiet "$@"; }

# Le rapport est supprimé avant l'analyse : un ancien résultat ne peut pas masquer une panne.
fresh() {
  local f
  for f in "$@"; do rm -f "${R:?}/${f:?}"; done
}

step_secrets() {
  fresh gitleaks.json
  # Dans un dépôt Git, tout l'historique est analysé : un secret supprimé reste compromis.
  if git rev-parse --git-dir >/dev/null 2>&1; then
    gitleaks git --no-banner --redact --exit-code 0 --report-path $R/gitleaks.json .
  else
    gitleaks dir --no-banner --redact --exit-code 0 --report-path $R/gitleaks.json .
  fi
}

step_lint() {
  ruff check .
  ruff format --check .
  actionlint
  $PYTHON -m pytest -q tests/pipeline
}

with_db() { # démarre une base jetable, exécute la commande, supprime la base
  local name="pg-tests-$$" port code=0
  docker run -d --rm --name "$name" -e POSTGRES_PASSWORD=jetable -p 127.0.0.1::5432 "$POSTGRES_IMAGE" >/dev/null
  port=$(docker port "$name" 5432 | cut -d: -f2)
  until docker exec "$name" pg_isready -q -h 127.0.0.1 -U postgres; do sleep 0.5; done
  DATABASE_URL="postgresql://postgres:jetable@127.0.0.1:$port/postgres" "$@" || code=$?
  docker rm -f "$name" >/dev/null
  return "$code"
}

step_tests() {
  with_db $PYTEST -q tests/functional --cov --cov-report=term --cov-report=xml:$R/couverture.xml
}

step_tests_securite() {
  fresh tests-securite.json
  RAPPORT_SECURITE="$R/tests-securite.json" with_db $PYTEST -q tests/security || echo "Échecs transmis au quality gate."
}

step_sast() {
  fresh semgrep.json bandit.json
  semgrep scan --quiet --config p/python --config p/flask --config p/owasp-top-ten --config security/semgrep \
    --exclude demo --exclude tests --exclude preuves --json --output $R/semgrep.json .
  bandit -q -r app scripts -f json -o $R/bandit.json --exit-zero
}

step_sca() {
  fresh trivy-deps.json
  trivy_ fs --scanners vuln --skip-dirs demo --skip-dirs .tools --format json --output $R/trivy-deps.json .
}

step_iac() {
  fresh hadolint.json zizmor.json trivy-config.json checkov.json
  # Les analyseurs lisent une copie propre : le rendu Helm, Terraform et le Dockerfile.
  local work zero
  work=$(mktemp -d)
  zero=$(printf '0%.0s' {1..64})
  mkdir -p "$work/helm" "$work/terraform"
  helm template securenotes deploy/helm/securenotes --namespace staging \
    --set "image.digest=sha256:$zero" > "$work/helm/securenotes.yaml"
  kubeconform -strict -summary "$work/helm/securenotes.yaml"
  cp Dockerfile "$work/"
  cp deploy/terraform/staging/*.tf "$work/terraform/"
  hadolint --no-fail --format json Dockerfile > $R/hadolint.json
  zizmor --offline --no-exit-codes --format json .github/workflows > $R/zizmor.json
  trivy_ config --format json --output $R/trivy-config.json "$work"
  checkov --quiet --compact --soft-fail --directory "$work" --framework dockerfile kubernetes terraform \
    --output json > $R/checkov.json
}

step_image() {
  fresh trivy-image.json trivy-licences.json sbom.cdx.json image.tar
  local args=()
  [ -z "${EXTRA_CA:-}" ] || args+=(--secret "id=ca,src=$EXTRA_CA")
  # shellcheck disable=SC2086
  docker buildx build --load --provenance=false -t "$IMAGE" "${args[@]}" ${BUILD_ARGS:-} .
  trivy_ image --scanners vuln --format json --output $R/trivy-image.json "$IMAGE"
  trivy_ image --scanners license --pkg-types library --format json --output $R/trivy-licences.json "$IMAGE"
  syft scan "docker:$IMAGE" --quiet --output cyclonedx-json=$R/sbom.cdx.json
  docker save "$IMAGE" -o $R/image.tar
}

step_dast() { # URL de l'application en préproduction
  local url=${1:?URL requise} work
  fresh zap.json zap.html
  work=$(mktemp -d)
  chmod 777 "$work"
  # Le plan contient le jeton d'un compte jetable : il reste hors du dossier des rapports.
  $PYTHON scripts/zap_plan.py "$url" "$work/plan.yaml"
  docker run --rm --network host -v "$work:/zap/wrk:rw" "$ZAP_IMAGE" \
    zap.sh -port "${ZAP_PORT:-18090}" -cmd -autorun /zap/wrk/plan.yaml > "$work/zap.log" 2>&1 || tail -20 "$work/zap.log"
  cp "$work/zap.json" "$work/zap.html" $R/
}

step_gate() { $PYTHON scripts/gate.py "$@"; }

name=${1:?étape requise}
shift
start=$(date +%s)
start_ns=$(date +%s%N)
status=0
# Sous-processus en arrière-plan : « set -e » y reste actif, contrairement à « commande || ... ».
(set -euo pipefail; "step_${name//-/_}" "$@") &
wait $! || status=$?
label=$name
[ "$name" != gate ] || label="gate-${1:-}"
ms=$((($(date +%s%N) - start_ns) / 1000000))
printf '{"etape": "%s", "debut": %s, "secondes": %d.%03d, "code": %d}\n' \
  "$label" "$start" $((ms / 1000)) $((ms % 1000)) "$status" > "$R/durees/$label.json"
exit "$status"
