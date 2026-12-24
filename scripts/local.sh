#!/usr/bin/env bash
# Rejoue toute la chaîne sur un poste : analyses, gate statique, préproduction signée, DAST, gate final.
# Usage : scripts/local.sh          (scripts/staging.sh down pour tout arrêter ensuite)
set -euo pipefail
cd "$(dirname "$0")/.."
for etape in lint secrets tests tests-securite sast sca iac image "gate statique"; do
  echo "=== $etape"
  # shellcheck disable=SC2086
  scripts/ci.sh $etape
done
echo "=== préproduction"
scripts/staging.sh up
echo "=== dast"
scripts/ci.sh dast "$(cat .staging/url)"
echo "=== gate final"
code=0
scripts/ci.sh gate final || code=$?
python scripts/metrics.py
exit "$code"
