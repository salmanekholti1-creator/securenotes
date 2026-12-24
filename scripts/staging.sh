#!/usr/bin/env bash
# Préproduction éphémère : registre local, cluster k3s, Kyverno, signature Cosign puis Terraform + Helm.
# Usage : scripts/staging.sh up | down
set -euo pipefail
cd "$(dirname "$0")/.."
# shellcheck source=scripts/tools.env
source scripts/tools.env
export PATH="$PWD/.tools/bin:$PATH"
S=$PWD/.staging
IMAGE=${IMAGE:-securenotes:ci}
PORT=${STAGING_PORT:-8088}
# Adresse fixe : elle doit être joignable depuis le nœud et depuis les pods (Kyverno).
REG=172.30.0.10:5000
export KUBECONFIG=$S/kubeconfig

retry() { # nombre d'essais, commande : aucune attente n'est illimitée
  local n=$1 i out
  shift
  for ((i = 0; i < n; i++)); do
    if out=$("$@" 2>&1); then return 0; fi
    sleep 2
  done
  echo "Échec après $n essais : $*" >&2
  echo "$out" >&2
  return 1
}

# La politique est active quand un pod non autorisé est réellement refusé.
policy_active() {
  kubectl create namespace test-politique --dry-run=client -o yaml | kubectl apply -f - >/dev/null
  kubectl label --overwrite namespace test-politique securenotes/signature=obligatoire >/dev/null
  local out
  out=$(kubectl -n test-politique run sonde --image=docker.io/library/nginx:1 --dry-run=server 2>&1) && return 1
  [[ $out == *"registre non autoris"* ]]
}

down() {
  [ ! -f "$S/forward.pid" ] || kill "$(cat "$S/forward.pid")" 2>/dev/null || true
  docker rm -fv securenotes-k3s securenotes-registre >/dev/null 2>&1 || true
  docker network rm securenotes-lab >/dev/null 2>&1 || true
  rm -f "${S:?}"/* deploy/terraform/staging/terraform.tfstate*
}

up() {
  down
  mkdir -p "$S"
  docker network create --subnet 172.30.0.0/24 securenotes-lab >/dev/null
  docker run -d --name securenotes-registre --network securenotes-lab --ip 172.30.0.10 \
    -p 127.0.0.1:5000:5000 "$REGISTRY_IMAGE" >/dev/null
  printf 'mirrors:\n  "%s":\n    endpoint: ["http://%s"]\n' "$REG" "$REG" > "$S/registries.yaml"
  local extra=()
  [ -z "${EXTRA_CA:-}" ] || extra+=(-v "$EXTRA_CA:/etc/ssl/certs/ca-certificates.crt:ro")
  # STAGING_DOCKER_ARGS : options Docker supplémentaires propres à la machine hôte (facultatif).
  # shellcheck disable=SC2086
  docker run -d --name securenotes-k3s --privileged --network securenotes-lab --tmpfs /run --tmpfs /var/run \
    -p 127.0.0.1:16443:6443 -v "$S/registries.yaml:/etc/rancher/k3s/registries.yaml:ro" "${extra[@]}" ${STAGING_DOCKER_ARGS:-} \
    "$K3S_IMAGE" server --disable=traefik,servicelb,metrics-server --tls-san 127.0.0.1 >/dev/null
  echo "Attente du cluster..."
  retry 60 docker exec securenotes-k3s kubectl get --raw /readyz
  docker exec securenotes-k3s cat /etc/rancher/k3s/k3s.yaml | sed 's/:6443/:16443/' > "$KUBECONFIG"
  chmod 600 "$KUBECONFIG"

  echo "Publication de l'image dans le registre de préproduction"
  docker tag "$IMAGE" localhost:5000/securenotes:candidat
  docker push -q localhost:5000/securenotes:candidat >/dev/null
  digest=$(curl -fsSI -H 'Accept: application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json' \
    http://localhost:5000/v2/securenotes/manifests/candidat | tr -d '\r' | awk 'tolower($1)=="docker-content-digest:"{print $2}')
  echo "$digest" > "$S/digest"

  echo "Installation de Kyverno"
  curl -fsSL -o "$S/kyverno.yaml" "https://github.com/kyverno/kyverno/releases/download/v$KYVERNO_VERSION/install.yaml"
  echo "$KYVERNO_SHA  $S/kyverno.yaml" | sha256sum --check --quiet
  kubectl create -f "$S/kyverno.yaml" >/dev/null
  # Le registre de préproduction est en HTTP sur un réseau Docker privé.
  kubectl -n kyverno patch deploy kyverno-admission-controller --type=json \
    -p '[{"op":"add","path":"/spec/template/spec/containers/0/args/-","value":"--allowInsecureRegistry=true"}]'
  kubectl -n kyverno rollout status deploy/kyverno-admission-controller --timeout=240s

  echo "Signature Cosign avec une clé éphémère"
  COSIGN_PASSWORD=$(openssl rand -hex 24); export COSIGN_PASSWORD
  (cd "$S" && cosign generate-key-pair >/dev/null 2>&1)
  if [ "${SIGNER:-oui}" = oui ]; then sign "$digest"; else echo "Image volontairement NON signée"; fi
  python3 - "$S/cosign.pub" "$REG" > "$S/politique.yaml" <<'PY'
import sys, textwrap
key = textwrap.indent(open(sys.argv[1]).read().strip(), " " * 12)
print(open("deploy/kyverno/verify-image.yaml.tpl").read().replace("__CLE_PUBLIQUE__", key).replace("__REGISTRE__", sys.argv[2]))
PY
  retry 20 kubectl apply -f "$S/politique.yaml"
  retry 20 policy_active

  echo "Déploiement Terraform + Helm"
  terraform -chdir=deploy/terraform/staging init -input=false -no-color >/dev/null
  terraform -chdir=deploy/terraform/staging apply -input=false -auto-approve -no-color \
    -var "kubeconfig=$KUBECONFIG" -var "image_repository=$REG/securenotes" -var "image_digest=$digest"
  kubectl -n staging get pods
  nohup kubectl -n staging port-forward --address 127.0.0.1 svc/securenotes "$PORT:80" > "$S/forward.log" 2>&1 &
  echo $! > "$S/forward.pid"
  retry 30 curl -fsS "http://127.0.0.1:$PORT/healthz"
  echo "http://127.0.0.1:$PORT" > "$S/url"
  echo; echo "Préproduction prête : $(cat "$S/url")"
}

sign() {
  cosign sign --yes --key "$S/cosign.key" --use-signing-config=false --tlog-upload=false \
    --new-bundle-format=false --allow-http-registry "localhost:5000/securenotes@$1"
}

"${1:?up ou down}"
