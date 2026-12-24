#!/usr/bin/env bash
# Copie la version vulnérable par-dessus un répertoire de travail et y génère de FAUX secrets.
# Usage : demo/appliquer.sh <répertoire cible>   (jamais la branche main)
set -euo pipefail
target=${1:?répertoire cible requis}
cp -r "$(dirname "$0")/vulnerable/." "$target/"
python3 - "$target/app/__init__.py" <<'PY'
import secrets, string, sys
path = sys.argv[1]
text = open(path, encoding="utf-8").read()
aws = "AKIA" + "".join(secrets.choice(string.ascii_uppercase + "234567") for _ in range(16))
text = text.replace("__FAUSSE_CLE_AWS__", aws).replace("__FAUX_SECRET__", secrets.token_urlsafe(36))
open(path, "w", encoding="utf-8").write(text)
PY
echo "Version vulnérable appliquée dans $target"
