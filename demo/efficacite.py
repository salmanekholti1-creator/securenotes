"""Injecte une seule faille à la fois dans la version saine et vérifie que le quality gate la bloque.

Usage : python demo/efficacite.py    (après une exécution complète : les autres rapports sont réutilisés)
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FAKE_KEY = "AKIA" + "QZ7RN2VXK5TLW3PH"[::-1]  # valeur factice, assemblée à l'exécution

# nom, étape qui doit réagir, fichier, texte d'origine, texte fautif
CASES = [
    (
        "Clé AWS dans le code",
        "secrets",
        "app/db.py",
        "import psycopg\n",
        f'import psycopg\nK = "{FAKE_KEY}"\n',
    ),
    (
        "Injection SQL",
        "sast",
        "app/notes.py",
        '"SELECT id, title, body FROM notes WHERE user_id = %s AND title ILIKE %s ORDER BY id DESC",',
        "f\"SELECT id, title, body FROM notes WHERE title ILIKE '%{term}%'\",",
    ),
    (
        "Accès aux notes d'autrui (IDOR)",
        "sast",
        "app/notes.py",
        '"SELECT id, title, body FROM notes WHERE id = %s AND user_id = %s", (note_id, user_id)',
        '"SELECT id, title, body FROM notes WHERE id = %s", (note_id,)',
    ),
    (
        "Commande shell injectable",
        "sast",
        "app/api.py",
        "import socket\n",
        "import socket\nimport subprocess\n\n\ndef lookup(host):\n"
        '    return subprocess.check_output(f"getent hosts {host}", shell=True)\n\n\n',
    ),
    ("XSS stockée", "tests-securite", "app/templates/note.html", "{{ note.body }}", "{{ note.body | safe }}"),
    (
        "En-têtes de sécurité retirés",
        "tests-securite",
        "app/__init__.py",
        "response.headers.setdefault(name, value)",
        "pass",
    ),
    ("Dépendance vulnérable (PyYAML 5.3.1)", "sca", "requirements.txt", "pyyaml==6", "pyyaml==5.3.1 #"),
    ("Conteneur exécuté en root", "iac", "Dockerfile", "USER 10001:10001\n", ""),
    (
        "Conteneur Kubernetes privilégié",
        "iac",
        "deploy/helm/securenotes/values.yaml",
        "allowPrivilegeEscalation: false",
        "allowPrivilegeEscalation: true\n  privileged: true",
    ),
    (
        "Action GitHub non épinglée",
        "iac",
        ".github/workflows/devsecops.yml",
        "docker/login-action@8aa5831fb8d48d8f76594c7ddde61ae58019f550",
        "docker/login-action@v4",
    ),
]


def main():
    rows = []
    for name, step, file, before, after in CASES:
        work = Path(tempfile.mkdtemp(dir="/var/tmp")) / "projet"
        shutil.copytree(
            ROOT,
            work,
            ignore=shutil.ignore_patterns(".git", ".venv", ".terraform", ".tools", ".staging", "image.tar"),
        )
        target = work / file
        text = target.read_text(encoding="utf-8")
        if before not in text:
            sys.exit(f"Cas « {name} » : texte d'origine introuvable dans {file}")
        target.write_text(text.replace(before, after, 1), encoding="utf-8")
        env = os.environ | {"PROJECT_DIR": str(work), "GATE_MODE": "enforce"}
        start = time.time()
        subprocess.run([ROOT / "scripts/ci.sh", step], env=env, capture_output=True, check=False)
        seconds = time.time() - start
        gate = subprocess.run([ROOT / "scripts/ci.sh", "gate", "statique"], env=env, capture_output=True)
        result = json.loads((work / "reports/gate-statique.json").read_text(encoding="utf-8"))
        rules = [
            f"{i['outil']}:{i['regle']}"
            for i in result["constats"]
            if i["statut"] == "retenu" and i["severite"] in ("CRITICAL", "HIGH")
        ]
        rows.append(
            {
                "faille": name,
                "etape": step,
                "bloque": gate.returncode == 1 and bool(rules),
                "secondes": round(seconds, 1),
                "regles": sorted(set(rules)),
            }
        )
        verdict = "BLOQUÉ" if rows[-1]["bloque"] else "PASSÉ"
        print(f"{verdict:6} {seconds:5.1f} s  {name} : {', '.join(rows[-1]['regles'])}")
    output = json.dumps(rows, ensure_ascii=False, indent=1)
    (ROOT / "reports/efficacite.json").write_text(output, encoding="utf-8")
    return 0 if all(r["bloque"] for r in rows) else 1


if __name__ == "__main__":
    sys.exit(main())
