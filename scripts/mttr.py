"""Calcule le temps moyen de correction (MTTR) à partir de plusieurs exécutions du pipeline.

Usage : python scripts/mttr.py dossier/    (dossier contenant les gate-*.json téléchargés)
Un constat est ouvert à sa première apparition et corrigé à la première exécution où il a disparu.
"""

import json
import sys
from collections import defaultdict
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import findings as fd  # noqa: E402


def compute(runs):
    runs = sorted(runs, key=lambda r: r["date"])
    opened, durations = {}, defaultdict(list)
    for run in runs:
        now = datetime.fromisoformat(run["date"])
        present = {fd.fingerprint(i): i["severite"] for i in run["constats"] if i["statut"] == "retenu"}
        scanned = {name for name, count in run["outils"].items() if count is not None}
        for key in [k for k in opened if k not in present and k.split("|")[0] in scanned]:
            start, severity = opened.pop(key)
            durations[severity].append((now - start).total_seconds() / 3600)
        for key, severity in present.items():
            opened.setdefault(key, (now, severity))
    return {
        level: {
            "corriges": len(durations[level]),
            "mttr_heures": round(sum(durations[level]) / len(durations[level]), 2)
            if durations[level]
            else None,
            "ouverts": sum(1 for _, s in opened.values() if s == level),
        }
        for level in fd.LEVELS
    }


if __name__ == "__main__":
    files = sorted(Path(sys.argv[1]).rglob("gate-*.json"))
    print(json.dumps(compute([json.loads(f.read_text(encoding="utf-8")) for f in files]), indent=2))
