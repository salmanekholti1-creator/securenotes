"""Quality gate : applique security/policy.yaml aux rapports et décide de la livraison.

Code de sortie : 0 = livraison autorisée, 1 = livraison bloquée.
"""

import argparse
import datetime as dt
import fnmatch
import json
import os
import sys
from collections import Counter
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).parent))
import findings as fd  # noqa: E402

MAX_EXCEPTION_DAYS = 90


def check_exception(rule, today):
    """Renvoie la raison pour laquelle une exception est inutilisable, ou None."""
    missing = [
        k for k in ("outil", "regle", "emplacement", "raison", "responsable", "expire") if not rule.get(k)
    ]
    if missing:
        return f"champs manquants : {', '.join(missing)}"
    expires = dt.date.fromisoformat(str(rule["expire"]))
    if expires < today:
        return f"expirée le {expires}"
    if (expires - today).days > MAX_EXCEPTION_DAYS:
        return f"durée supérieure à {MAX_EXCEPTION_DAYS} jours"
    return None


def matches(rule, item):
    return (
        rule["outil"] == item["outil"]
        and rule["regle"] == item["regle"]
        and fnmatch.fnmatch(item["emplacement"], rule["emplacement"])
    )


def evaluate(policy, reports, stage, today=None):
    today = today or dt.date.today()
    problems, items, tools = [], [], {}
    for name in policy["rapports"][stage]:
        try:
            found = fd.load(name, reports)
            tools[name] = len(found)
            items += found
        except Exception as exc:  # rapport absent ou illisible : on bloque (fail closed)
            tools[name] = None
            problems.append(f"Rapport « {name} » absent ou illisible ({type(exc).__name__})")

    active = []
    for rule in policy.get("exceptions") or []:
        reason = check_exception(rule, today)
        if reason:
            problems.append(f"Exception {rule.get('outil')}/{rule.get('regle')} refusée : {reason}")
        else:
            active.append(rule)

    for item in items:
        rule = next((r for r in active if matches(r, item)), None)
        if rule:
            item["statut"] = "exception"
            item["raison"] = rule["raison"]
        elif item["categorie"] == "licences" and item["regle"] in (policy.get("licences_autorisees") or []):
            item["statut"] = "licence autorisée"
        elif not item["corrigeable"] and policy.get("ignorer_sans_correctif"):
            item["statut"] = "sans correctif"
        else:
            item["statut"] = "retenu"

    counts = Counter(i["severite"] for i in items if i["statut"] == "retenu")
    for level in fd.LEVELS:
        limit = policy["seuils"].get(level)
        if limit is not None and counts[level] > limit:
            problems.append(f"{counts[level]} constat(s) {level}, maximum autorisé : {limit}")

    mode = os.environ.get("GATE_MODE") or policy["mode"]
    # Seule la valeur exacte « audit » désactive le blocage.
    blocked = bool(problems) and mode != "audit"
    order = {level: i for i, level in enumerate(fd.LEVELS)}
    items.sort(key=lambda i: (i["statut"] != "retenu", order[i["severite"]], i["outil"]))
    return {
        "date": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
        "commit": os.environ.get("GITHUB_SHA", "local"),
        "etape": stage,
        "mode": mode,
        "bloque": blocked,
        "conforme": not problems,
        "problemes": problems,
        "outils": tools,
        "severites": {level: counts[level] for level in fd.LEVELS},
        "statuts": dict(Counter(i["statut"] for i in items)),
        "constats": items,
    }


def markdown(result, limit=30):
    verdict = "BLOQUÉE" if result["bloque"] else "AUTORISÉE"
    if not result["conforme"] and not result["bloque"]:
        verdict += " (mode audit : non conforme)"
    lines = [f"## Quality gate {result['etape']} : livraison {verdict}", ""]
    lines += [f"- {p}" for p in result["problemes"]] or ["Tous les seuils sont respectés."]
    lines += ["", "| Critique | Haute | Moyenne | Basse |", "|---|---|---|---|"]
    lines.append("| " + " | ".join(str(result["severites"][level]) for level in fd.LEVELS) + " |")
    kept = [i for i in result["constats"] if i["statut"] == "retenu"]
    if kept:
        lines += ["", "| Sévérité | Outil | Règle | Emplacement | Correctif |", "|---|---|---|---|---|"]
        for i in kept[:limit]:
            lines.append(
                f"| {i['severite']} | {i['outil']} | {i['regle']} | `{i['emplacement']}` | {i['correctif']} |"
            )
        if len(kept) > limit:
            lines.append(f"\n{len(kept) - limit} autres constats dans le rapport JSON.")
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("etape", choices=["statique", "final"])
    parser.add_argument("--reports", default="reports")
    parser.add_argument("--policy", default="security/policy.yaml")
    args = parser.parse_args()
    policy = yaml.safe_load(Path(args.policy).read_text(encoding="utf-8"))
    result = evaluate(policy, args.reports, args.etape)
    out = Path(args.reports)
    out.mkdir(exist_ok=True)
    (out / f"gate-{args.etape}.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=1), encoding="utf-8"
    )
    text = markdown(result)
    (out / f"gate-{args.etape}.md").write_text(text, encoding="utf-8")
    print(text)
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as handle:
            handle.write(text)
    return int(result["bloque"])


if __name__ == "__main__":
    sys.exit(main())
