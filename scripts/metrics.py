"""Produit les métriques DevSecOps : format Prometheus et tableau de bord HTML autonome."""

import html
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from findings import LEVELS  # noqa: E402

COLORS = {"CRITICAL": "#8c1d18", "HIGH": "#c4501b", "MEDIUM": "#b98900", "LOW": "#5b6875"}
STYLE = """
body{margin:0;background:#f3f6f8;color:#17212b;font:15px/1.5 system-ui,sans-serif}
main{max-width:1000px;margin:auto;padding:24px 16px}h1{font-size:1.5rem;margin:0}h2{font-size:1.1rem}
section{
background:#fff;border:1px solid #d5dce3;border-radius:8px;padding:16px 20px;margin-top:16px;
overflow-x:auto}
.tuiles{display:grid;
grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:12px}
.tuiles b{display:block;font-size:1.7rem;line-height:1.2}
table{border-collapse:collapse;width:100%}
th,td{text-align:left;padding:6px 10px 6px 0;border-bottom:1px solid #e6ebef}
td.n{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
.barre{height:12px;background:#0b6e4f;border-radius:2px;min-width:2px}.ko{color:#8c1d18}.ok{color:#0b6e4f}
"""


def esc(value):
    return html.escape(str(value))


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else None


def main(reports):
    gate = read_json(reports / "gate-final.json") or read_json(reports / "gate-statique.json")
    if gate is None:
        sys.exit("Aucun résultat de quality gate : exécuter d'abord scripts/ci.sh gate.")
    steps = sorted((read_json(p) for p in (reports / "durees").glob("*.json")), key=lambda s: s["debut"])
    coverage = None
    if (reports / "couverture.xml").exists():
        match = re.search(r'line-rate="([0-9.]+)"', (reports / "couverture.xml").read_text(encoding="utf-8"))
        coverage = round(float(match.group(1)) * 100, 1) if match else None
    total = round(sum(s["secondes"] for s in steps), 1)

    prom = ["# TYPE devsecops_constats gauge"]
    prom += [f'devsecops_constats{{severite="{k}"}} {v}' for k, v in gate["severites"].items()]
    prom += ["# TYPE devsecops_etape_secondes gauge"]
    prom += [f'devsecops_etape_secondes{{etape="{s["etape"]}"}} {s["secondes"]}' for s in steps]
    prom += ["# TYPE devsecops_livraison_bloquee gauge", f"devsecops_livraison_bloquee {int(gate['bloque'])}"]
    if coverage is not None:
        prom += ["# TYPE devsecops_couverture_tests_pourcent gauge"]
        prom += [f"devsecops_couverture_tests_pourcent {coverage}"]
    (reports / "metriques.prom").write_text("\n".join(prom) + "\n", encoding="utf-8")

    tiles = "".join(
        f'<div><b style="color:{COLORS[k]}">{gate["severites"][k]}</b>{label}</div>'
        for k, label in zip(LEVELS, ["critiques", "hautes", "moyennes", "basses"], strict=True)
    )
    tiles += f"<div><b>{total:.0f} s</b>temps cumulé des étapes</div>"
    if coverage is not None:
        tiles += f"<div><b>{coverage:.0f} %</b>couverture des tests</div>"
    longest = max((s["secondes"] for s in steps), default=1) or 1
    bars = "".join(
        f"<tr><td>{esc(s['etape'])}</td><td class=n>{s['secondes']:.1f} s</td><td style='width:60%'>"
        f"<div class=barre style='width:{100 * s['secondes'] / longest:.1f}%'></div></td></tr>"
        for s in steps
    )
    rows = "".join(
        f"<tr><td style='color:{COLORS[i['severite']]}'>{i['severite']}</td><td>{esc(i['outil'])}</td>"
        f"<td>{esc(i['regle'])}</td><td>{esc(i['titre'])}</td>"
        f"<td>{esc(i['emplacement'])}</td><td>{esc(i['statut'])}</td></tr>"
        for i in gate["constats"][:200]
    )
    verdict = "Livraison bloquée" if gate["bloque"] else "Livraison autorisée"
    problems = "".join(f"<li>{esc(p)}</li>" for p in gate["problemes"]) or "<li>Seuils respectés</li>"
    page = f"""<!doctype html><html lang=fr><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<title>Tableau de bord DevSecOps</title><style>{STYLE}</style><main>
<h1>Tableau de bord DevSecOps</h1><p>Commit {esc(gate["commit"][:12])}, {gate["date"]}</p>
<section><h2 class={"ko" if gate["bloque"] else "ok"}>{verdict}</h2><ul>{problems}</ul></section>
<section><div class=tuiles>{tiles}</div></section>
<section><h2>Durée des étapes</h2><table>{bars}</table></section>
<section><h2>Constats ({len(gate["constats"])}, 200 affichés au maximum)</h2><table>
<tr><th>Sévérité<th>Outil<th>Règle<th>Description<th>Emplacement<th>Statut</tr>{rows}</table></section></main></html>"""
    (reports / "tableau-de-bord.html").write_text(page, encoding="utf-8")
    print(f"{verdict} ; temps cumulé {total} s ; rapport : {reports / 'tableau-de-bord.html'}")


if __name__ == "__main__":
    main(Path(sys.argv[1] if len(sys.argv) > 1 else "reports"))
