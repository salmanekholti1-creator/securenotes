"""Lit les rapports bruts des scanners et les convertit en une liste de constats homogènes."""

import json
from pathlib import Path

LEVELS = ["CRITICAL", "HIGH", "MEDIUM", "LOW"]


def finding(tool, category, rule, severity, title, location, fix="", fixable=True):
    severity = severity.upper()
    return {
        "outil": tool,
        "categorie": category,
        "regle": rule,
        "severite": severity if severity in LEVELS else "LOW",
        "titre": " ".join(str(title).split())[:160],
        "emplacement": location,
        "correctif": fix,
        "corrigeable": fixable,
    }


def gitleaks(data):
    for r in data or []:
        # La valeur du secret n'est jamais recopiée dans les rapports.
        yield finding(
            "gitleaks", "secrets", r["RuleID"], "CRITICAL", r["Description"], f"{r['File']}:{r['StartLine']}"
        )


def semgrep(data):
    if data.get("errors") and not data.get("paths", {}).get("scanned"):
        raise ValueError("semgrep n'a analysé aucun fichier")
    levels = {
        "CRITICAL": "CRITICAL",
        "ERROR": "HIGH",
        "HIGH": "HIGH",
        "WARNING": "MEDIUM",
        "MEDIUM": "MEDIUM",
    }
    for r in data["results"]:
        severity = levels.get(r["extra"]["severity"], "LOW")
        rule = r["check_id"].split(".")[-1]
        yield finding(
            "semgrep", "sast", rule, severity, r["extra"]["message"], f"{r['path']}:{r['start']['line']}"
        )


def bandit(data):
    for r in data["results"]:
        yield finding(
            "bandit",
            "sast",
            r["test_id"],
            r["issue_severity"],
            r["issue_text"],
            f"{r['filename'].removeprefix('./')}:{r['line_number']}",
        )


def hadolint(data):
    levels = {"error": "HIGH", "warning": "MEDIUM"}
    for r in data:
        yield finding(
            "hadolint",
            "conteneur",
            r["code"],
            levels.get(r["level"], "LOW"),
            r["message"],
            f"{r['file']}:{r['line']}",
        )


def zizmor(data):
    for r in data:
        place = r["locations"][0]["symbolic"]["key"].get("Local", {}).get("given_path", "?")
        yield finding("zizmor", "pipeline", r["ident"], r["determinations"]["severity"], r["desc"], place)


def trivy_vulns(tool, category):
    def parse(data):
        for result in data.get("Results") or []:
            for v in result.get("Vulnerabilities") or []:
                fixed = v.get("FixedVersion", "")
                yield finding(
                    tool,
                    category,
                    v["VulnerabilityID"],
                    v["Severity"],
                    v.get("Title", v["VulnerabilityID"]),
                    f"{v['PkgName']}@{v['InstalledVersion']}",
                    fixed,
                    bool(fixed),
                )

    return parse


def trivy_config(data):
    for result in data.get("Results") or []:
        for m in result.get("Misconfigurations") or []:
            if m["Status"] == "FAIL":
                line = m.get("CauseMetadata", {}).get("StartLine", 0)
                yield finding(
                    "trivy-config",
                    "iac",
                    m["ID"],
                    m["Severity"],
                    m["Title"],
                    f"{result['Target']}:{line}",
                )


def trivy_licences(data):
    for result in data.get("Results") or []:
        for item in result.get("Licenses") or []:
            if item["Severity"] == "LOW":  # licences permissives (MIT, BSD, Apache)
                continue
            yield finding(
                "trivy-licences",
                "licences",
                item["Name"],
                item["Severity"],
                f"Licence {item['Name']} ({item['Category']})",
                item.get("PkgName") or item.get("FilePath", "?"),
            )


def checkov(data):
    for block in data if isinstance(data, list) else [data]:
        for r in block.get("results", {}).get("failed_checks", []):
            # La version libre de Checkov ne fournit pas de sévérité : MEDIUM par convention.
            yield finding(
                "checkov",
                "iac",
                r["check_id"],
                "MEDIUM",
                r["check_name"],
                f"{r['file_path'].lstrip('/')}:{r['resource']}",
            )


def zap(data):
    levels = {"3": "HIGH", "2": "MEDIUM", "1": "LOW"}
    for site in data["site"]:
        for alert in site["alerts"]:
            if alert["riskcode"] in levels and alert["confidence"] != "0":
                uri = alert["instances"][0]["uri"] if alert["instances"] else site["@name"]
                yield finding(
                    "zap", "dast", alert["pluginid"], levels[alert["riskcode"]], alert["alert"], uri
                )


def security_tests(data):
    if not data:
        raise ValueError("aucun test de sécurité exécuté")
    for test, outcome in data.items():
        if outcome != "passed":
            path, _, name = test.partition("::")
            yield finding("tests-securite", "tests", name, "HIGH", f"Attaque réussie : {name}", path)


PARSERS = {
    "gitleaks": gitleaks,
    "semgrep": semgrep,
    "bandit": bandit,
    "hadolint": hadolint,
    "zizmor": zizmor,
    "trivy-deps": trivy_vulns("trivy-deps", "sca"),
    "trivy-image": trivy_vulns("trivy-image", "conteneur"),
    "trivy-config": trivy_config,
    "trivy-licences": trivy_licences,
    "checkov": checkov,
    "zap": zap,
    "tests-securite": security_tests,
}


def load(name, reports):
    """Renvoie les constats d'un outil ; lève une exception si le rapport manque ou est illisible."""
    source = json.loads((Path(reports) / f"{name}.json").read_text(encoding="utf-8"))
    return list(PARSERS[name](source))


def fingerprint(item):
    """Identité stable d'un constat, sans numéro de ligne (il change à chaque commit)."""
    place, _, last = item["emplacement"].rpartition(":")
    if not last.isdigit():
        place = item["emplacement"]
    return f"{item['outil']}|{item['regle']}|{place}"
