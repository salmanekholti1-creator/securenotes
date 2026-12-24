"""Tests du quality gate lui-même : c'est lui qui décide, il doit être vérifié."""

import datetime as dt
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parents[2] / "scripts"))
import gate  # noqa: E402
import mttr  # noqa: E402

TODAY = dt.date(2026, 12, 23)
LEAK = {"RuleID": "aws", "Description": "clé AWS", "File": "app/x.py", "StartLine": 3}


@pytest.fixture(autouse=True)
def no_override(monkeypatch):
    monkeypatch.delenv("GATE_MODE", raising=False)


def policy(**extra):
    base = {
        "mode": "enforce",
        "seuils": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 1, "LOW": None},
        "ignorer_sans_correctif": True,
        "rapports": {"statique": ["gitleaks"]},
        "exceptions": [],
    }
    return base | extra


def exception(**extra):
    base = {
        "outil": "gitleaks",
        "regle": "aws",
        "emplacement": "app/*",
        "raison": "faux positif",
        "responsable": "equipe",
        "expire": "2027-01-15",
    }
    return base | extra


def run(tmp_path, leaks, **extra):
    (tmp_path / "gitleaks.json").write_text(json.dumps(leaks))
    return gate.evaluate(policy(**extra), tmp_path, "statique", TODAY)


def test_clean_report_passes(tmp_path):
    assert not run(tmp_path, [])["bloque"]


def test_secret_blocks(tmp_path):
    assert run(tmp_path, [LEAK])["bloque"]


def test_missing_report_blocks(tmp_path):
    assert gate.evaluate(policy(), tmp_path, "statique", TODAY)["bloque"]


def test_unreadable_report_blocks(tmp_path):
    (tmp_path / "gitleaks.json").write_text("{tronqué")
    assert gate.evaluate(policy(), tmp_path, "statique", TODAY)["bloque"]


def test_audit_mode_reports_without_blocking(tmp_path, monkeypatch):
    monkeypatch.setenv("GATE_MODE", "audit")
    result = run(tmp_path, [LEAK])
    assert not result["bloque"] and not result["conforme"]


def test_unknown_mode_still_blocks(tmp_path, monkeypatch):
    monkeypatch.setenv("GATE_MODE", "nimporte")
    assert run(tmp_path, [LEAK])["bloque"]


def test_valid_exception(tmp_path):
    assert not run(tmp_path, [LEAK], exceptions=[exception()])["bloque"]


@pytest.mark.parametrize(
    "change", [{"expire": "2026-12-01"}, {"expire": "2028-01-01"}, {"raison": ""}, {"emplacement": "autre/*"}]
)
def test_invalid_exception_blocks(tmp_path, change):
    assert run(tmp_path, [LEAK], exceptions=[exception(**change)])["bloque"]


def test_vulnerability_without_fix_does_not_block(tmp_path):
    vuln = {"VulnerabilityID": "CVE-1", "Severity": "CRITICAL", "PkgName": "p", "InstalledVersion": "1"}
    rules = policy(rapports={"statique": ["trivy-image"]})
    for fixed, blocked in (("", False), ("2", True)):
        data = {"Results": [{"Vulnerabilities": [vuln | {"FixedVersion": fixed}]}]}
        (tmp_path / "trivy-image.json").write_text(json.dumps(data))
        assert gate.evaluate(rules, tmp_path, "statique", TODAY)["bloque"] is blocked


def test_mttr():
    item = {"outil": "bandit", "regle": "B1", "emplacement": "a.py:3", "severite": "HIGH", "statut": "retenu"}
    runs = [
        {"date": "2026-12-01T10:00:00+00:00", "constats": [item], "outils": {"bandit": 1}},
        {"date": "2026-12-01T11:00:00+00:00", "constats": [], "outils": {"bandit": None}},
        {"date": "2026-12-01T14:00:00+00:00", "constats": [], "outils": {"bandit": 0}},
    ]
    assert mttr.compute(runs)["HIGH"] == {"corriges": 1, "mttr_heures": 4.0, "ouverts": 0}
