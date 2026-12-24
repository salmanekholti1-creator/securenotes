"""Écrit le résultat des tests de sécurité en JSON pour le quality gate."""

import json
import os
from pathlib import Path

results = {}


def pytest_runtest_logreport(report):
    if report.when == "call" or report.failed:
        results[report.nodeid] = "echec" if report.failed else results.get(report.nodeid, report.outcome)


def pytest_sessionfinish():
    if os.environ.get("RAPPORT_SECURITE"):
        Path(os.environ["RAPPORT_SECURITE"]).write_text(json.dumps(results, indent=1), encoding="utf-8")
