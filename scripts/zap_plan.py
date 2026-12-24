"""Prépare un scan OWASP ZAP authentifié : crée un compte jetable et génère le plan d'automatisation.

Sans authentification, ZAP ne verrait que la page de connexion.
"""

import http.client
import json
import re
import secrets
import sys
import urllib.parse
from pathlib import Path

import yaml

CSRF = re.compile(r'name="csrf_token" value="([^"]+)"')


class Browser:
    """Client HTTP minimal ; il conserve les cookies « Secure » car la préproduction est en HTTP."""

    def __init__(self, url):
        self.host = urllib.parse.urlsplit(url).netloc
        self.cookies = {}

    def call(self, method, path, body=None, content_type="application/x-www-form-urlencoded"):
        conn = http.client.HTTPConnection(self.host, timeout=15)
        conn.request(method, path, body, {"Cookie": self.cookie(), "Content-Type": content_type})
        response = conn.getresponse()
        for header in response.headers.get_all("Set-Cookie") or []:
            name, _, value = header.split(";")[0].partition("=")
            self.cookies[name] = value
        return response.status, response.read().decode()

    def cookie(self):
        return "; ".join(f"{k}={v}" for k, v in self.cookies.items())

    def form(self, page, action, **fields):
        """Lit le jeton CSRF de la page puis envoie le formulaire."""
        token = CSRF.search(self.call("GET", page)[1])
        if token:
            fields["csrf_token"] = token.group(1)
        return self.call("POST", action, urllib.parse.urlencode(fields))


def header_rule(name, value):
    return {
        "description": name,
        "matchType": "req_header",
        "matchString": name,
        "replacementString": value,
    }


def main(url, output):
    user, password = f"zap-{secrets.token_hex(4)}", secrets.token_urlsafe(18)
    browser = Browser(url)
    browser.form("/register", "/register", username=user, password=password)
    status, _ = browser.form("/login", "/login", username=user, password=password)
    if status != 302:
        sys.exit("Connexion du compte de test impossible : scan annulé.")
    credentials = json.dumps({"username": user, "password": password})
    _, body = browser.call("POST", "/api/v1/token", credentials, "application/json")
    token = json.loads(body)["token"]
    # Une note existante donne au robot une page de détail à analyser.
    browser.form("/", "/notes", title="Note de test", body="contenu")

    work = Path(output).parent
    openapi = Path("docs/openapi.yaml").read_text(encoding="utf-8")
    (work / "openapi.yaml").write_text(openapi, encoding="utf-8")
    context = {
        "name": "securenotes",
        "urls": [url],
        "includePaths": [f"{url}.*"],
        "excludePaths": [f"{url}/logout.*", f"{url}/metrics.*"],
    }
    rules = [header_rule("Cookie", browser.cookie()), header_rule("Authorization", f"Bearer {token}")]
    report = {"reportDir": "/zap/wrk", "reportTitle": "SecureNotes - DAST"}
    jobs = [
        {"type": "replacer", "parameters": {"deleteAllRules": True}, "rules": rules},
        {
            "type": "openapi",
            "parameters": {"apiFile": "/zap/wrk/openapi.yaml", "targetUrl": url, "context": "securenotes"},
        },
        {"type": "spider", "parameters": {"context": "securenotes", "url": url, "maxDuration": 2}},
        {"type": "passiveScan-wait", "parameters": {"maxDuration": 2}},
        {
            "type": "activeScan",
            "parameters": {
                "context": "securenotes",
                "maxScanDurationInMins": 8,
                "maxRuleDurationInMins": 2,
                "threadPerHost": 4,
            },
        },
        {"type": "report", "parameters": report | {"template": "traditional-json", "reportFile": "zap.json"}},
        {"type": "report", "parameters": report | {"template": "modern", "reportFile": "zap.html"}},
    ]
    plan = {"env": {"contexts": [context], "parameters": {"failOnError": True}}, "jobs": jobs}
    Path(output).write_text(yaml.safe_dump(plan, allow_unicode=True, sort_keys=False), encoding="utf-8")


if __name__ == "__main__":
    main(sys.argv[1].rstrip("/"), sys.argv[2])
