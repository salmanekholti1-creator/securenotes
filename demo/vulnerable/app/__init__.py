"""VERSION VOLONTAIREMENT VULNÉRABLE - démonstration uniquement."""

import os

from flask import Flask, jsonify
from prometheus_client import CONTENT_TYPE_LATEST, Counter, generate_latest

from . import db

REQUESTS = Counter("securenotes_http_requests_total", "Requêtes HTTP", ["status"])

# FAILLE (CWE-798) : identifiants en dur. Les valeurs factices sont générées
# par demo/appliquer.sh, aucune clé (même fausse) n'est stockée dans le dépôt.
AWS_ACCESS_KEY_ID = "__FAUSSE_CLE_AWS__"
SECRET_KEY = "__FAUX_SECRET__"


def create_app(test_config=None):
    app = Flask(__name__)
    app.config.update(SECRET_KEY=SECRET_KEY, DATABASE_URL=os.environ.get("DATABASE_URL", ""))
    app.config.update(test_config or {})
    db.init_app(app)

    from . import api, auth, notes

    app.register_blueprint(auth.bp)
    app.register_blueprint(notes.bp)
    app.register_blueprint(api.bp)

    # FAILLE : aucun en-tête de sécurité, aucune protection CSRF.
    @app.after_request
    def count(response):
        REQUESTS.labels(status=str(response.status_code)).inc()
        return response

    @app.get("/healthz")
    def healthz():
        return jsonify(status="ok")

    @app.get("/metrics")
    def metrics():
        return generate_latest(), 200, {"Content-Type": CONTENT_TYPE_LATEST}

    return app
