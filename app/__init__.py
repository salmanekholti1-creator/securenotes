"""SecureNotes : application de démonstration du PFA DevSecOps (web + API + PostgreSQL)."""

import os
from datetime import timedelta

from flask import Flask, jsonify, render_template
from flask.json.provider import DefaultJSONProvider
from flask_wtf.csrf import CSRFProtect
from prometheus_client import CONTENT_TYPE_LATEST, Counter, generate_latest

from . import db

csrf = CSRFProtect()
REQUESTS = Counter("securenotes_http_requests_total", "Requêtes HTTP", ["status"])

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; img-src 'self'; style-src 'self'; script-src 'none'; "
        "object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    "Cross-Origin-Embedder-Policy": "require-corp",
}


class SafeJSON(DefaultJSONProvider):
    """Échappe < > & dans le JSON : une réponse affichée par erreur en HTML reste inoffensive."""

    def dumps(self, obj, **kwargs):
        text = super().dumps(obj, **kwargs)
        return text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def create_app(test_config=None):
    app = Flask(__name__)
    app.json = SafeJSON(app)
    app.config.update(
        # Aucun secret par défaut : l'application refuse de démarrer sans configuration.
        SECRET_KEY=os.environ.get("SECRET_KEY", ""),
        DATABASE_URL=os.environ.get("DATABASE_URL", ""),
        MAX_CONTENT_LENGTH=256 * 1024,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "true").lower() == "true",
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
    )
    app.config.update(test_config or {})
    if len(app.config["SECRET_KEY"]) < 32:
        raise RuntimeError("SECRET_KEY absente ou trop courte (32 caractères minimum)")

    csrf.init_app(app)
    db.init_app(app)

    from . import api, auth, notes

    app.register_blueprint(auth.bp)
    app.register_blueprint(notes.bp)
    app.register_blueprint(api.bp)
    csrf.exempt(api.bp)  # l'API s'authentifie par jeton Bearer, jamais par cookie

    @app.after_request
    def harden(response):
        for name, value in SECURITY_HEADERS.items():
            response.headers.setdefault(name, value)
        if response.mimetype == "text/html":
            response.headers["Cache-Control"] = "no-store"
        REQUESTS.labels(status=str(response.status_code)).inc()
        return response

    @app.get("/healthz")
    def healthz():
        db.query("SELECT 1 AS ok")
        return jsonify(status="ok")

    @app.get("/metrics")
    def metrics():
        return generate_latest(), 200, {"Content-Type": CONTENT_TYPE_LATEST}

    @app.errorhandler(400)
    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(500)
    def error(exc):
        code = getattr(exc, "code", 500)
        return render_template("error.html", code=code), code

    return app
