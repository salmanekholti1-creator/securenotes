"""Accès PostgreSQL : une connexion par requête HTTP."""

from pathlib import Path

import psycopg
from flask import current_app, g
from psycopg.rows import dict_row


def connection():
    if "db" not in g:
        g.db = psycopg.connect(current_app.config["DATABASE_URL"], row_factory=dict_row)
    return g.db


def query(sql, params=None):
    """Exécute une requête ; renvoie les lignes s'il y en a, sinon une liste vide."""
    cur = connection().execute(sql, params)
    rows = cur.fetchall() if cur.description else []
    connection().commit()
    return rows


def close(_exc=None):
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def init_app(app):
    app.teardown_appcontext(close)
    schema = Path(__file__).with_name("schema.sql").read_text(encoding="utf-8")
    with app.app_context():
        conn = connection()
        # Verrou consultatif : plusieurs workers ou réplicas peuvent démarrer en même temps.
        conn.execute("SELECT pg_advisory_xact_lock(4207)")
        conn.execute(schema)
        conn.commit()
