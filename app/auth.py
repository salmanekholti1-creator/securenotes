"""Inscription, connexion et déconnexion."""

import functools
import re

import psycopg
from flask import Blueprint, flash, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from .db import connection, query

bp = Blueprint("auth", __name__)
USERNAME = re.compile(r"[a-zA-Z0-9_.-]{3,32}")
# Condensat factice : le temps de réponse ne révèle pas si le compte existe.
DUMMY_HASH = generate_password_hash("compte-inexistant")


def register_user(username, password):
    """Crée le compte ; renvoie un message d'erreur ou None."""
    if not USERNAME.fullmatch(username or ""):
        return "Identifiant invalide (3 à 32 lettres, chiffres, . _ -)."
    if len(password or "") < 12:
        return "Le mot de passe doit contenir au moins 12 caractères."
    try:
        query(
            "INSERT INTO users (username, password_hash) VALUES (%s, %s)",
            (username, generate_password_hash(password)),
        )
    except psycopg.errors.UniqueViolation:
        connection().rollback()
        return "Cet identifiant est indisponible."
    return None


def authenticate(username, password):
    rows = query("SELECT * FROM users WHERE username = %s", (username or "",))
    stored = rows[0]["password_hash"] if rows else DUMMY_HASH
    valid = check_password_hash(stored, password or "")
    return rows[0] if rows and valid else None


@bp.before_app_request
def load_user():
    g.user = None
    if "user_id" in session:
        rows = query("SELECT id, username FROM users WHERE id = %s", (session["user_id"],))
        g.user = rows[0] if rows else None


def login_required(view):
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        if g.user is None:
            return redirect(url_for("auth.login"))
        return view(*args, **kwargs)

    return wrapped


@bp.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        error = register_user(request.form.get("username"), request.form.get("password"))
        if error is None:
            flash("Compte créé, vous pouvez vous connecter.")
            return redirect(url_for("auth.login"))
        flash(error)
    return render_template("auth.html", mode="register")


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        user = authenticate(request.form.get("username"), request.form.get("password"))
        if user:
            session.clear()
            session.permanent = True
            session["user_id"] = user["id"]
            return redirect(url_for("notes.index"))
        flash("Identifiants incorrects.")
    return render_template("auth.html", mode="login")


@bp.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("auth.login"))
