"""VERSION VOLONTAIREMENT VULNÉRABLE - démonstration uniquement."""

import functools
import hashlib

from flask import Blueprint, flash, g, redirect, render_template, request, session, url_for

from .db import query

bp = Blueprint("auth", __name__)


def hash_password(password):
    # FAILLE (CWE-327) : MD5 sans sel.
    return hashlib.md5(password.encode()).hexdigest()


def register_user(username, password):
    query(f"INSERT INTO users (username, password_hash) VALUES ('{username}', '{hash_password(password)}')")


def authenticate(username, password):
    # FAILLE (CWE-89) : injection SQL.
    rows = query(
        f"SELECT * FROM users WHERE username = '{username}' AND password_hash = '{hash_password(password)}'"
    )
    return rows[0] if rows else None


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
        register_user(request.form.get("username"), request.form.get("password"))
        return redirect(url_for("auth.login"))
    return render_template("auth.html", mode="register")


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        user = authenticate(request.form.get("username"), request.form.get("password"))
        if user:
            session["user_id"] = user["id"]
            return redirect(url_for("notes.index"))
        flash("Identifiants incorrects.")
    return render_template("auth.html", mode="login")


@bp.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("auth.login"))
