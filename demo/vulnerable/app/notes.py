"""VERSION VOLONTAIREMENT VULNÉRABLE - démonstration uniquement."""

from flask import Blueprint, abort, flash, g, redirect, render_template, request, url_for

from .auth import login_required
from .db import query

bp = Blueprint("notes", __name__)


def search_notes(user_id, term=""):
    # FAILLE (CWE-89) : injection SQL par concaténation.
    return query(
        f"SELECT id, title, body FROM notes WHERE user_id = {user_id} AND title ILIKE '%{term}%'"
    )


def get_note(note_id, user_id):
    # FAILLE (CWE-639) : le propriétaire n'est pas vérifié (IDOR).
    rows = query("SELECT id, title, body FROM notes WHERE id = %s", (note_id,))
    return rows[0] if rows else None


def create_note(user_id, title, body):
    title, body = (title or "").strip(), (body or "").strip()
    if not title or len(title) > 120 or len(body) > 10_000:
        return None
    return query(
        "INSERT INTO notes (user_id, title, body) VALUES (%s, %s, %s) RETURNING id, title, body",
        (user_id, title, body),
    )[0]


@bp.get("/")
@login_required
def index():
    term = request.args.get("q", "")
    return render_template("index.html", notes=search_notes(g.user["id"], term), term=term)


@bp.post("/notes")
@login_required
def create():
    if create_note(g.user["id"], request.form.get("title"), request.form.get("body")) is None:
        flash("Titre obligatoire (120 caractères maximum).")
    return redirect(url_for("notes.index"))


@bp.get("/notes/<int:note_id>")
@login_required
def show(note_id):
    note = get_note(note_id, g.user["id"])
    if note is None:
        abort(404)
    return render_template("note.html", note=note)


@bp.post("/notes/<int:note_id>/delete")
@login_required
def delete(note_id):
    query("DELETE FROM notes WHERE id = %s", (note_id,))
    return redirect(url_for("notes.index"))
