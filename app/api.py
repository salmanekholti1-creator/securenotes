"""API JSON v1, authentifiée par jeton Bearer signé et limité dans le temps."""

import functools
import re
import socket

import yaml
from flask import Blueprint, current_app, g, jsonify, request
from itsdangerous import BadSignature, URLSafeTimedSerializer

from .auth import authenticate
from .notes import create_note, get_note, search_notes

bp = Blueprint("api", __name__, url_prefix="/api/v1")
TOKEN_TTL = 3600
HOSTNAME = re.compile(r"[a-zA-Z0-9]([a-zA-Z0-9.-]{0,251}[a-zA-Z0-9])?")


def serializer():
    return URLSafeTimedSerializer(current_app.config["SECRET_KEY"], salt="api-token")


def token_required(view):
    @functools.wraps(view)
    def wrapped(*args, **kwargs):
        scheme, _, token = request.headers.get("Authorization", "").partition(" ")
        try:
            g.api_user = serializer().loads(token, max_age=TOKEN_TTL)
        except BadSignature:
            return jsonify(error="jeton absent, invalide ou expiré"), 401
        if scheme != "Bearer":
            return jsonify(error="schéma d'authentification non pris en charge"), 401
        return view(*args, **kwargs)

    return wrapped


@bp.post("/token")
def token():
    data = request.get_json(silent=True) or {}
    user = authenticate(str(data.get("username", "")), str(data.get("password", "")))
    if user is None:
        return jsonify(error="identifiants incorrects"), 401
    return jsonify(token=serializer().dumps(user["id"]), expires_in=TOKEN_TTL)


@bp.get("/notes")
@token_required
def list_notes():
    return jsonify(search_notes(g.api_user, request.args.get("q", "")))


@bp.post("/notes")
@token_required
def add_note():
    data = request.get_json(silent=True) or {}
    note = create_note(g.api_user, str(data.get("title", "")), str(data.get("body", "")))
    return (jsonify(note), 201) if note else (jsonify(error="titre invalide"), 400)


@bp.get("/notes/<int:note_id>")
@token_required
def read_note(note_id):
    note = get_note(note_id, g.api_user)
    return jsonify(note) if note else (jsonify(error="introuvable"), 404)


@bp.post("/notes/import")
@token_required
def import_notes():
    """Importe une liste YAML de notes : [{title: ..., body: ...}]."""
    try:
        items = yaml.safe_load(request.get_data(as_text=True))
    except yaml.YAMLError:
        return jsonify(error="YAML invalide"), 400
    if not isinstance(items, list) or not all(isinstance(i, dict) for i in items):
        return jsonify(error="une liste de notes est attendue"), 400
    created = [create_note(g.api_user, str(i.get("title", "")), str(i.get("body", ""))) for i in items]
    return jsonify(imported=sum(n is not None for n in created)), 201


@bp.get("/tools/resolve")
@token_required
def resolve():
    """Diagnostic réseau : résolution DNS sans passer par un shell."""
    host = request.args.get("host", "")
    if not HOSTNAME.fullmatch(host):
        return jsonify(error="nom d'hôte invalide"), 400
    try:
        return jsonify(host=host, address=socket.gethostbyname(host))
    except OSError:
        return jsonify(error="résolution impossible"), 404
