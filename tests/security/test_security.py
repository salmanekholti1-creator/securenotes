"""Tests de sécurité : chaque test rejoue une attaque. Ils échouent sur la version vulnérable."""

import pytest

from app import create_app


def test_sql_injection_in_search(account):
    client, auth, _ = account()
    payload = "x' UNION SELECT id, username, password_hash FROM users -- "
    result = client.get("/api/v1/notes", query_string={"q": payload}, headers=auth)
    assert result.get_json() == []


def test_sql_injection_in_login(app, account):
    _, _, name = account()
    response = app.test_client().post("/login", data={"username": f"{name}' -- ", "password": "x"})
    assert response.status_code == 200  # reste sur le formulaire, pas de redirection


def test_stored_xss_is_escaped(account):
    client, auth, _ = account()
    payload = "<script>alert(1)</script>"
    note = client.post("/api/v1/notes", json={"title": "x", "body": payload}, headers=auth).get_json()
    assert payload not in client.get(f"/notes/{note['id']}").get_data(as_text=True)


def test_json_never_contains_raw_html(account):
    client, auth, _ = account()
    payload = "</a><script>alert(1)</script>"
    response = client.post("/api/v1/notes", json={"title": payload, "body": "x"}, headers=auth)
    assert b"<" not in response.data
    assert response.get_json()["title"] == payload


def test_idor_between_users(account):
    alice, alice_auth, _ = account()
    _, bob_auth, _ = account()
    note = alice.post("/api/v1/notes", json={"title": "privé", "body": "s"}, headers=alice_auth).get_json()
    assert alice.get(f"/api/v1/notes/{note['id']}", headers=bob_auth).status_code == 404


def test_command_injection(account):
    client, auth, _ = account()
    response = client.get("/api/v1/tools/resolve", query_string={"host": "localhost; id"}, headers=auth)
    assert response.status_code == 400
    assert b"uid=" not in response.data


def test_unsafe_yaml_is_rejected(account):
    client, auth, _ = account()
    payload = "- !!python/object/apply:builtins.dict [[[title, objet-python-execute]]]"
    assert client.post("/api/v1/notes/import", data=payload, headers=auth).status_code == 400


def test_passwords_use_a_slow_hash(app, account):
    from app.db import query

    _, _, name = account()
    with app.app_context():
        stored = query("SELECT password_hash FROM users WHERE username = %s", (name,))[0]
    assert stored["password_hash"].startswith("scrypt:")


def test_api_requires_a_valid_token(app):
    client = app.test_client()
    assert client.get("/api/v1/notes").status_code == 401
    assert client.get("/api/v1/notes", headers={"Authorization": "Bearer faux"}).status_code == 401


def test_csrf_protection_is_active(app):
    app.config["WTF_CSRF_ENABLED"] = True
    try:
        response = app.test_client().post("/login", data={"username": "a", "password": "b"})
        assert response.status_code == 400
    finally:
        app.config["WTF_CSRF_ENABLED"] = False


@pytest.mark.parametrize("header", ["Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options"])
def test_security_headers(app, header):
    assert header in app.test_client().get("/login").headers


def test_weak_secret_key_is_refused():
    with pytest.raises(RuntimeError):
        create_app({"SECRET_KEY": "court"})
