"""Tests fonctionnels : ils passent AUSSI sur la version vulnérable.

C'est le cœur de la démonstration : un pipeline CI classique reste vert alors que
l'application est exploitable.
"""


def test_health_and_metrics(app):
    client = app.test_client()
    assert client.get("/healthz").get_json() == {"status": "ok"}
    assert b"securenotes_http_requests_total" in client.get("/metrics").data


def test_login_is_required(app):
    response = app.test_client().get("/")
    assert response.status_code == 302
    assert "/login" in response.headers["Location"]


def test_web_note_lifecycle(account):
    client, _, name = account()
    client.post("/notes", data={"title": "Courses", "body": "pain, lait"})
    page = client.get("/?q=Cour").get_data(as_text=True)
    assert "Courses" in page and name in page
    note_id = page.split("/notes/")[1].split('"')[0]
    assert "pain, lait" in client.get(f"/notes/{note_id}").get_data(as_text=True)
    client.post(f"/notes/{note_id}/delete")
    assert "Courses" not in client.get("/").get_data(as_text=True)


def test_wrong_password_is_rejected(app, account):
    _, _, name = account()
    page = app.test_client().post("/login", data={"username": name, "password": "faux"})
    assert "Identifiants incorrects" in page.get_data(as_text=True)


def test_api_create_list_read(account):
    client, auth, _ = account()
    note = client.post("/api/v1/notes", json={"title": "API", "body": "ok"}, headers=auth).get_json()
    assert [n["id"] for n in client.get("/api/v1/notes", headers=auth).get_json()] == [note["id"]]
    assert client.get(f"/api/v1/notes/{note['id']}", headers=auth).get_json()["body"] == "ok"


def test_api_yaml_import(account):
    client, auth, _ = account()
    payload = "- {title: Un, body: a}\n- {title: Deux, body: b}\n"
    assert client.post("/api/v1/notes/import", data=payload, headers=auth).get_json() == {"imported": 2}


def test_api_resolve(account):
    client, auth, _ = account()
    result = client.get("/api/v1/tools/resolve?host=localhost", headers=auth).get_json()
    assert result["host"] == "localhost"
