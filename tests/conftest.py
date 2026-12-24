import os
import uuid

import pytest

from app import create_app

PASSWORD = "Mot-de-passe-de-test-1"


@pytest.fixture(scope="session")
def app():
    return create_app(
        {
            "TESTING": True,
            "SECRET_KEY": "cle-de-test-uniquement-" + "x" * 16,
            "DATABASE_URL": os.environ["DATABASE_URL"],
            "WTF_CSRF_ENABLED": False,
            "SESSION_COOKIE_SECURE": False,
        }
    )


@pytest.fixture
def account(app):
    """Crée un utilisateur connecté (web) et son jeton d'API."""

    def make():
        client, name = app.test_client(), f"user-{uuid.uuid4().hex[:8]}"
        creds = {"username": name, "password": PASSWORD}
        client.post("/register", data=creds)
        client.post("/login", data=creds)
        token = client.post("/api/v1/token", json=creds).get_json()["token"]
        return client, {"Authorization": f"Bearer {token}"}, name

    return make
