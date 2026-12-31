"""Persistent JWT logout security tests."""

from uuid import UUID

from fastapi.testclient import TestClient

from backend.core.security import (
    create_access_token,
    decode_access_token,
)
from backend.main import app
from database.connection import SessionLocal
from database.user_models import RevokedAccessToken


def test_logout_revokes_current_token(client_factory):
    client, user_id = client_factory("viewer")

    token = client.headers["Authorization"].split()[1]
    claims = decode_access_token(token)

    assert client.get("/api/v1/auth/me").status_code == 200

    response = client.post("/api/v1/auth/logout")

    assert response.status_code == 204
    assert client.get("/api/v1/auth/me").status_code == 401

    with SessionLocal() as session:
        record = session.get(
            RevokedAccessToken,
            UUID(claims["jti"]),
        )

        assert record is not None
        assert record.user_id == user_id


def test_logout_preserves_other_tokens(client_factory):
    client, user_id = client_factory("viewer")

    second = {"Authorization": f"Bearer {create_access_token(str(user_id))}"}

    assert client.post("/api/v1/auth/logout").status_code == 204

    assert (
        client.get(
            "/api/v1/auth/me",
            headers=second,
        ).status_code
        == 200
    )


def test_anonymous_logout_rejected():
    with TestClient(app) as client:
        response = client.post("/api/v1/auth/logout")

    assert response.status_code == 401


def test_revoked_token_cannot_be_reused(client_factory):
    client, _ = client_factory("viewer")

    assert client.post("/api/v1/auth/logout").status_code == 204
    assert client.post("/api/v1/auth/logout").status_code == 401
    assert client.get("/api/v1/events").status_code == 401
