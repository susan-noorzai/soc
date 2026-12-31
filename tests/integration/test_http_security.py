"""API credential exposure and login throttling tests."""

from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from backend.core.login_rate_limit import LoginRateLimiter
from backend.main import app

LOGIN = "/api/v1/auth/login"

MARKER = "synthetic-secret-testing-marker"


@pytest.mark.parametrize(
    "payload",
    [
        {"password": MARKER},
        {
            "username": "test-user",
            "password": MARKER * 10,
        },
        {
            "username": "test-user",
            "password": MARKER,
            "role": "admin",
        },
        {
            "username": "test-user",
            "password": MARKER,
            MARKER: "unexpected-field",
        },
    ],
)
def test_login_validation_does_not_expose_values(payload):
    with TestClient(app) as client:
        response = client.post(LOGIN, json=payload)

    assert response.status_code == 422
    assert MARKER not in response.text
    assert response.headers["cache-control"] == "no-store"

    for error in response.json()["detail"]:
        assert set(error) == {"type", "loc", "msg"}


def test_malformed_json_does_not_expose_values():
    with TestClient(app) as client:
        response = client.post(
            LOGIN,
            content='{"password":"' + MARKER,
            headers={"Content-Type": "application/json"},
        )

    assert response.status_code == 422
    assert MARKER not in response.text


def test_admin_validation_does_not_expose_password(admin_client):
    response = admin_client.post(
        "/api/v1/users",
        json={
            "username": "invalid username",
            "email": "invalid-email",
            "password": MARKER,
            "role": "viewer",
        },
    )

    assert response.status_code == 422
    assert MARKER not in response.text


def test_api_login_throttling(monkeypatch):
    limiter = LoginRateLimiter(
        account_limit=2,
        ip_limit=10,
    )

    monkeypatch.setattr(
        app.state,
        "login_rate_limiter",
        limiter,
        raising=False,
    )

    payload = {
        "username": f"missing-{uuid4().hex}",
        "password": MARKER,
    }

    with TestClient(app) as client:
        for _ in range(2):
            response = client.post(LOGIN, json=payload)
            assert response.status_code == 401
            assert response.headers["cache-control"] == "no-store"

        response = client.post(LOGIN, json=payload)

    assert response.status_code == 429
    assert int(response.headers["retry-after"]) > 0
    assert response.headers["cache-control"] == "no-store"
    assert MARKER not in response.text


def test_unauthenticated_response_headers():
    with TestClient(app) as client:
        response = client.get("/api/v1/auth/me")

    assert response.status_code == 401
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["www-authenticate"] == "Bearer"


def test_authenticated_response_headers(viewer_client):
    response = viewer_client.get("/api/v1/auth/me")

    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-content-type-options"] == "nosniff"
