"""Authentication API integration tests."""

from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy.exc import SQLAlchemyError

from backend.core.security import (
    decode_access_token,
    hash_password,
)
from backend.core.security_config import get_security_settings
from backend.routers.auth import router
from database.connection import get_db

TEST_PASSWORD = "Test-password-123!"


@pytest.fixture
def auth_context(monkeypatch):
    monkeypatch.setenv(
        "JWT_SECRET_KEY",
        "test-only-authentication-key-" * 3,
    )
    monkeypatch.setenv("JWT_ACCESS_TOKEN_MINUTES", "15")

    session = MagicMock()

    user = SimpleNamespace(
        user_id=uuid4(),
        username="analyst",
        password_hash=hash_password(TEST_PASSWORD),
        is_active=True,
        auth_version=0,
        last_login_at=None,
    )

    session.scalar.return_value = user

    app = FastAPI()
    app.include_router(router)
    app.dependency_overrides[get_db] = lambda: session

    with TestClient(app) as client:
        yield client, session, user


def test_successful_login(auth_context):
    client, session, user = auth_context

    response = client.post(
        "/api/v1/auth/login",
        json={
            "username": "analyst",
            "password": TEST_PASSWORD,
        },
    )

    assert response.status_code == 200

    data = response.json()

    assert data["token_type"] == "bearer"
    assert data["expires_in"] == 900
    assert "password_hash" not in data
    assert response.headers["cache-control"] == "no-store"

    claims = decode_access_token(
        data["access_token"],
        get_security_settings(),
    )

    assert claims["sub"] == str(user.user_id)
    assert user.last_login_at is not None
    session.commit.assert_called_once()


def test_wrong_password(auth_context):
    client, session, _ = auth_context

    response = client.post(
        "/api/v1/auth/login",
        json={
            "username": "analyst",
            "password": "incorrect-password",
        },
    )

    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid username or password"
    session.commit.assert_not_called()
    session.rollback.assert_called_once()


def test_unknown_user(auth_context):
    client, session, _ = auth_context
    session.scalar.return_value = None

    response = client.post(
        "/api/v1/auth/login",
        json={
            "username": "unknown",
            "password": TEST_PASSWORD,
        },
    )

    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid username or password"
    session.commit.assert_not_called()


def test_inactive_user(auth_context):
    client, session, user = auth_context
    user.is_active = False

    response = client.post(
        "/api/v1/auth/login",
        json={
            "username": "analyst",
            "password": TEST_PASSWORD,
        },
    )

    assert response.status_code == 401
    session.commit.assert_not_called()


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"username": "analyst"},
        {"username": "", "password": TEST_PASSWORD},
        {"username": "analyst", "password": ""},
        {"username": "analyst", "password": "x" * 129},
        {
            "username": "analyst",
            "password": TEST_PASSWORD,
            "role": "admin",
        },
    ],
)
def test_invalid_login_payload(auth_context, payload):
    client, session, _ = auth_context

    response = client.post(
        "/api/v1/auth/login",
        json=payload,
    )

    assert response.status_code == 422
    session.commit.assert_not_called()


def test_database_failure(auth_context):
    client, session, _ = auth_context

    session.scalar.side_effect = SQLAlchemyError(
        "Simulated database failure"
    )

    response = client.post(
        "/api/v1/auth/login",
        json={
            "username": "analyst",
            "password": TEST_PASSWORD,
        },
    )

    assert response.status_code == 503
    session.rollback.assert_called_once()
    session.commit.assert_not_called()


def test_commit_failure(auth_context):
    client, session, _ = auth_context

    session.commit.side_effect = SQLAlchemyError(
        "Simulated commit failure"
    )

    response = client.post(
        "/api/v1/auth/login",
        json={
            "username": "analyst",
            "password": TEST_PASSWORD,
        },
    )

    assert response.status_code == 503
    assert "access_token" not in response.json()
    session.rollback.assert_called_once()
