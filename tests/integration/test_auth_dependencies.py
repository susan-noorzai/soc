"""Authentication and RBAC security integration tests."""

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import uuid4

import jwt
import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from sqlalchemy.exc import SQLAlchemyError

from backend.core.auth_dependencies import (
    CurrentUser,
    require_permission,
)
from backend.core.permissions import Permission
from backend.core.security import (
    create_access_token,
    decode_access_token,
)
from backend.core.security_config import get_security_settings
from database.connection import get_db


@pytest.fixture
def security_context(monkeypatch):
    monkeypatch.setenv(
        "JWT_SECRET_KEY",
        "test-only-authorization-key-" * 3,
    )
    monkeypatch.setenv("JWT_ACCESS_TOKEN_MINUTES", "15")

    user = SimpleNamespace(
        user_id=uuid4(),
        username="test-user",
        role="analyst",
        is_active=True,
        auth_version=0,
    )

    session = MagicMock()
    session.get.return_value = user

    from database.user_models import RevokedAccessToken

    def mock_get(model, *_args, **_kwargs):
        if model is RevokedAccessToken:
            return None

        return session.get.return_value

    session.get.side_effect = mock_get

    app = FastAPI()

    @app.get("/identity")
    def identity(current_user: CurrentUser):
        return {"user_id": str(current_user.user_id)}

    @app.get(
        "/events",
        dependencies=[
            Depends(require_permission(Permission.READ_EVENTS))
        ],
    )
    def events():
        return {"authorized": True}

    @app.patch(
        "/alerts",
        dependencies=[
            Depends(require_permission(Permission.UPDATE_ALERTS))
        ],
    )
    def alerts():
        return {"authorized": True}

    @app.get(
        "/admin",
        dependencies=[
            Depends(require_permission(Permission.MANAGE_USERS))
        ],
    )
    def admin():
        return {"authorized": True}

    app.dependency_overrides[get_db] = lambda: session

    token = create_access_token(str(user.user_id))

    headers = {
        "Authorization": f"Bearer {token}",
    }

    with TestClient(app) as client:
        yield client, session, user, headers


def test_valid_identity(security_context):
    client, _, user, headers = security_context

    response = client.get("/identity", headers=headers)

    assert response.status_code == 200
    assert response.json()["user_id"] == str(user.user_id)


def test_missing_token(security_context):
    client, _, _, _ = security_context

    response = client.get("/identity")

    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"


def test_invalid_token(security_context):
    client, _, _, _ = security_context

    response = client.get(
        "/identity",
        headers={"Authorization": "Bearer invalid-token"},
    )

    assert response.status_code == 401


def test_wrong_authentication_scheme(security_context):
    client, _, _, _ = security_context

    response = client.get(
        "/identity",
        headers={"Authorization": "Basic invalid"},
    )

    assert response.status_code == 401


def test_expired_token(security_context):
    client, _, user, _ = security_context

    settings = get_security_settings()

    claims = decode_access_token(
        create_access_token(str(user.user_id))
    )

    claims["exp"] = datetime.now(UTC) - timedelta(minutes=1)

    token = jwt.encode(
        claims,
        settings.secret_key,
        algorithm=settings.algorithm,
    )

    response = client.get(
        "/identity",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 401


def test_invalid_user_identifier(security_context):
    client, _, _, _ = security_context

    token = create_access_token("not-a-valid-uuid")

    response = client.get(
        "/identity",
        headers={"Authorization": f"Bearer {token}"},
    )

    assert response.status_code == 401


def test_deleted_user(security_context):
    client, session, _, headers = security_context

    session.get.return_value = None

    response = client.get("/identity", headers=headers)

    assert response.status_code == 401


def test_inactive_user(security_context):
    client, _, user, headers = security_context

    user.is_active = False

    response = client.get("/identity", headers=headers)

    assert response.status_code == 401


@pytest.mark.parametrize(
    "role,method,path,expected",
    [
        ("admin", "GET", "/events", 200),
        ("admin", "PATCH", "/alerts", 200),
        ("admin", "GET", "/admin", 200),
        ("analyst", "GET", "/events", 200),
        ("analyst", "PATCH", "/alerts", 200),
        ("analyst", "GET", "/admin", 403),
        ("viewer", "GET", "/events", 200),
        ("viewer", "PATCH", "/alerts", 403),
        ("viewer", "GET", "/admin", 403),
        ("unknown", "GET", "/events", 403),
    ],
)
def test_role_permissions(
    security_context,
    role,
    method,
    path,
    expected,
):
    client, _, user, headers = security_context

    user.role = role

    response = client.request(
        method,
        path,
        headers=headers,
    )

    assert response.status_code == expected


def test_role_change_enforced(security_context):
    client, _, user, headers = security_context

    user.role = "admin"

    assert client.get(
        "/admin", headers=headers
    ).status_code == 200

    user.role = "viewer"

    assert client.get(
        "/admin", headers=headers
    ).status_code == 403


def test_database_unavailable(security_context):
    client, session, _, headers = security_context

    session.get.side_effect = SQLAlchemyError(
        "Simulated database failure"
    )

    response = client.get("/identity", headers=headers)

    assert response.status_code == 503
