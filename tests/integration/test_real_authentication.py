"""Real PostgreSQL authentication integration tests."""

import secrets
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete

from backend.core.security import decode_access_token
from backend.main import app
from database.connection import SessionLocal, get_db
from database.repositories.users import UserRepository
from database.user_models import UserRecord
from scripts.create_admin import provision_admin

LOGIN = "/api/v1/auth/login"
ME = "/api/v1/auth/me"


@pytest.fixture
def real_admin():
    identifier = uuid4().hex
    username = f"auth-test-{identifier}"
    email = f"{identifier}@example.invalid"
    password = secrets.token_urlsafe(32)

    user_id = provision_admin(
        username,
        email,
        password,
    )

    try:
        yield {
            "user_id": user_id,
            "username": username,
            "email": email,
            "password": password,
        }

    finally:
        with SessionLocal() as session:
            session.execute(
                delete(UserRecord).where(
                    UserRecord.user_id == user_id
                )
            )
            session.commit()


@pytest.fixture
def real_client():
    assert get_db not in app.dependency_overrides
    assert not app.dependency_overrides

    with TestClient(app) as client:
        yield client


def login(client, account):
    return client.post(
        LOGIN,
        json={
            "username": account["username"],
            "password": account["password"],
        },
    )


def auth_headers(client, account):
    response = login(client, account)

    assert response.status_code == 200

    return {
        "Authorization": (
            f"Bearer {response.json()['access_token']}"
        )
    }


def test_postgresql_backend():
    with SessionLocal() as session:
        assert session.get_bind().dialect.name == "postgresql"


def test_real_login(real_client, real_admin):
    response = login(real_client, real_admin)

    assert response.status_code == 200

    data = response.json()

    assert data["token_type"] == "bearer"
    assert data["expires_in"] > 0
    assert response.headers["cache-control"] == "no-store"

    assert set(data) == {
        "access_token",
        "token_type",
        "expires_in",
    }


def test_wrong_password(real_client, real_admin):
    account = {
        **real_admin,
        "password": "incorrect-test-password",
    }

    response = login(real_client, account)

    assert response.status_code == 401
    assert response.json()["detail"] == (
        "Invalid username or password"
    )
    assert "access_token" not in response.json()


def test_unknown_username(real_client):
    response = real_client.post(
        LOGIN,
        json={
            "username": f"unknown-{uuid4().hex}",
            "password": secrets.token_urlsafe(32),
        },
    )

    assert response.status_code == 401
    assert response.json()["detail"] == (
        "Invalid username or password"
    )


def test_inactive_account(real_client, real_admin):
    with SessionLocal() as session:
        repository = UserRepository(session)
        user = repository.get_by_id(real_admin["user_id"])

        repository.set_active(user, False)
        session.commit()

    response = login(real_client, real_admin)

    assert response.status_code == 401
    assert "access_token" not in response.json()


def test_normalized_username(real_client, real_admin):
    account = {
        **real_admin,
        "username": (
            f" {real_admin['username'].upper()} "
        ),
    }

    response = login(real_client, account)

    assert response.status_code == 200


def test_jwt_identity(real_client, real_admin):
    response = login(real_client, real_admin)

    assert response.status_code == 200

    claims = decode_access_token(
        response.json()["access_token"]
    )

    assert claims["sub"] == str(real_admin["user_id"])


def test_authenticated_profile(real_client, real_admin):
    response = real_client.get(
        ME,
        headers=auth_headers(real_client, real_admin),
    )

    assert response.status_code == 200

    data = response.json()

    assert data["user_id"] == str(real_admin["user_id"])
    assert data["username"] == real_admin["username"]
    assert data["email"] == real_admin["email"]
    assert data["role"] == "admin"
    assert data["is_active"] is True


def test_missing_token(real_client):
    response = real_client.get(ME)

    assert response.status_code == 401


def test_invalid_token(real_client):
    response = real_client.get(
        ME,
        headers={"Authorization": "Bearer invalid-token"},
    )

    assert response.status_code == 401


def test_no_credential_exposure(real_client, real_admin):
    response = real_client.get(
        ME,
        headers=auth_headers(real_client, real_admin),
    )

    assert response.status_code == 200

    assert set(response.json()) == {
        "user_id",
        "username",
        "email",
        "role",
        "is_active",
    }

    assert real_admin["password"] not in response.text


def test_last_login_persistence(real_client, real_admin):
    with SessionLocal() as session:
        user = UserRepository(session).get_by_id(
            real_admin["user_id"]
        )

        assert user.last_login_at is None

    response = login(real_client, real_admin)

    assert response.status_code == 200

    with SessionLocal() as session:
        user = UserRepository(session).get_by_id(
            real_admin["user_id"]
        )

        assert user.last_login_at is not None


def test_deactivation_after_login(real_client, real_admin):
    headers = auth_headers(real_client, real_admin)

    assert real_client.get(
        ME, headers=headers
    ).status_code == 200

    with SessionLocal() as session:
        repository = UserRepository(session)
        user = repository.get_by_id(real_admin["user_id"])

        repository.set_active(user, False)
        session.commit()

    response = real_client.get(
        ME,
        headers=headers,
    )

    assert response.status_code == 401


def test_admin_resource_access(real_client, real_admin):
    headers = auth_headers(real_client, real_admin)

    for endpoint in (
        "/api/v1/events",
        "/api/v1/alerts",
    ):
        response = real_client.get(
            endpoint,
            headers=headers,
        )

        assert response.status_code == 200
