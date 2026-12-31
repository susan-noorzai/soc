"""Authenticated password change security tests."""

import secrets

import pytest

from backend.core.security import hash_password
from database.connection import SessionLocal
from database.user_models import UserRecord

LOGIN = "/api/v1/auth/login"
CHANGE = "/api/v1/auth/password/change"
ME = "/api/v1/auth/me"


@pytest.fixture
def account(client_factory):
    client, user_id = client_factory("viewer")
    password = secrets.token_urlsafe(32)

    with SessionLocal() as session:
        user = session.get(UserRecord, user_id)
        user.password_hash = hash_password(password)
        username = user.username
        session.commit()

    return client, username, password


def login(client, username, password):
    return client.post(
        LOGIN,
        json={
            "username": username,
            "password": password,
        },
    )


def test_password_change_revokes_all_sessions(account):
    client, username, password = account

    second_login = login(client, username, password)
    assert second_login.status_code == 200

    second_headers = {
        "Authorization": (
            f"Bearer {second_login.json()['access_token']}"
        )
    }

    new = secrets.token_urlsafe(32)

    response = client.post(
        CHANGE,
        json={
            "current_password": password,
            "new_password": new,
        },
    )

    assert response.status_code == 204
    assert client.get(ME).status_code == 401

    assert client.get(
        ME, headers=second_headers
    ).status_code == 401

    assert login(client, username, password).status_code == 401
    assert login(client, username, new).status_code == 200


def test_incorrect_current_password(account):
    client, _, _ = account

    response = client.post(
        CHANGE,
        json={
            "current_password": secrets.token_urlsafe(32),
            "new_password": secrets.token_urlsafe(32),
        },
    )

    assert response.status_code == 403
    assert client.get(ME).status_code == 200


def test_same_password_rejected(account):
    client, _, password = account

    response = client.post(
        CHANGE,
        json={
            "current_password": password,
            "new_password": password,
        },
    )

    assert response.status_code == 409


def test_short_password_rejected(account):
    client, _, password = account

    response = client.post(
        CHANGE,
        json={
            "current_password": password,
            "new_password": "too-short",
        },
    )

    assert response.status_code == 422
    assert password not in response.text
    assert client.get(ME).status_code == 200
