"""Administrator password reset security tests."""

import secrets

import pytest

from backend.core.security import hash_password
from database.connection import SessionLocal
from database.user_models import UserRecord


def prepare_account(client_factory, role):
    client, user_id = client_factory(role)
    password = secrets.token_urlsafe(32)

    with SessionLocal() as session:
        user = session.get(UserRecord, user_id)
        user.password_hash = hash_password(password)
        username = user.username
        session.commit()

    return client, user_id, username, password


def test_admin_password_reset(client_factory):
    admin, _, _, admin_password = prepare_account(
        client_factory, "admin"
    )
    target, target_id, username, old = prepare_account(
        client_factory, "viewer"
    )

    new = secrets.token_urlsafe(32)

    response = admin.post(
        f"/api/v1/users/{target_id}/password/reset",
        json={
            "administrator_password": admin_password,
            "password": new,
        },
    )

    assert response.status_code == 204
    assert target.get("/api/v1/auth/me").status_code == 401

    for password, expected in [(old, 401), (new, 200)]:
        response = target.post(
            "/api/v1/auth/login",
            json={
                "username": username,
                "password": password,
            },
        )

        assert response.status_code == expected

    assert admin.get("/api/v1/auth/me").status_code == 200


def test_wrong_admin_password(client_factory):
    admin, _ = client_factory("admin")
    target, target_id = client_factory("viewer")

    response = admin.post(
        f"/api/v1/users/{target_id}/password/reset",
        json={
            "administrator_password": secrets.token_urlsafe(32),
            "password": secrets.token_urlsafe(32),
        },
    )

    assert response.status_code == 403
    assert target.get("/api/v1/auth/me").status_code == 200


@pytest.mark.parametrize("role", ["viewer", "analyst"])
def test_non_admin_reset_rejected(client_factory, role):
    actor, _ = client_factory(role)
    target, target_id = client_factory("viewer")

    response = actor.post(
        f"/api/v1/users/{target_id}/password/reset",
        json={
            "administrator_password": secrets.token_urlsafe(32),
            "password": secrets.token_urlsafe(32),
        },
    )

    assert response.status_code == 403
    assert target.get("/api/v1/auth/me").status_code == 200


def test_admin_self_reset_rejected(client_factory):
    admin, user_id, _, password = prepare_account(
        client_factory, "admin"
    )

    response = admin.post(
        f"/api/v1/users/{user_id}/password/reset",
        json={
            "administrator_password": password,
            "password": secrets.token_urlsafe(32),
        },
    )

    assert response.status_code == 409
    assert admin.get("/api/v1/auth/me").status_code == 200
