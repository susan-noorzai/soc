"""Session lifecycle transaction security tests."""

import secrets

from sqlalchemy.exc import SQLAlchemyError

from database.repositories.users import UserRepository
from tests.integration.test_admin_password_reset import prepare_account


def test_password_change_rollback(client_factory, monkeypatch):
    client, _, username, password = prepare_account(
        client_factory, "viewer"
    )

    new_password = secrets.token_urlsafe(32)

    original = UserRepository.set_password_hash

    def simulated_failure(self, user, password_hash):
        original(self, user, password_hash)
        raise SQLAlchemyError("Synthetic database failure")

    monkeypatch.setattr(
        UserRepository,
        "set_password_hash",
        simulated_failure,
    )

    response = client.post(
        "/api/v1/auth/password/change",
        json={
            "current_password": password,
            "new_password": new_password,
        },
    )

    assert response.status_code == 503
    assert client.get("/api/v1/auth/me").status_code == 200

    for candidate, expected in [
        (password, 200),
        (new_password, 401),
    ]:
        response = client.post(
            "/api/v1/auth/login",
            json={
                "username": username,
                "password": candidate,
            },
        )

        assert response.status_code == expected


def test_reactivation_does_not_restore_tokens(client_factory):
    admin, _ = client_factory("admin")

    target, user_id, username, password = prepare_account(
        client_factory, "viewer"
    )

    assert target.get("/api/v1/auth/me").status_code == 200

    for active in (False, True):
        response = admin.patch(
            f"/api/v1/users/{user_id}/status",
            json={"is_active": active},
        )

        assert response.status_code == 200

        assert target.get(
            "/api/v1/auth/me"
        ).status_code == 401

    response = target.post(
        "/api/v1/auth/login",
        json={
            "username": username,
            "password": password,
        },
    )

    assert response.status_code == 200
