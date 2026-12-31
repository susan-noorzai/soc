"""Administrative audit event verification."""

import secrets
from uuid import UUID, uuid4

import pytest
from sqlalchemy import delete

from database.connection import SessionLocal
from database.user_models import UserRecord
from tests.integration.test_session_audit import (
    read_audit as read_audit_fixture,  # noqa: F401
)


@pytest.fixture(name="read_audit")
def provide_read_audit(request):
    return request.getfixturevalue("read_audit_fixture")


def test_user_creation_audit(client_factory, read_audit):
    admin, admin_id = client_factory("admin")

    identifier = uuid4().hex
    password = secrets.token_urlsafe(32)

    response = admin.post(
        "/api/v1/users",
        json={
            "username": f"audit-test-{identifier}",
            "email": f"{identifier}@example.invalid",
            "password": password,
            "role": "viewer",
        },
    )

    assert response.status_code == 201

    user_id = UUID(response.json()["user_id"])

    try:
        event = read_audit(response)

        assert event.action == "user_create"
        assert event.outcome == "success"
        assert event.actor_id == admin_id
        assert event.target_user_id == user_id
        assert password not in event.model_dump_json()

    finally:
        with SessionLocal() as session:
            session.execute(
                delete(UserRecord).where(
                    UserRecord.user_id == user_id
                )
            )
            session.commit()


def test_role_change_audit(client_factory, read_audit):
    admin, admin_id = client_factory("admin")
    _, target_id = client_factory("viewer")

    response = admin.patch(
        f"/api/v1/users/{target_id}/role",
        json={"role": "analyst"},
    )

    assert response.status_code == 200

    event = read_audit(response)

    assert event.action == "user_role_change"
    assert event.outcome == "success"
    assert event.actor_id == admin_id
    assert event.target_user_id == target_id


def test_account_deactivation_audit(client_factory, read_audit):
    admin, admin_id = client_factory("admin")
    _, target_id = client_factory("viewer")

    response = admin.patch(
        f"/api/v1/users/{target_id}/status",
        json={"is_active": False},
    )

    assert response.status_code == 200

    event = read_audit(response)

    assert event.action == "user_status_change"
    assert event.outcome == "success"
    assert event.actor_id == admin_id
    assert event.target_user_id == target_id


def test_unauthorized_role_change_audit(client_factory, read_audit):
    viewer, viewer_id = client_factory("viewer")
    _, target_id = client_factory("analyst")

    response = viewer.patch(
        f"/api/v1/users/{target_id}/role",
        json={"role": "admin"},
    )

    assert response.status_code == 403

    event = read_audit(response)

    assert event.action == "user_role_change"
    assert event.outcome == "denied"
    assert event.actor_id == viewer_id
    assert event.target_user_id == target_id
