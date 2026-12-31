"""Automatic session lifecycle audit tests."""

import secrets
from uuid import UUID

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete

from backend.main import app
from backend.schemas.security_audit import AuditEventResponse
from database.audit_models import SecurityAuditRecord
from database.connection import SessionLocal
from database.repositories.security_audit import AuditRepository
from tests.integration.test_admin_password_reset import prepare_account


@pytest.fixture
def read_audit():
    identifiers = []

    def read(response):
        identifier = UUID(response.headers["X-Request-ID"])
        identifiers.append(identifier)

        with SessionLocal() as session:
            records = AuditRepository(session).list_events(
                request_id=identifier
            )

            assert len(records) == 1

            return AuditEventResponse.model_validate(
                records[0]
            )

    yield read

    with SessionLocal() as session:
        for identifier in identifiers:
            session.execute(
                delete(SecurityAuditRecord).where(
                    SecurityAuditRecord.request_id == identifier
                )
            )
        session.commit()


def test_logout_audit(client_factory, read_audit):
    client, user_id = client_factory("viewer")

    response = client.post("/api/v1/auth/logout")
    assert response.status_code == 204

    event = read_audit(response)

    assert event.action == "logout"
    assert event.outcome == "success"
    assert event.actor_id == user_id


def test_password_change_audit(client_factory, read_audit):
    client, user_id, _, password = prepare_account(
        client_factory, "viewer"
    )

    new = secrets.token_urlsafe(32)

    response = client.post(
        "/api/v1/auth/password/change",
        json={
            "current_password": password,
            "new_password": new,
        },
    )

    assert response.status_code == 204

    event = read_audit(response)

    assert event.action == "password_change"
    assert event.outcome == "success"
    assert event.actor_id == user_id

    assert password not in event.model_dump_json()
    assert new not in event.model_dump_json()


def test_admin_password_reset_audit(client_factory, read_audit):
    admin, admin_id, _, password = prepare_account(
        client_factory, "admin"
    )

    _, target_id = client_factory("viewer")

    response = admin.post(
        f"/api/v1/users/{target_id}/password/reset",
        json={
            "administrator_password": password,
            "password": secrets.token_urlsafe(32),
        },
    )

    assert response.status_code == 204

    event = read_audit(response)

    assert event.action == "password_reset"
    assert event.outcome == "success"
    assert event.actor_id == admin_id
    assert event.target_user_id == target_id


def test_denied_password_reset_audit(client_factory, read_audit):
    viewer, viewer_id = client_factory("viewer")
    _, target_id = client_factory("analyst")

    response = viewer.post(
        f"/api/v1/users/{target_id}/password/reset",
        json={
            "administrator_password": secrets.token_urlsafe(32),
            "password": secrets.token_urlsafe(32),
        },
    )

    assert response.status_code == 403

    event = read_audit(response)

    assert event.action == "password_reset"
    assert event.outcome == "denied"
    assert event.actor_id == viewer_id
    assert event.target_user_id == target_id


def test_anonymous_logout_audit(read_audit):
    with TestClient(app) as client:
        response = client.post("/api/v1/auth/logout")

    assert response.status_code == 401

    event = read_audit(response)

    assert event.action == "logout"
    assert event.outcome == "failure"
    assert event.reason_code == "invalid_session"
    assert event.actor_id is None
