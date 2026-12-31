"""Automatic login audit security tests."""

import secrets
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete

from backend.core.login_rate_limit import LoginRateLimiter
from backend.main import app
from backend.schemas.security_audit import AuditEventResponse
from database.audit_models import SecurityAuditRecord
from database.connection import SessionLocal
from database.repositories.security_audit import AuditRepository
from tests.integration.test_admin_password_reset import prepare_account


@pytest.fixture
def audited_login():
    identifiers = []

    def submit(client, payload):
        response = client.post(
            "/api/v1/auth/login",
            json=payload,
        )

        request_id = UUID(response.headers["X-Request-ID"])
        identifiers.append(request_id)

        with SessionLocal() as session:
            records = AuditRepository(session).list_events(
                request_id=request_id
            )

            assert len(records) == 1

            event = AuditEventResponse.model_validate(
                records[0]
            )

        return response, event

    yield submit

    with SessionLocal() as session:
        for identifier in identifiers:
            session.execute(
                delete(SecurityAuditRecord).where(
                    SecurityAuditRecord.request_id == identifier
                )
            )
        session.commit()


def test_successful_login_audit(client_factory, audited_login):
    client, user_id, username, password = prepare_account(
        client_factory, "viewer"
    )

    response, event = audited_login(
        client,
        {"username": username, "password": password},
    )

    assert response.status_code == 200
    assert event.action == "login"
    assert event.outcome == "success"
    assert event.actor_id == user_id

    serialized = event.model_dump_json()

    assert password not in serialized
    assert response.json()["access_token"] not in serialized


def test_failed_login_audit(client_factory, audited_login):
    client, user_id, username, _ = prepare_account(
        client_factory, "viewer"
    )

    response, event = audited_login(
        client,
        {
            "username": username,
            "password": secrets.token_urlsafe(32),
        },
    )

    assert response.status_code == 401
    assert event.outcome == "failure"
    assert event.reason_code == "invalid_credentials"
    assert event.actor_id is None
    assert event.target_user_id == user_id


def test_unknown_account_audit(audited_login):
    with TestClient(app) as client:
        response, event = audited_login(
            client,
            {
                "username": f"unknown-{uuid4().hex}",
                "password": secrets.token_urlsafe(32),
            },
        )

    assert response.status_code == 401
    assert event.outcome == "failure"
    assert event.actor_id is None
    assert event.target_user_id is None


def test_rate_limited_login_audit(audited_login, monkeypatch):
    monkeypatch.setattr(
        app.state,
        "login_rate_limiter",
        LoginRateLimiter(account_limit=1),
        raising=False,
    )

    payload = {
        "username": f"unknown-{uuid4().hex}",
        "password": secrets.token_urlsafe(32),
    }

    with TestClient(app) as client:
        first, _ = audited_login(client, payload)
        second, event = audited_login(client, payload)

    assert first.status_code == 401
    assert second.status_code == 429
    assert event.outcome == "denied"
    assert event.reason_code == "rate_limited"


def test_invalid_login_request_audit(audited_login):
    with TestClient(app) as client:
        response, event = audited_login(
            client,
            {"password": secrets.token_urlsafe(32)},
        )

    assert response.status_code == 422
    assert event.outcome == "denied"
    assert event.reason_code == "invalid_request"
