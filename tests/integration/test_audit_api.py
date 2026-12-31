"""Protected audit retrieval API integration tests."""

from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete

from backend.main import app
from backend.schemas.security_audit import AuditEvent
from database.audit_models import SecurityAuditRecord
from database.connection import SessionLocal
from database.repositories.security_audit import AuditRepository

BASE = "/api/v1/audit"


@pytest.fixture
def audit_ids():
    identifiers = []

    yield identifiers

    with SessionLocal() as session:
        if identifiers:
            session.execute(
                delete(SecurityAuditRecord).where(
                    SecurityAuditRecord.request_id.in_(identifiers)
                )
            )
            session.commit()


def retrieve(client, audit_ids, params=None):
    response = client.get(BASE, params=params)

    identifier = UUID(response.headers["X-Request-ID"])
    audit_ids.append(identifier)

    return response


def test_admin_audit_filtering(client_factory, audit_ids):
    admin, actor_id = client_factory("admin")
    request_id = uuid4()
    audit_ids.append(request_id)

    with SessionLocal() as session:
        repository = AuditRepository(session)

        for outcome in ("success", "failure"):
            repository.append(
                AuditEvent(
                    request_id=request_id,
                    actor_id=actor_id,
                    action="login",
                    outcome=outcome,
                )
            )

        session.commit()

    response = retrieve(
        admin,
        audit_ids,
        {
            "request_id": str(request_id),
            "action": "login",
            "outcome": "failure",
            "actor_id": str(actor_id),
        },
    )

    assert response.status_code == 200
    assert len(response.json()) == 1
    assert response.json()[0]["outcome"] == "failure"
    assert response.headers["cache-control"] == "no-store"

    assert "password" not in response.json()[0]
    assert "access_token" not in response.json()[0]


@pytest.mark.parametrize("role", ["viewer", "analyst"])
def test_non_admin_audit_denied(client_factory, audit_ids, role):
    client, user_id = client_factory(role)

    response = retrieve(client, audit_ids)

    assert response.status_code == 403

    with SessionLocal() as session:
        records = AuditRepository(session).list_events(
            request_id=audit_ids[-1]
        )

        assert len(records) == 1
        assert records[0].action == "audit_read"
        assert records[0].outcome == "denied"
        assert records[0].actor_id == user_id


def test_anonymous_audit_denied(audit_ids):
    with TestClient(app) as client:
        response = retrieve(client, audit_ids)

    assert response.status_code == 401


def test_admin_audit_access_is_logged(client_factory, audit_ids):
    admin, admin_id = client_factory("admin")

    response = retrieve(admin, audit_ids)

    assert response.status_code == 200

    with SessionLocal() as session:
        records = AuditRepository(session).list_events(
            request_id=audit_ids[-1]
        )

        assert len(records) == 1
        assert records[0].action == "audit_read"
        assert records[0].outcome == "success"
        assert records[0].actor_id == admin_id


@pytest.mark.parametrize(
    "params",
    [
        {"limit": 0},
        {"limit": 501},
        {"offset": -1},
        {"action": "invalid"},
        {"outcome": "invalid"},
    ],
)
def test_invalid_audit_filters(client_factory, audit_ids, params):
    admin, _ = client_factory("admin")

    response = retrieve(admin, audit_ids, params)

    assert response.status_code == 422


def test_audit_pagination(client_factory, audit_ids):
    admin, _ = client_factory("admin")

    identifier = uuid4()
    audit_ids.append(identifier)

    with SessionLocal() as session:
        repository = AuditRepository(session)

        for _ in range(3):
            repository.append(
                AuditEvent(
                    request_id=identifier,
                    action="login",
                    outcome="success",
                )
            )

        session.commit()

    first = retrieve(
        admin,
        audit_ids,
        {
            "request_id": str(identifier),
            "limit": 2,
            "offset": 0,
        },
    )

    second = retrieve(
        admin,
        audit_ids,
        {
            "request_id": str(identifier),
            "limit": 2,
            "offset": 2,
        },
    )

    assert first.status_code == 200
    assert second.status_code == 200
    assert len(first.json()) == 2
    assert len(second.json()) == 1

    first_ids = {item["audit_id"] for item in first.json()}
    second_ids = {item["audit_id"] for item in second.json()}

    assert first_ids.isdisjoint(second_ids)
