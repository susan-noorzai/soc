"""Security audit repository integration tests."""

from uuid import uuid4

import pytest
from pydantic import ValidationError
from sqlalchemy import delete

from backend.schemas.security_audit import (
    AuditEvent,
    AuditEventResponse,
)
from database.audit_models import SecurityAuditRecord
from database.connection import SessionLocal
from database.repositories.security_audit import AuditRepository


@pytest.fixture
def request_id():
    identifier = uuid4()

    yield identifier

    with SessionLocal() as session:
        session.execute(
            delete(SecurityAuditRecord).where(
                SecurityAuditRecord.request_id == identifier
            )
        )
        session.commit()


def test_audit_persistence(request_id):
    event = AuditEvent(
        request_id=request_id,
        action="login",
        outcome="success",
        actor_id=uuid4(),
        source_ip="192.0.2.25",
    )

    with SessionLocal() as session:
        record = AuditRepository(session).append(event)
        identifier = record.audit_id
        session.commit()

    with SessionLocal() as session:
        record = session.get(SecurityAuditRecord, identifier)

        assert record is not None

        result = AuditEventResponse.model_validate(record)

        assert result.action == "login"
        assert result.outcome == "success"
        assert result.actor_id == event.actor_id
        assert str(result.source_ip) == "192.0.2.25"


def test_audit_filtering(request_id):
    with SessionLocal() as session:
        repository = AuditRepository(session)

        for outcome in ("success", "failure"):
            repository.append(
                AuditEvent(
                    request_id=request_id,
                    action="login",
                    outcome=outcome,
                )
            )

        session.commit()

    with SessionLocal() as session:
        repository = AuditRepository(session)

        records = repository.list_events(
            request_id=request_id,
        )

        assert len(records) == 2

        filtered = repository.list_events(
            request_id=request_id,
            outcome=AuditEvent(
                action="login",
                outcome="failure",
            ).outcome,
        )

        assert len(filtered) == 1
        assert filtered[0].outcome == "failure"


def test_audit_transaction_rollback(request_id):
    with SessionLocal() as session:
        AuditRepository(session).append(
            AuditEvent(
                request_id=request_id,
                action="logout",
                outcome="success",
            )
        )

        session.rollback()

    with SessionLocal() as session:
        records = AuditRepository(session).list_events(
            request_id=request_id
        )

        assert records == []


@pytest.mark.parametrize(
    "field",
    [
        "password",
        "password_hash",
        "access_token",
        "authorization",
        "raw_body",
    ],
)
def test_sensitive_fields_rejected(field):
    with pytest.raises(ValidationError):
        AuditEvent.model_validate(
            {
                "action": "login",
                "outcome": "failure",
                field: "synthetic-test-value",
            }
        )


@pytest.mark.parametrize(
    "field, value",
    [
        ("action", "unknown_action"),
        ("outcome", "unknown_outcome"),
        ("reason_code", "unknown_reason"),
        ("source_ip", "invalid-ip"),
    ],
)
def test_invalid_audit_values(field, value):
    payload = {
        "action": "login",
        "outcome": "failure",
    }

    payload[field] = value

    with pytest.raises(ValidationError):
        AuditEvent.model_validate(payload)


@pytest.mark.parametrize(
    "limit, offset",
    [(0, 0), (501, 0), (10, -1)],
)
def test_invalid_pagination(limit, offset):
    with SessionLocal() as session:
        with pytest.raises(ValueError):
            AuditRepository(session).list_events(
                limit=limit,
                offset=offset,
            )
