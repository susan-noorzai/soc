"""Authenticated collector ingestion and scope tests."""

from datetime import UTC, datetime, timedelta
from uuid import uuid4, uuid5

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, select

from backend.core.login_rate_limit import LoginRateLimiter
from backend.main import app
from backend.services.collector_credentials import (
    CollectorCredentialService,
)
from database.collector_models import CollectorCredentialRecord
from database.connection import SessionLocal
from database.models import SecurityEventRecord

ENDPOINT = "/api/v1/collectors/events"


@pytest.fixture
def collector_case():
    hostname = f"collector-test-{uuid4().hex}"
    event_id = uuid4()

    with SessionLocal() as session:
        credential = CollectorCredentialService(session).issue_ssh(
            name=hostname,
            hostname=hostname,
        )
        session.commit()

    scoped_id = uuid5(
        credential.collector_id,
        str(event_id),
    )

    payload = {
        "event_id": str(event_id),
        "source": "linux-auth",
        "hostname": hostname,
        "event_type": "auth_failure",
        "source_ip": "192.0.2.50",
        "username": "test-user",
        "message": "Synthetic collector telemetry",
    }

    try:
        yield credential, payload, scoped_id
    finally:
        with SessionLocal() as session:
            session.execute(
                delete(SecurityEventRecord).where(
                    SecurityEventRecord.event_id.in_(
                        [event_id, scoped_id]
                    )
                )
            )
            session.execute(
                delete(CollectorCredentialRecord).where(
                    CollectorCredentialRecord.collector_id
                    == credential.collector_id
                )
            )
            session.commit()


def test_authenticated_ingestion_and_deduplication(
    collector_case,
):
    credential, payload, scoped_id = collector_case

    with TestClient(app) as client:
        for _ in range(2):
            response = client.post(
                ENDPOINT,
                json=payload,
                headers={"X-Collector-Key": credential.key},
            )

            assert response.status_code == 200
            assert response.json() == {
                "event_id": str(scoped_id),
                "status": "accepted",
            }

    with SessionLocal() as session:
        records = session.scalars(
            select(SecurityEventRecord).where(
                SecurityEventRecord.hostname
                == payload["hostname"]
            )
        ).all()

        assert len(records) == 1
        assert records[0].event_id == scoped_id
        assert records[0].risk_score == 40


@pytest.mark.parametrize(
    "field",
    ["hostname", "source", "event_type"],
)
def test_unauthorized_scope_rejected(collector_case, field):
    credential, payload, scoped_id = collector_case

    changes = {
        "hostname": payload["hostname"] + "-other",
        "source": "unauthorized-source",
        "event_type": "network_alert",
    }

    payload[field] = changes[field]

    with TestClient(app) as client:
        response = client.post(
            ENDPOINT,
            json=payload,
            headers={"X-Collector-Key": credential.key},
        )

    assert response.status_code == 403

    with SessionLocal() as session:
        assert session.get(
            SecurityEventRecord, scoped_id
        ) is None


def submit_with_key(key, payload):
    with TestClient(app) as client:
        return client.post(
            ENDPOINT,
            json=payload,
            headers={"X-Collector-Key": key},
        )


def test_expired_collector_key(collector_case):
    credential, payload, scoped_id = collector_case

    with SessionLocal() as session:
        record = session.get(
            CollectorCredentialRecord,
            credential.collector_id,
        )

        assert record is not None
        record.expires_at = datetime.now(UTC) - timedelta(minutes=1)
        session.commit()

    response = submit_with_key(credential.key, payload)

    assert response.status_code == 401

    with SessionLocal() as session:
        assert session.get(
            SecurityEventRecord, scoped_id
        ) is None


def test_revoked_collector_key(collector_case):
    credential, payload, scoped_id = collector_case

    with SessionLocal() as session:
        CollectorCredentialService(session).revoke(
            credential.collector_id
        )
        session.commit()

    response = submit_with_key(credential.key, payload)

    assert response.status_code == 401

    with SessionLocal() as session:
        assert session.get(
            SecurityEventRecord, scoped_id
        ) is None


def test_rotated_collector_key(collector_case):
    credential, payload, scoped_id = collector_case

    with SessionLocal() as session:
        replacement = CollectorCredentialService(session).rotate(
            credential.collector_id
        )
        session.commit()

    old_response = submit_with_key(credential.key, payload)
    assert old_response.status_code == 401

    new_response = submit_with_key(replacement.key, payload)
    assert new_response.status_code == 200
    assert new_response.json()["event_id"] == str(scoped_id)


@pytest.mark.parametrize(
    "field",
    ["username", "source_ip"],
)
def test_required_telemetry(collector_case, field):
    credential, payload, scoped_id = collector_case

    payload[field] = None

    response = submit_with_key(credential.key, payload)

    assert response.status_code == 422

    with SessionLocal() as session:
        assert session.get(
            SecurityEventRecord, scoped_id
        ) is None


@pytest.mark.parametrize(
    "path",
    ["/api/v1/events", "/api/v1/alerts"],
)
def test_collector_cannot_read_user_api(collector_case, path):
    credential, _, _ = collector_case

    with TestClient(app) as client:
        response = client.get(
            path,
            headers={"X-Collector-Key": credential.key},
        )

    assert response.status_code == 401


def test_collector_rate_limit(collector_case, monkeypatch):
    credential, payload, _ = collector_case

    monkeypatch.setattr(
        app.state,
        "collector_limiter",
        LoginRateLimiter(
            account_limit=1,
            ip_limit=100,
        ),
        raising=False,
    )

    with TestClient(app) as client:
        headers = {"X-Collector-Key": credential.key}

        first = client.post(
            ENDPOINT,
            json=payload,
            headers=headers,
        )

        second = client.post(
            ENDPOINT,
            json=payload,
            headers=headers,
        )

    assert first.status_code == 200
    assert second.status_code == 429
    assert "Retry-After" in second.headers
