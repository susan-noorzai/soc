"""PostgreSQL-backed security event API tests."""

from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete

from backend.main import app
from database.connection import SessionLocal
from database.repositories.security_events import SecurityEventRecord

client = TestClient(app)


@pytest.fixture
def payload():
    event_id = uuid4()

    data = {
        "event_id": str(event_id),
        "source": "linux-auth",
        "hostname": f"test-{event_id}",
        "event_type": "auth_failure",
        "source_ip": "192.0.2.50",
        "username": "test-user",
        "message": "Synthetic authentication failure",
    }

    yield data

    with SessionLocal() as session:
        session.execute(
            delete(SecurityEventRecord).where(SecurityEventRecord.event_id == event_id)
        )
        session.commit()


def test_persistent_ingestion(payload):
    response = client.post("/api/v1/events", json=payload)

    assert response.status_code == 200
    assert response.json()["risk_score"] == 40

    with SessionLocal() as session:
        record = session.get(
            SecurityEventRecord,
            UUID(payload["event_id"]),
        )

        assert record is not None
        assert record.risk_score == 40


def test_event_retrieval(payload):
    response = client.post("/api/v1/events", json=payload)
    assert response.status_code == 200

    response = client.get(f"/api/v1/events/{payload['event_id']}")

    assert response.status_code == 200
    assert response.json()["event_id"] == payload["event_id"]


def test_event_filtering(payload):
    response = client.post("/api/v1/events", json=payload)
    assert response.status_code == 200

    response = client.get(
        "/api/v1/events",
        params={
            "hostname": payload["hostname"],
            "severity": "medium",
            "event_type": "auth_failure",
        },
    )

    assert response.status_code == 200
    assert len(response.json()) == 1


def test_duplicate_prevention(payload):
    first = client.post("/api/v1/events", json=payload)
    second = client.post("/api/v1/events", json=payload)

    assert first.status_code == 200
    assert second.status_code == 200

    response = client.get(
        "/api/v1/events",
        params={"hostname": payload["hostname"]},
    )

    assert response.status_code == 200
    assert len(response.json()) == 1


def test_missing_event():
    response = client.get(f"/api/v1/events/{uuid4()}")

    assert response.status_code == 404


def test_invalid_pagination():
    response = client.get(
        "/api/v1/events",
        params={"limit": 0},
    )

    assert response.status_code == 422


def test_invalid_severity():
    response = client.get(
        "/api/v1/events",
        params={"severity": "invalid"},
    )

    assert response.status_code == 422


def test_invalid_event_id():
    response = client.get("/api/v1/events/invalid-id")

    assert response.status_code == 422
