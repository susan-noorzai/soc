"""PostgreSQL-backed security event API tests."""

from uuid import UUID, uuid4

import pytest
from sqlalchemy import delete

from database.connection import SessionLocal
from database.repositories.security_events import SecurityEventRecord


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


def test_persistent_ingestion(payload, admin_client):
    response = admin_client.post("/api/v1/events", json=payload)

    assert response.status_code == 200
    assert response.json()["risk_score"] == 40

    with SessionLocal() as session:
        record = session.get(
            SecurityEventRecord,
            UUID(payload["event_id"]),
        )

        assert record is not None
        assert record.risk_score == 40


def test_event_retrieval(payload, admin_client):
    response = admin_client.post("/api/v1/events", json=payload)
    assert response.status_code == 200

    response = admin_client.get(f"/api/v1/events/{payload['event_id']}")

    assert response.status_code == 200
    assert response.json()["event_id"] == payload["event_id"]


def test_event_filtering(payload, admin_client):
    response = admin_client.post("/api/v1/events", json=payload)
    assert response.status_code == 200

    response = admin_client.get(
        "/api/v1/events",
        params={
            "hostname": payload["hostname"],
            "severity": "medium",
            "event_type": "auth_failure",
        },
    )

    assert response.status_code == 200
    assert len(response.json()) == 1


def test_duplicate_prevention(payload, admin_client):
    first = admin_client.post("/api/v1/events", json=payload)
    second = admin_client.post("/api/v1/events", json=payload)

    assert first.status_code == 200
    assert second.status_code == 200

    response = admin_client.get(
        "/api/v1/events",
        params={"hostname": payload["hostname"]},
    )

    assert response.status_code == 200
    assert len(response.json()) == 1


def test_missing_event(viewer_client):
    response = viewer_client.get(f"/api/v1/events/{uuid4()}")

    assert response.status_code == 404


def test_invalid_pagination(viewer_client):
    response = viewer_client.get(
        "/api/v1/events",
        params={"limit": 0},
    )

    assert response.status_code == 422


def test_invalid_severity(viewer_client):
    response = viewer_client.get(
        "/api/v1/events",
        params={"severity": "invalid"},
    )

    assert response.status_code == 422


def test_invalid_event_id(viewer_client):
    response = viewer_client.get("/api/v1/events/invalid-id")

    assert response.status_code == 422
