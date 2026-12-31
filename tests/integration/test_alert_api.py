"""Persistent security alert integration tests."""

import hashlib
from datetime import datetime, timezone
from uuid import uuid4

import pytest
from sqlalchemy import delete

from backend.schemas.security_alert import SecurityAlert
from database.alert_models import SecurityAlertRecord
from database.connection import SessionLocal
from database.repositories.security_alerts import AlertRepository


@pytest.fixture
def alert():
    identifier = uuid4()
    now = datetime.now(timezone.utc)

    item = SecurityAlert(
        alert_id=identifier,
        rule_id="AUTH-TEST",
        title="Synthetic security alert",
        description="Integration test alert",
        hostname=f"test-{identifier}",
        source_ip="192.0.2.20",
        username="test-user",
        severity="high",
        risk_score=85,
        fingerprint=hashlib.sha256(str(identifier).encode()).hexdigest(),
        event_ids=[uuid4()],
        event_count=1,
        first_seen=now,
        last_seen=now,
        evidence=["Synthetic test evidence"],
    )

    yield item

    with SessionLocal() as session:
        session.execute(
            delete(SecurityAlertRecord).where(
                SecurityAlertRecord.fingerprint == item.fingerprint
            )
        )
        session.commit()


def persist(alert):
    with SessionLocal() as session:
        record = AlertRepository(session).save(alert)
        identifier = record.alert_id
        session.commit()

    return identifier


def test_alert_persistence(alert):
    identifier = persist(alert)

    with SessionLocal() as session:
        record = AlertRepository(session).get(identifier)

        assert record is not None
        assert record.risk_score == 85
        assert record.status == "open"


def test_alert_retrieval(alert, viewer_client):
    identifier = persist(alert)

    response = viewer_client.get(f"/api/v1/alerts/{identifier}")

    assert response.status_code == 200
    assert response.json()["alert_id"] == str(identifier)
    assert response.json()["risk_score"] == 85


def test_alert_filtering(alert, viewer_client):
    persist(alert)

    response = viewer_client.get(
        "/api/v1/alerts",
        params={
            "hostname": alert.hostname,
            "severity": "high",
            "status": "open",
        },
    )

    assert response.status_code == 200
    assert len(response.json()) == 1


def test_duplicate_alert_prevention(alert, viewer_client):
    first = persist(alert)

    duplicate = alert.model_copy(update={"alert_id": uuid4()})

    second = persist(duplicate)

    assert first == second

    response = viewer_client.get(
        "/api/v1/alerts",
        params={"hostname": alert.hostname},
    )

    assert response.status_code == 200
    assert len(response.json()) == 1


def test_missing_alert(viewer_client):
    response = viewer_client.get(f"/api/v1/alerts/{uuid4()}")
    assert response.status_code == 404


def test_invalid_alert_id(viewer_client):
    response = viewer_client.get("/api/v1/alerts/invalid")
    assert response.status_code == 422


def test_invalid_alert_severity(viewer_client):
    response = viewer_client.get(
        "/api/v1/alerts",
        params={"severity": "invalid"},
    )

    assert response.status_code == 422


def test_invalid_alert_status(viewer_client):
    response = viewer_client.get(
        "/api/v1/alerts",
        params={"status": "invalid"},
    )

    assert response.status_code == 422


def test_invalid_alert_pagination(viewer_client):
    response = viewer_client.get(
        "/api/v1/alerts",
        params={"limit": 0},
    )

    assert response.status_code == 422


def test_alert_evidence_preserved(alert, viewer_client):
    identifier = persist(alert)

    response = viewer_client.get(f"/api/v1/alerts/{identifier}")

    assert response.status_code == 200
    assert response.json()["evidence"] == alert.evidence
    assert response.json()["event_ids"] == [
        str(event_id) for event_id in alert.event_ids
    ]
