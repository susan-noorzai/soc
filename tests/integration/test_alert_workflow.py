"""Integration tests for persistent SOC analyst workflows."""

import hashlib
from datetime import datetime, timezone
from uuid import uuid4

import pytest
from sqlalchemy import delete

from backend.schemas.security_alert import SecurityAlert
from database.alert_models import SecurityAlertRecord
from database.connection import SessionLocal
from database.repositories.security_alerts import AlertRepository

BASE = "/api/v1/alerts"


@pytest.fixture
def alert_id():
    identifier = uuid4()
    now = datetime.now(timezone.utc)

    alert = SecurityAlert(
        alert_id=identifier,
        rule_id="WORKFLOW-TEST",
        title="Synthetic workflow alert",
        description="SOC workflow integration test",
        hostname=f"workflow-{identifier}",
        source_ip="192.0.2.50",
        username="test-user",
        severity="high",
        risk_score=85,
        fingerprint=hashlib.sha256(str(identifier).encode()).hexdigest(),
        event_ids=[uuid4()],
        event_count=1,
        first_seen=now,
        last_seen=now,
        evidence=["Synthetic workflow evidence"],
    )

    with SessionLocal() as session:
        AlertRepository(session).save(alert)
        session.commit()

    yield identifier

    with SessionLocal() as session:
        session.execute(
            delete(SecurityAlertRecord).where(
                SecurityAlertRecord.alert_id == identifier
            )
        )
        session.commit()


def test_initial_workflow_state(analyst_client, alert_id):
    response = analyst_client.get(f"{BASE}/{alert_id}/workflow")

    assert response.status_code == 200
    assert response.json()["status"] == "open"
    assert response.json()["assigned_to"] is None


def test_status_update(analyst_client, alert_id):
    response = analyst_client.patch(
        f"{BASE}/{alert_id}/status",
        json={
            "status": "investigating",
            "reason": "Investigation started",
        },
    )

    assert response.status_code == 200
    assert response.json()["status"] == "investigating"
    assert response.json()["updated_at"] is not None


def test_invalid_status_transition(analyst_client, alert_id):
    response = analyst_client.patch(
        f"{BASE}/{alert_id}/status",
        json={
            "status": "resolved",
            "reason": "Invalid transition test",
        },
    )

    assert response.status_code == 409

    state = analyst_client.get(f"{BASE}/{alert_id}/workflow")
    assert state.json()["status"] == "open"

    history = analyst_client.get(f"{BASE}/{alert_id}/history")
    assert history.json() == []


def test_alert_assignment(analyst_client, alert_id):
    response = analyst_client.patch(
        f"{BASE}/{alert_id}/assignment",
        json={
            "assignee": "analyst-1",
        },
    )

    assert response.status_code == 200
    assert response.json()["assigned_to"] == "analyst-1"


def test_alert_reassignment(analyst_client, alert_id):
    for assignee in ("analyst-1", "analyst-2"):
        response = analyst_client.patch(
            f"{BASE}/{alert_id}/assignment",
            json={
                "assignee": assignee,
            },
        )
        assert response.status_code == 200

    assert response.json()["assigned_to"] == "analyst-2"


def test_alert_unassignment(analyst_client, alert_id):
    analyst_client.patch(
        f"{BASE}/{alert_id}/assignment",
        json={
            "assignee": "analyst-1",
        },
    )

    response = analyst_client.patch(
        f"{BASE}/{alert_id}/assignment",
        json={
            "assignee": None,
        },
    )

    assert response.status_code == 200
    assert response.json()["assigned_to"] is None


def test_duplicate_assignment_activity(analyst_client, alert_id):
    payload = {
        "assignee": "analyst-1",
    }

    for _ in range(2):
        response = analyst_client.patch(
            f"{BASE}/{alert_id}/assignment",
            json=payload,
        )
        assert response.status_code == 200

    history = analyst_client.get(f"{BASE}/{alert_id}/history")

    assert history.status_code == 200
    assert len(history.json()) == 1


def test_investigation_note(client_factory, alert_id):
    analyst_client, user_id = client_factory("analyst")
    response = analyst_client.post(
        f"{BASE}/{alert_id}/notes",
        json={
            "content": "Reviewed authentication evidence.",
        },
    )

    assert response.status_code == 201

    history = analyst_client.get(f"{BASE}/{alert_id}/history")

    assert history.status_code == 200
    assert history.json()[0]["action"] == "note_added"
    assert history.json()[0]["actor"] == str(user_id)
    assert history.json()[0]["reason"] == ("Reviewed authentication evidence.")


def test_persistent_workflow_state(analyst_client, alert_id):
    response = analyst_client.patch(
        f"{BASE}/{alert_id}/status",
        json={
            "status": "investigating",
            "reason": "Persistent state test",
        },
    )

    assert response.status_code == 200

    with SessionLocal() as session:
        record = session.get(SecurityAlertRecord, alert_id)

        assert record is not None
        assert record.status == "investigating"
        assert record.updated_at is not None


def test_activity_history_pagination(analyst_client, alert_id):
    for index in range(3):
        response = analyst_client.post(
            f"{BASE}/{alert_id}/notes",
            json={
                "content": f"Investigation note {index}",
            },
        )
        assert response.status_code == 201

    response = analyst_client.get(
        f"{BASE}/{alert_id}/history",
        params={"limit": 1, "offset": 1},
    )

    assert response.status_code == 200
    assert len(response.json()) == 1
    assert response.json()[0]["reason"] == ("Investigation note 1")


def test_alert_statistics(analyst_client, alert_id):
    response = analyst_client.get(f"{BASE}/statistics")

    assert response.status_code == 200

    data = response.json()

    assert data["total"] >= 1
    assert data["by_status"]["open"] >= 1
    assert data["by_severity"]["high"] >= 1
    assert data["unassigned"] >= 1


@pytest.mark.parametrize(
    "endpoint",
    ["workflow", "history"],
)
def test_missing_alert(analyst_client, endpoint):
    response = analyst_client.get(f"{BASE}/{uuid4()}/{endpoint}")

    assert response.status_code == 404


def test_actor_spoofing_rejected(analyst_client, alert_id):
    response = analyst_client.post(
        f"{BASE}/{alert_id}/notes",
        json={
            "actor": "forged-identity",
            "content": "Validation test",
        },
    )

    assert response.status_code == 422


def test_empty_note(analyst_client, alert_id):
    response = analyst_client.post(
        f"{BASE}/{alert_id}/notes",
        json={
            "content": " ",
        },
    )

    assert response.status_code == 422


def test_invalid_history_pagination(analyst_client, alert_id):
    response = analyst_client.get(
        f"{BASE}/{alert_id}/history",
        params={"limit": 0},
    )

    assert response.status_code == 422


def test_unexpected_request_fields(analyst_client, alert_id):
    response = analyst_client.post(
        f"{BASE}/{alert_id}/notes",
        json={
            "content": "Validation test",
            "unexpected": True,
        },
    )

    assert response.status_code == 422
