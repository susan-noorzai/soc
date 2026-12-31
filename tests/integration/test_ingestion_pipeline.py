"""End-to-end automated security alert pipeline tests."""

from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete
from sqlalchemy.exc import SQLAlchemyError

from alerts.service import AlertService
from backend.main import app
from database.alert_models import SecurityAlertRecord
from database.connection import SessionLocal
from database.models import SecurityEventRecord

client = TestClient(app)


@pytest.fixture
def hostname():
    name = f"pipeline-test-{uuid4()}"

    yield name

    with SessionLocal() as session:
        session.execute(
            delete(SecurityAlertRecord).where(SecurityAlertRecord.hostname == name)
        )
        session.execute(
            delete(SecurityEventRecord).where(SecurityEventRecord.hostname == name)
        )
        session.commit()


def payload(
    hostname,
    username="alice",
    event_type="auth_failure",
    timestamp=None,
):
    return {
        "event_id": str(uuid4()),
        "timestamp": (timestamp or datetime.now(timezone.utc)).isoformat(),
        "source": "linux-auth",
        "hostname": hostname,
        "event_type": event_type,
        "source_ip": "192.0.2.150",
        "username": username,
        "message": "Synthetic authentication telemetry",
    }


def submit(data):
    response = client.post("/api/v1/events", json=data)
    assert response.status_code == 200, response.text
    return response.json()


def get_alerts(hostname):
    response = client.get(
        "/api/v1/alerts",
        params={"hostname": hostname},
    )
    assert response.status_code == 200
    return response.json()


def test_no_alert_below_threshold(hostname):
    for _ in range(4):
        submit(payload(hostname))

    assert get_alerts(hostname) == []


def test_automatic_brute_force_alert(hostname):
    for _ in range(5):
        submit(payload(hostname))

    alerts = get_alerts(hostname)

    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "AUTH-001"
    assert alerts[0]["risk_score"] == 85
    assert alerts[0]["event_count"] == 5


def test_automatic_password_spraying_alert(hostname):
    for index in range(5):
        submit(payload(hostname, username=f"user-{index}"))

    alerts = get_alerts(hostname)

    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "AUTH-002"


def test_automatic_suspicious_login_alert(hostname):
    for _ in range(5):
        submit(payload(hostname))

    submit(payload(hostname, event_type="auth_success"))

    rules = {alert["rule_id"] for alert in get_alerts(hostname)}

    assert rules == {"AUTH-001", "AUTH-003"}


def test_duplicate_event_does_not_create_alert(hostname):
    for _ in range(4):
        submit(payload(hostname))

    data = payload(hostname)

    submit(data)
    submit(data)
    submit(data)

    alerts = get_alerts(hostname)

    assert len(alerts) == 1
    assert alerts[0]["event_count"] == 5


def test_alert_contains_mitre_metadata(hostname):
    for _ in range(5):
        submit(payload(hostname))

    alert = get_alerts(hostname)[0]

    assert alert["mitre_techniques"][0]["technique_id"] == "T1110.001"
    assert alert["mitre_techniques"][0]["name"] == "Password Guessing"
    assert len(alert["fingerprint"]) == 64


def test_alert_references_persistent_events(hostname):
    for _ in range(5):
        submit(payload(hostname))

    alert = get_alerts(hostname)[0]

    for event_id in alert["event_ids"]:
        response = client.get(f"/api/v1/events/{event_id}")
        assert response.status_code == 200


def test_independent_correlation_windows(hostname):
    now = datetime.now(timezone.utc)

    for index in range(4):
        submit(
            payload(
                hostname,
                username=f"user-{index}",
                timestamp=now - timedelta(seconds=400),
            )
        )

    submit(payload(hostname, username="user-4", timestamp=now))

    alerts = get_alerts(hostname)

    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "AUTH-002"


def test_normal_login_does_not_create_alert(hostname):
    submit(payload(hostname, event_type="auth_success"))

    assert get_alerts(hostname) == []


def test_transaction_rollback(hostname, monkeypatch):
    for _ in range(4):
        submit(payload(hostname))

    def fail_alert_creation(self, finding):
        raise SQLAlchemyError("Synthetic storage failure")

    monkeypatch.setattr(
        AlertService,
        "create_alert",
        fail_alert_creation,
    )

    data = payload(hostname)

    response = client.post("/api/v1/events", json=data)

    assert response.status_code == 503

    response = client.get(f"/api/v1/events/{data['event_id']}")

    assert response.status_code == 404
    assert get_alerts(hostname) == []
