"""End-to-end automated security alert pipeline tests."""

from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from sqlalchemy import delete
from sqlalchemy.exc import SQLAlchemyError

from alerts.service import AlertService
from database.alert_models import SecurityAlertRecord
from database.connection import SessionLocal
from database.models import SecurityEventRecord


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


def submit(admin_client, data):
    response = admin_client.post("/api/v1/events", json=data)
    assert response.status_code == 200, response.text
    return response.json()


def get_alerts(viewer_client, hostname):
    response = viewer_client.get(
        "/api/v1/alerts",
        params={"hostname": hostname},
    )
    assert response.status_code == 200
    return response.json()


def test_no_alert_below_threshold(hostname, admin_client, viewer_client):
    for _ in range(4):
        submit(admin_client, payload(hostname))

    assert get_alerts(viewer_client, hostname) == []


def test_automatic_brute_force_alert(hostname, admin_client, viewer_client):
    for _ in range(5):
        submit(admin_client, payload(hostname))

    alerts = get_alerts(viewer_client, hostname)

    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "AUTH-001"
    assert alerts[0]["risk_score"] == 85
    assert alerts[0]["event_count"] == 5


def test_automatic_password_spraying_alert(hostname, admin_client, viewer_client):
    for index in range(5):
        submit(admin_client, payload(hostname, username=f"user-{index}"))

    alerts = get_alerts(viewer_client, hostname)

    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "AUTH-002"


def test_automatic_suspicious_login_alert(hostname, admin_client, viewer_client):
    for _ in range(5):
        submit(admin_client, payload(hostname))

    submit(admin_client, payload(hostname, event_type="auth_success"))

    rules = {alert["rule_id"] for alert in get_alerts(viewer_client, hostname)}

    assert rules == {"AUTH-001", "AUTH-003"}


def test_duplicate_event_does_not_create_alert(hostname, admin_client, viewer_client):
    for _ in range(4):
        submit(admin_client, payload(hostname))

    data = payload(hostname)

    submit(admin_client, data)
    submit(admin_client, data)
    submit(admin_client, data)

    alerts = get_alerts(viewer_client, hostname)

    assert len(alerts) == 1
    assert alerts[0]["event_count"] == 5


def test_alert_contains_mitre_metadata(hostname, admin_client, viewer_client):
    for _ in range(5):
        submit(admin_client, payload(hostname))

    alert = get_alerts(viewer_client, hostname)[0]

    assert alert["mitre_techniques"][0]["technique_id"] == "T1110.001"
    assert alert["mitre_techniques"][0]["name"] == "Password Guessing"
    assert len(alert["fingerprint"]) == 64


def test_alert_references_persistent_events(hostname, admin_client, viewer_client):
    for _ in range(5):
        submit(admin_client, payload(hostname))

    alert = get_alerts(viewer_client, hostname)[0]

    for event_id in alert["event_ids"]:
        response = viewer_client.get(f"/api/v1/events/{event_id}")
        assert response.status_code == 200


def test_independent_correlation_windows(hostname, admin_client, viewer_client):
    now = datetime.now(timezone.utc)

    for index in range(4):
        submit(
            admin_client,
            payload(
                hostname,
                username=f"user-{index}",
                timestamp=now - timedelta(seconds=400),
            ),
        )

    submit(admin_client, payload(hostname, username="user-4", timestamp=now))

    alerts = get_alerts(viewer_client, hostname)

    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "AUTH-002"


def test_normal_login_does_not_create_alert(hostname, admin_client, viewer_client):
    submit(admin_client, payload(hostname, event_type="auth_success"))

    assert get_alerts(viewer_client, hostname) == []


def test_transaction_rollback(hostname, monkeypatch, admin_client, viewer_client):
    for _ in range(4):
        submit(admin_client, payload(hostname))

    def fail_alert_creation(self, finding):
        raise SQLAlchemyError("Synthetic storage failure")

    monkeypatch.setattr(
        AlertService,
        "create_alert",
        fail_alert_creation,
    )

    data = payload(hostname)

    response = admin_client.post("/api/v1/events", json=data)

    assert response.status_code == 503

    response = viewer_client.get(f"/api/v1/events/{data['event_id']}")

    assert response.status_code == 404
    assert get_alerts(viewer_client, hostname) == []
