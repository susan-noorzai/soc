"""Authenticated Wazuh ingestion integration tests."""

from datetime import UTC, datetime
from uuid import uuid4, uuid5

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, select

from backend.main import app
from backend.services.collector_credentials import (
    CollectorCredentialService,
)
from collectors.wazuh_normalizer import normalize_wazuh_event
from database.alert_models import SecurityAlertRecord
from database.collector_models import CollectorCredentialRecord
from database.connection import SessionLocal
from database.models import SecurityEventRecord

ENDPOINT = "/api/v1/collectors/events"


@pytest.fixture
def wazuh_case():
    hostname = f"wazuh-test-{uuid4().hex}"

    with SessionLocal() as session:
        credential = CollectorCredentialService(session).issue_wazuh(
            name=hostname,
            hostname=hostname,
        )
        session.commit()

    try:
        yield credential, hostname
    finally:
        with SessionLocal() as session:
            session.execute(
                delete(SecurityAlertRecord).where(
                    SecurityAlertRecord.hostname.in_(
                        [hostname, hostname + "-other"]
                    )
                )
            )

            session.execute(
                delete(SecurityEventRecord).where(
                    SecurityEventRecord.hostname.in_(
                        [hostname, hostname + "-other"]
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


def document(hostname, file_change=False):
    data = {
        "@timestamp": datetime.now(UTC).isoformat(),
        "wazuh": {
            "agent": {"name": hostname},
            "event": {"id": str(uuid4())},
        },
        "event": {
            "category": ["authentication"],
            "outcome": "failure",
        },
        "source": {"ip": "192.0.2.80"},
        "user": {"name": "test-user"},
    }

    if file_change:
        data["wazuh"]["integration"] = {"name": "wazuh-fim"}
        data["event"] = {
            "category": ["file"],
            "action": "modified",
        }
        data["file"] = {"path": "/opt/lab/test.conf"}
        del data["source"]
        del data["user"]

    return {
        "_index": "wazuh-events-v5-system-activity",
        "_source": data,
    }


def submit(client, credential, event):
    return client.post(
        ENDPOINT,
        json=event,
        headers={"X-Collector-Key": credential.key},
    )


def test_wazuh_authentication_ingestion(wazuh_case):
    credential, hostname = wazuh_case

    event = normalize_wazuh_event(document(hostname))
    payload = event.model_dump(mode="json")

    identifier = uuid5(
        credential.collector_id,
        str(event.event_id),
    )

    with TestClient(app) as client:
        for _ in range(2):
            response = submit(client, credential, payload)
            assert response.status_code == 200
            assert response.json()["event_id"] == str(identifier)

    with SessionLocal() as session:
        records = session.scalars(
            select(SecurityEventRecord).where(
                SecurityEventRecord.hostname == hostname
            )
        ).all()

        assert len(records) == 1
        assert records[0].source == "wazuh"
        assert records[0].risk_score == 40


def test_wazuh_file_change_ingestion(wazuh_case):
    credential, hostname = wazuh_case

    event = normalize_wazuh_event(
        document(hostname, file_change=True)
    )

    identifier = uuid5(
        credential.collector_id,
        str(event.event_id),
    )

    with TestClient(app) as client:
        response = submit(
            client,
            credential,
            event.model_dump(mode="json"),
        )

    assert response.status_code == 200

    with SessionLocal() as session:
        record = session.get(SecurityEventRecord, identifier)

        assert record is not None
        assert record.event_type == "file_change"
        assert record.source_ip is None


@pytest.mark.parametrize(
    "field",
    ["source", "hostname", "event_type"],
)
def test_wazuh_scope_enforced(wazuh_case, field):
    credential, hostname = wazuh_case

    event = normalize_wazuh_event(document(hostname))
    payload = event.model_dump(mode="json")

    payload[field] = {
        "source": "linux-auth",
        "hostname": hostname + "-other",
        "event_type": "network_alert",
    }[field]

    with TestClient(app) as client:
        response = submit(client, credential, payload)

    assert response.status_code == 403


def test_wazuh_automatic_correlation(wazuh_case):
    credential, hostname = wazuh_case

    with TestClient(app) as client:
        for _ in range(5):
            event = normalize_wazuh_event(document(hostname))

            response = submit(
                client,
                credential,
                event.model_dump(mode="json"),
            )

            assert response.status_code == 200

    with SessionLocal() as session:
        alerts = session.scalars(
            select(SecurityAlertRecord).where(
                SecurityAlertRecord.hostname == hostname
            )
        ).all()

        assert any(
            alert.rule_id == "AUTH-001"
            and alert.event_count == 5
            for alert in alerts
        )
