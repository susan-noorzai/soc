"""Collector ingestion authentication tests."""

from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from backend.main import app

ENDPOINT = "/api/v1/collectors/events"


@pytest.fixture
def event_payload():
    return {
        "event_id": str(uuid4()),
        "source": "linux-auth",
        "hostname": f"collector-test-{uuid4().hex}",
        "event_type": "auth_failure",
        "source_ip": "192.0.2.50",
        "username": "test-user",
        "message": "Synthetic collector security test",
    }


def test_missing_collector_key(event_payload):
    with TestClient(app) as client:
        response = client.post(
            ENDPOINT,
            json=event_payload,
        )

    assert response.status_code == 401


def test_invalid_collector_key(event_payload):
    with TestClient(app) as client:
        response = client.post(
            ENDPOINT,
            json=event_payload,
            headers={"X-Collector-Key": "invalid-test-key"},
        )

    assert response.status_code == 401


def test_admin_token_cannot_replace_collector_key(
    admin_client,
    event_payload,
):
    response = admin_client.post(
        ENDPOINT,
        json=event_payload,
    )

    assert response.status_code == 401
