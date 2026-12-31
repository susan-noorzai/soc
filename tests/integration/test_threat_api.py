"""Threat intelligence authorization tests."""

from fastapi.testclient import TestClient

from backend.main import app

BASE = "/api/v1/threat-intel"


def test_anonymous_access_denied():
    with TestClient(app) as client:
        response = client.get(f"{BASE}/ip/8.8.8.8")

    assert response.status_code == 401


def test_admin_read(admin_client):
    response = admin_client.get(f"{BASE}/ip/8.8.8.8")
    assert response.status_code == 200


def test_analyst_read(analyst_client):
    response = analyst_client.get(f"{BASE}/ip/8.8.8.8")
    assert response.status_code == 200


def test_viewer_denied(viewer_client):
    response = viewer_client.get(f"{BASE}/ip/8.8.8.8")
    assert response.status_code == 403


def test_private_ip_rejected(admin_client):
    response = admin_client.get(f"{BASE}/ip/127.0.0.1")
    assert response.status_code == 422


def test_analyst_lookup_denied(analyst_client):
    response = analyst_client.post(
        f"{BASE}/ip/8.8.8.8/lookup/abuseipdb"
    )

    assert response.status_code == 403


def test_disabled_lookup(admin_client, monkeypatch):
    monkeypatch.setenv(
        "SENTINELSOC_THREAT_LOOKUP_ENABLED", "0"
    )

    response = admin_client.post(
        f"{BASE}/ip/8.8.8.8/lookup/abuseipdb"
    )

    assert response.status_code == 403


def test_analyst_cannot_modify_ioc(analyst_client):
    response = analyst_client.put(
        f"{BASE}/iocs/8.8.8.8",
        json={"label": "Synthetic test", "confidence": 80},
    )

    assert response.status_code == 403
