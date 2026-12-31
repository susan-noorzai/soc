"""Database-backed authentication and authorization tests."""

from uuid import uuid4

from fastapi.testclient import TestClient

from backend.main import app


def test_admin_can_read_events(admin_client):
    response = admin_client.get("/api/v1/events")
    assert response.status_code == 200


def test_analyst_can_read_events(analyst_client):
    response = analyst_client.get("/api/v1/events")
    assert response.status_code == 200


def test_viewer_can_read_events(viewer_client):
    response = viewer_client.get("/api/v1/events")
    assert response.status_code == 200


def test_viewer_cannot_update_alert(viewer_client):
    response = viewer_client.patch(
        f"/api/v1/alerts/{uuid4()}/status",
        json={
            "status": "investigating",
            "reason": "Authorization test",
        },
    )
    assert response.status_code == 403


def test_anonymous_cannot_read_events():
    with TestClient(app) as client:
        response = client.get("/api/v1/events")
        assert response.status_code == 401


def test_anonymous_cannot_read_alerts():
    with TestClient(app) as client:
        response = client.get("/api/v1/alerts")
        assert response.status_code == 401


def test_invalid_token_rejected():
    with TestClient(app) as client:
        response = client.get(
            "/api/v1/events",
            headers={
                "Authorization": "Bearer invalid-token",
            },
        )
        assert response.status_code == 401


def test_viewer_cannot_ingest_events(viewer_client):
    response = viewer_client.post(
        "/api/v1/events",
        json={
            "source": "linux-auth",
            "hostname": "rbac-test",
            "event_type": "auth_failure",
            "message": "Synthetic authorization test",
        },
    )
    assert response.status_code == 403
