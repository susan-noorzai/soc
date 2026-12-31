from fastapi.testclient import TestClient

from backend.main import app

client = TestClient(app)


def test_health_check():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_analyze_event(analyst_client):
    response = analyst_client.post(
        "/api/v1/events/analyze",
        json={
            "source": "linux-auth",
            "hostname": "ubuntu-lab",
            "event_type": "auth_failure",
            "message": "Failed authentication",
        },
    )

    assert response.status_code == 200
    assert response.json()["risk_score"] == 40


def test_invalid_event(analyst_client):
    response = analyst_client.post(
        "/api/v1/events/analyze",
        json={"event_type": "invalid_event_type"},
    )

    assert response.status_code == 422
