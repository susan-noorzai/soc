"""API integration tests for detection enrichment."""

from fastapi.testclient import TestClient

from backend.main import app

client = TestClient(app)


def create_payload():
    return {
        "source": "linux-auth",
        "hostname": "ubuntu-lab",
        "event_type": "auth_failure",
        "source_ip": "192.0.2.25",
        "username": "test-user",
        "message": "Synthetic SSH authentication failure",
    }


def test_api_returns_detection_evidence():
    response = client.post(
        "/api/v1/events/analyze",
        json=create_payload(),
    )

    assert response.status_code == 200

    result = response.json()

    assert result["detection_evidence"]
    assert result["severity"] == "medium"
    assert result["risk_score"] == 40
    assert result["mitre_techniques"] == []


def test_api_replaces_untrusted_classification():
    payload = create_payload()

    payload.update(
        {
            "severity": "critical",
            "risk_score": 100,
            "detection_evidence": ["Untrusted evidence"],
            "mitre_techniques": [
                {
                    "technique_id": "T1110",
                    "name": "Brute Force",
                    "tactic": "Credential Access",
                    "url": (
                        "https://attack.mitre.org/"
                        "techniques/T1110/"
                    ),
                }
            ],
        }
    )

    response = client.post(
        "/api/v1/events/analyze",
        json=payload,
    )

    assert response.status_code == 200

    result = response.json()

    assert result["risk_score"] == 40
    assert result["severity"] == "medium"
    assert result["mitre_techniques"] == []
    assert (
        "Untrusted evidence"
        not in result["detection_evidence"]
    )


def test_api_preserves_timestamp():
    payload = create_payload()
    payload["timestamp"] = "2026-12-30T12:00:00-06:00"

    response = client.post(
        "/api/v1/events/analyze",
        json=payload,
    )

    assert response.status_code == 200
    assert response.json()["timestamp"] == (
        "2026-12-30T18:00:00Z"
    )
