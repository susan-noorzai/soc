"""Tests for security event detection enrichment."""

import pytest

from backend.schemas.security_event import (
    EventType,
    MitreTechnique,
    SecurityEvent,
    Severity,
)
from detection.engine import DetectionEngine


def create_event(**overrides):
    data = {
        "source": "linux-auth",
        "hostname": "ubuntu-lab",
        "event_type": EventType.AUTH_FAILURE,
        "source_ip": "192.0.2.25",
        "username": "test-user",
        "message": "Synthetic authentication failure",
    }

    data.update(overrides)
    return SecurityEvent(**data)


def test_authentication_evidence():
    result = DetectionEngine().analyze(create_event())

    assert result.detection_evidence
    assert (
        "Authentication failure reported"
        in result.detection_evidence
    )


def test_source_ip_evidence():
    result = DetectionEngine().analyze(create_event())

    assert (
        "Source IP: 192.0.2.25"
        in result.detection_evidence
    )


def test_username_evidence():
    result = DetectionEngine().analyze(create_event())

    assert (
        "Username: test-user"
        in result.detection_evidence
    )


def test_single_failure_not_brute_force():
    result = DetectionEngine().analyze(create_event())

    assert result.mitre_techniques == []
    assert result.risk_score == 40
    assert result.severity == Severity.MEDIUM


def test_client_evidence_replaced():
    event = create_event(
        detection_evidence=["Untrusted client evidence"]
    )

    result = DetectionEngine().analyze(event)

    assert (
        "Untrusted client evidence"
        not in result.detection_evidence
    )


def test_client_mitre_classification_removed():
    event = create_event(
        mitre_techniques=[
            MitreTechnique(
                technique_id="T1110",
                name="Brute Force",
                tactic="Credential Access",
                url="https://attack.mitre.org/techniques/T1110/",
            )
        ]
    )

    result = DetectionEngine().analyze(event)

    assert result.mitre_techniques == []


def test_client_risk_score_replaced():
    event = create_event(
        risk_score=100,
        severity=Severity.CRITICAL,
    )

    result = DetectionEngine().analyze(event)

    assert result.risk_score == 40
    assert result.severity == Severity.MEDIUM


def test_event_identity_preserved():
    event = create_event()
    result = DetectionEngine().analyze(event)

    assert result.event_id == event.event_id
    assert result.timestamp == event.timestamp


def test_mapper_integration():
    result = DetectionEngine()._map_techniques(
        ["T1110", "T1110", "T9999"]
    )

    assert len(result) == 1
    assert result[0].technique_id == "T1110"
    assert result[0].name == "Brute Force"


def test_original_event_not_modified():
    event = create_event()
    DetectionEngine().analyze(event)

    assert event.detection_evidence == []
    assert event.risk_score == 0


@pytest.mark.parametrize("event_type", list(EventType))
def test_all_event_types_generate_evidence(event_type):
    event = create_event(event_type=event_type)
    result = DetectionEngine().analyze(event)

    assert result.detection_evidence


def test_successful_login_not_valid_accounts_attack():
    event = create_event(
        event_type=EventType.AUTH_SUCCESS
    )

    result = DetectionEngine().analyze(event)

    assert result.mitre_techniques == []
    assert result.risk_score == 0


def test_generic_network_alert_not_network_discovery():
    event = create_event(
        event_type=EventType.NETWORK_ALERT
    )

    result = DetectionEngine().analyze(event)

    assert result.mitre_techniques == []
    assert result.risk_score == 75
