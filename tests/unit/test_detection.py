import pytest
from pydantic import ValidationError

from backend.schemas.security_event import (
    EventType,
    SecurityEvent,
    Severity,
)
from detection.engine import DetectionEngine


def create_event(event_type):
    return SecurityEvent(
        source="test",
        hostname="ubuntu-lab",
        event_type=event_type,
        message="Synthetic security event",
    )


@pytest.mark.parametrize(
    "event_type, expected_severity, expected_score",
    [
        (EventType.AUTH_FAILURE, Severity.MEDIUM, 40),
        (EventType.AUTH_SUCCESS, Severity.INFO, 0),
        (EventType.NETWORK_ALERT, Severity.HIGH, 75),
        (EventType.MALWARE_ALERT, Severity.CRITICAL, 95),
        (EventType.FILE_CHANGE, Severity.LOW, 20),
        (EventType.SYSTEM_EVENT, Severity.INFO, 0),
    ],
)
def test_detection_rules(
    event_type,
    expected_severity,
    expected_score,
):
    result = DetectionEngine().analyze(create_event(event_type))

    assert result.severity == expected_severity
    assert result.risk_score == expected_score


def test_invalid_ip_address():
    with pytest.raises(ValidationError):
        SecurityEvent(
            source="test",
            hostname="ubuntu-lab",
            event_type=EventType.AUTH_FAILURE,
            source_ip="999.999.999.999",
            message="Invalid IP address test",
        )


def test_invalid_risk_score():
    with pytest.raises(ValidationError):
        SecurityEvent(
            source="test",
            hostname="ubuntu-lab",
            event_type=EventType.SYSTEM_EVENT,
            message="Invalid risk score test",
            risk_score=150,
        )
