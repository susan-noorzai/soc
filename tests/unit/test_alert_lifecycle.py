"""Alert lifecycle state machine tests."""

import pytest

from alerts.lifecycle import (
    InvalidAlertTransition,
    validate_transition,
)
from backend.schemas.security_alert import AlertStatus


@pytest.mark.parametrize(
    ("current", "target"),
    [
        ("open", "acknowledged"),
        ("open", "investigating"),
        ("open", "false_positive"),
        ("acknowledged", "investigating"),
        ("acknowledged", "false_positive"),
        ("investigating", "resolved"),
        ("investigating", "false_positive"),
        ("investigating", "escalated"),
        ("escalated", "investigating"),
        ("escalated", "resolved"),
        ("escalated", "false_positive"),
        ("resolved", "investigating"),
        ("false_positive", "investigating"),
    ],
)
def test_valid_transition(current, target):
    validate_transition(
        AlertStatus(current),
        AlertStatus(target),
    )


@pytest.mark.parametrize(
    ("current", "target"),
    [
        ("open", "resolved"),
        ("open", "escalated"),
        ("open", "open"),
        ("acknowledged", "open"),
        ("resolved", "open"),
        ("resolved", "acknowledged"),
        ("false_positive", "resolved"),
        ("investigating", "open"),
        ("escalated", "acknowledged"),
        ("resolved", "resolved"),
    ],
)
def test_invalid_transition(current, target):
    with pytest.raises(InvalidAlertTransition):
        validate_transition(
            AlertStatus(current),
            AlertStatus(target),
        )
