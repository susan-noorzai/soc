"""Alert lifecycle transition policies."""

from backend.schemas.security_alert import AlertStatus

ALLOWED_TRANSITIONS = {
    AlertStatus.OPEN: {
        AlertStatus.ACKNOWLEDGED,
        AlertStatus.INVESTIGATING,
        AlertStatus.FALSE_POSITIVE,
    },
    AlertStatus.ACKNOWLEDGED: {
        AlertStatus.INVESTIGATING,
        AlertStatus.FALSE_POSITIVE,
    },
    AlertStatus.INVESTIGATING: {
        AlertStatus.RESOLVED,
        AlertStatus.FALSE_POSITIVE,
        AlertStatus.ESCALATED,
    },
    AlertStatus.ESCALATED: {
        AlertStatus.INVESTIGATING,
        AlertStatus.RESOLVED,
        AlertStatus.FALSE_POSITIVE,
    },
    AlertStatus.RESOLVED: {
        AlertStatus.INVESTIGATING,
    },
    AlertStatus.FALSE_POSITIVE: {
        AlertStatus.INVESTIGATING,
    },
}


class InvalidAlertTransition(ValueError):
    """An alert status transition violates workflow policy."""


def validate_transition(
    current: AlertStatus,
    target: AlertStatus,
) -> None:
    """Reject transitions not allowed by lifecycle policy."""

    if target not in ALLOWED_TRANSITIONS[current]:
        raise InvalidAlertTransition(
            f"Cannot transition from {current.value} to {target.value}"
        )
