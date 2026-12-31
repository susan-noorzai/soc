"""Behavioral authentication correlation rules."""

from backend.schemas.security_event import (
    EventType,
    SecurityEvent,
    Severity,
)
from correlation.findings import CorrelationFinding
from database.models import SecurityEventRecord


def unique_events(
    events: list[SecurityEventRecord],
) -> list[SecurityEventRecord]:
    """Remove duplicate event identifiers."""

    records = {
        event.event_id: event
        for event in events
    }

    return sorted(
        records.values(),
        key=lambda event: event.timestamp,
    )


def detect_brute_force(
    event: SecurityEvent,
    history: list[SecurityEventRecord],
    threshold: int,
) -> CorrelationFinding | None:
    """Detect repeated failures against one account."""

    if (
        event.event_type != EventType.AUTH_FAILURE
        or event.source_ip is None
        or not event.username
    ):
        return None

    matches = unique_events([
        record
        for record in history
        if record.username == event.username
    ])

    if len(matches) < threshold:
        return None

    return CorrelationFinding(
        rule_id="AUTH-001",
        title="Suspected SSH Brute Force",
        description=(
            "Repeated authentication failures "
            "against the same account."
        ),
        hostname=event.hostname,
        source_ip=str(event.source_ip),
        username=event.username,
        severity=Severity.HIGH,
        risk_score=85,
        technique_ids=["T1110.001"],
        event_ids=[record.event_id for record in matches],
        event_count=len(matches),
        first_seen=matches[0].timestamp,
        last_seen=matches[-1].timestamp,
        evidence=[
            f"Failed authentication count: {len(matches)}",
            f"Target account: {event.username}",
        ],
    )


def detect_password_spraying(
    event: SecurityEvent,
    history: list[SecurityEventRecord],
    threshold: int,
) -> CorrelationFinding | None:
    """Detect failures across multiple user accounts."""

    if (
        event.event_type != EventType.AUTH_FAILURE
        or event.source_ip is None
    ):
        return None

    matches = unique_events([
        record
        for record in history
        if record.username
    ])

    accounts = {
        record.username
        for record in matches
    }

    if len(accounts) < threshold:
        return None

    return CorrelationFinding(
        rule_id="AUTH-002",
        title="Suspected Password Spraying",
        description=(
            "Authentication failures targeting "
            "multiple accounts from one source."
        ),
        hostname=event.hostname,
        source_ip=str(event.source_ip),
        severity=Severity.HIGH,
        risk_score=90,
        technique_ids=["T1110.003"],
        event_ids=[record.event_id for record in matches],
        event_count=len(matches),
        first_seen=matches[0].timestamp,
        last_seen=matches[-1].timestamp,
        evidence=[
            f"Distinct target accounts: {len(accounts)}",
            f"Failed authentication count: {len(matches)}",
        ],
    )


def detect_suspicious_login(
    event: SecurityEvent,
    history: list[SecurityEventRecord],
    threshold: int,
) -> CorrelationFinding | None:
    """Detect successful authentication after failures."""

    if (
        event.event_type != EventType.AUTH_SUCCESS
        or event.source_ip is None
        or not event.username
    ):
        return None

    matches = unique_events([
        record
        for record in history
        if record.username == event.username
        and record.timestamp < event.timestamp
        and record.event_id != event.event_id
    ])

    if len(matches) < threshold:
        return None

    return CorrelationFinding(
        rule_id="AUTH-003",
        title="Suspicious Successful Login",
        description=(
            "Successful authentication following "
            "repeated failures against the same account."
        ),
        hostname=event.hostname,
        source_ip=str(event.source_ip),
        username=event.username,
        severity=Severity.HIGH,
        risk_score=95,
        technique_ids=["T1078"],
        event_ids=[
            record.event_id for record in matches
        ] + [event.event_id],
        event_count=len(matches) + 1,
        first_seen=matches[0].timestamp,
        last_seen=event.timestamp,
        evidence=[
            f"Previous authentication failures: {len(matches)}",
            "Successful authentication observed.",
            "Possible account compromise; investigation required.",
        ],
    )
