"""Database-backed correlation engine tests."""

from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest

from backend.schemas.security_event import SecurityEvent
from correlation.engine import CorrelationEngine
from database.connection import SessionLocal
from database.models import SecurityEventRecord


@pytest.fixture
def session():
    with SessionLocal() as db:
        try:
            yield db
        finally:
            db.rollback()


@pytest.fixture
def hostname():
    return f"correlation-test-{uuid4()}"


@pytest.fixture
def engine(session):
    return CorrelationEngine(
        session,
        window_seconds=300,
        brute_force_threshold=5,
        spraying_threshold=5,
        suspicious_login_threshold=5,
    )


def create_event(
    session,
    hostname,
    *,
    username="alice",
    source_ip="192.0.2.100",
    event_type="auth_failure",
    seconds_ago=0,
):
    event = SecurityEvent(
        timestamp=datetime.now(timezone.utc)
        - timedelta(seconds=seconds_ago),
        source="linux-auth",
        hostname=hostname,
        event_type=event_type,
        source_ip=source_ip,
        username=username,
        message="Synthetic correlation test",
    )

    record = SecurityEventRecord(
        event_id=event.event_id,
        timestamp=event.timestamp,
        source=event.source,
        hostname=event.hostname,
        event_type=event.event_type.value,
        severity=event.severity.value,
        source_ip=(
            str(event.source_ip)
            if event.source_ip is not None
            else None
        ),
        destination_ip=None,
        username=event.username,
        message=event.message,
        risk_score=event.risk_score,
        mitre_techniques=[],
        detection_evidence=[],
    )

    session.add(record)
    session.flush()

    return event


def test_single_failure(session, hostname, engine):
    event = create_event(session, hostname)

    assert engine.analyze(event) == []


def test_brute_force_threshold(session, hostname, engine):
    for _ in range(5):
        event = create_event(session, hostname)

    findings = engine.analyze(event)

    assert len(findings) == 1
    assert findings[0].rule_id == "AUTH-001"
    assert findings[0].event_count == 5


def test_below_brute_force_threshold(
    session, hostname, engine
):
    for _ in range(4):
        event = create_event(session, hostname)

    assert engine.analyze(event) == []


def test_password_spraying(session, hostname, engine):
    for index in range(5):
        event = create_event(
            session,
            hostname,
            username=f"user-{index}",
        )

    findings = engine.analyze(event)

    assert len(findings) == 1
    assert findings[0].rule_id == "AUTH-002"


def test_spraying_requires_distinct_accounts(
    session, hostname, engine
):
    for _ in range(6):
        event = create_event(session, hostname)

    findings = engine.analyze(event)

    assert all(
        finding.rule_id != "AUTH-002"
        for finding in findings
    )


def test_suspicious_successful_login(
    session, hostname, engine
):
    for _ in range(5):
        create_event(
            session,
            hostname,
            seconds_ago=10,
        )

    event = create_event(
        session,
        hostname,
        event_type="auth_success",
    )

    findings = engine.analyze(event)

    assert len(findings) == 1
    assert findings[0].rule_id == "AUTH-003"
    assert findings[0].event_count == 6


def test_normal_successful_login(
    session, hostname, engine
):
    event = create_event(
        session,
        hostname,
        event_type="auth_success",
    )

    assert engine.analyze(event) == []


def test_expired_failures(session, hostname, engine):
    for _ in range(5):
        create_event(
            session,
            hostname,
            seconds_ago=600,
        )

    event = create_event(session, hostname)

    assert engine.analyze(event) == []


def test_source_ip_isolation(session, hostname, engine):
    for _ in range(5):
        create_event(
            session,
            hostname,
            source_ip="192.0.2.200",
        )

    event = create_event(session, hostname)

    assert engine.analyze(event) == []


def test_hostname_isolation(session, hostname, engine):
    for _ in range(5):
        create_event(
            session,
            f"other-{hostname}",
        )

    event = create_event(session, hostname)

    assert engine.analyze(event) == []


def test_missing_source_ip(session, hostname, engine):
    event = create_event(
        session,
        hostname,
        source_ip=None,
    )

    assert engine.analyze(event) == []


def test_unrelated_event_type(session, hostname, engine):
    event = create_event(
        session,
        hostname,
        event_type="system_event",
    )

    assert engine.analyze(event) == []


def test_mitre_classification(session, hostname, engine):
    for _ in range(5):
        event = create_event(session, hostname)

    finding = engine.analyze(event)[0]

    assert finding.technique_ids == ["T1110.001"]
    assert finding.risk_score == 85
    assert len(finding.event_ids) == 5


def test_invalid_configuration(session):
    with pytest.raises(ValueError):
        CorrelationEngine(
            session,
            window_seconds=0,
            brute_force_threshold=5,
            spraying_threshold=5,
            suspicious_login_threshold=5,
        )
