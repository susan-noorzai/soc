"""Integration tests for historical event queries."""

from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest

from correlation.history import EventHistory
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
def context():
    return {
        "hostname": f"history-test-{uuid4()}",
        "source_ip": "192.0.2.100",
        "end_time": datetime.now(timezone.utc),
    }


def add_event(
    session,
    context,
    *,
    seconds_ago=0,
    username="test-user",
    event_type="auth_failure",
    hostname=None,
    source_ip=None,
):
    record = SecurityEventRecord(
        event_id=uuid4(),
        timestamp=context["end_time"]
        - timedelta(seconds=seconds_ago),
        source="linux-auth",
        hostname=hostname or context["hostname"],
        event_type=event_type,
        severity="medium",
        source_ip=source_ip or context["source_ip"],
        destination_ip=None,
        username=username,
        message="Synthetic correlation test event",
        risk_score=40,
        mitre_techniques=[],
        detection_evidence=[],
    )

    session.add(record)
    session.flush()

    return record


def query_history(session, context, **kwargs):
    return EventHistory(session).authentication_failures(
        **context,
        window_seconds=300,
        **kwargs,
    )


def test_retrieve_authentication_failures(session, context):
    add_event(session, context, seconds_ago=60)
    add_event(session, context, seconds_ago=120)

    assert len(query_history(session, context)) == 2


def test_exclude_expired_events(session, context):
    add_event(session, context, seconds_ago=301)
    add_event(session, context, seconds_ago=100)

    assert len(query_history(session, context)) == 1


def test_include_window_boundary(session, context):
    add_event(session, context, seconds_ago=300)

    assert len(query_history(session, context)) == 1


def test_exclude_future_events(session, context):
    add_event(session, context, seconds_ago=-60)

    assert query_history(session, context) == []


def test_filter_by_hostname(session, context):
    add_event(session, context)
    add_event(session, context, hostname="other-host")

    assert len(query_history(session, context)) == 1


def test_filter_by_source_ip(session, context):
    add_event(session, context)
    add_event(session, context, source_ip="192.0.2.200")

    assert len(query_history(session, context)) == 1


def test_filter_by_username(session, context):
    add_event(session, context, username="alice")
    add_event(session, context, username="bob")

    results = query_history(
        session,
        context,
        username="alice",
    )

    assert len(results) == 1
    assert results[0].username == "alice"


def test_exclude_successful_authentication(session, context):
    add_event(session, context)
    add_event(session, context, event_type="auth_success")

    assert len(query_history(session, context)) == 1


def test_chronological_order(session, context):
    add_event(session, context, seconds_ago=10)
    add_event(session, context, seconds_ago=200)

    results = query_history(session, context)

    assert results[0].timestamp < results[1].timestamp


def test_empty_history(session, context):
    assert query_history(session, context) == []


def test_invalid_time_window(session, context):
    with pytest.raises(ValueError):
        EventHistory(session).authentication_failures(
            **context,
            window_seconds=0,
        )


def test_naive_timestamp_rejected(session, context):
    context["end_time"] = context["end_time"].replace(
        tzinfo=None
    )

    with pytest.raises(ValueError):
        query_history(session, context)
