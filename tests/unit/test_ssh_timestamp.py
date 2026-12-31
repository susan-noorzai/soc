"""Tests for SSH event timestamp preservation."""

from collectors.ssh_collector import (
    extract_timestamp,
    parse_ssh_log,
)


def test_docker_timestamp():
    line = "2026-12-30T21:58:21.675314296Z SSH event"
    assert extract_timestamp(line) == (
        "2026-12-30T21:58:21.675314+00:00"
    )


def test_timestamp_utc_conversion():
    line = "2026-12-30T15:58:21-06:00 SSH event"
    assert extract_timestamp(line) == (
        "2026-12-30T21:58:21+00:00"
    )


def test_missing_timestamp():
    assert extract_timestamp("Invalid user test") is None


def test_invalid_timestamp():
    assert extract_timestamp("invalid-date SSH event") is None


def test_empty_log():
    assert extract_timestamp("") is None


def test_naive_timestamp():
    line = "2026-12-30T21:58:21 SSH event"
    assert extract_timestamp(line) is None


def test_event_timestamp_preserved():
    line = (
        "2026-12-30T21:58:21Z "
        "Invalid user test-user from 192.0.2.25 port 55176"
    )

    event = parse_ssh_log(line)

    assert event is not None
    assert event["timestamp"] == "2026-12-30T21:58:21+00:00"
    assert event["event_type"] == "auth_failure"


def test_event_without_timestamp():
    line = "Invalid user test-user from 192.0.2.25 port 55176"

    event = parse_ssh_log(line)

    assert event is not None
    assert "timestamp" not in event
