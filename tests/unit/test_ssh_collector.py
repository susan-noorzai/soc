"""Unit tests for SSH security log parsing."""

from collectors.ssh_collector import parse_ssh_log


def test_failed_authentication():
    event = parse_ssh_log(
        "Failed publickey for socuser "
        "from 192.0.2.25 port 12345 ssh2"
    )

    assert event["event_type"] == "auth_failure"
    assert event["username"] == "socuser"
    assert event["source_ip"] == "192.0.2.25"


def test_invalid_user():
    event = parse_ssh_log(
        "Invalid user unknown "
        "from 192.0.2.30 port 12345"
    )

    assert event["event_type"] == "auth_failure"
    assert event["username"] == "unknown"


def test_successful_authentication():
    event = parse_ssh_log(
        "Accepted publickey for socuser "
        "from 192.0.2.40 port 12345 ssh2"
    )

    assert event["event_type"] == "auth_success"


def test_unrelated_log():
    assert parse_ssh_log(
        "Server listening on port 22"
    ) is None


def test_invalid_ip():
    assert parse_ssh_log(
        "Invalid user test from invalid-ip"
    ) is None
