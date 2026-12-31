"""Wazuh telemetry replay tests."""

from pathlib import Path

import pytest

from collectors.wazuh_collector import iter_events, main

FIXTURE = (
    Path(__file__).resolve().parents[1]
    / "fixtures"
    / "wazuh"
    / "sample_events.jsonl"
)


def test_replay_supported_events():
    events = list(iter_events(FIXTURE))

    assert len(events) == 2
    assert {event.event_type.value for event in events} == {
        "auth_failure",
        "file_change",
    }


def test_replay_stable_identity():
    first = list(iter_events(FIXTURE))
    second = list(iter_events(FIXTURE))

    assert [event.event_id for event in first] == [
        event.event_id for event in second
    ]


def test_dry_run_requires_no_key(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("Dry run accessed a credential")

    monkeypatch.setattr(
        "collectors.wazuh_collector.read_key",
        forbidden,
    )

    assert main([str(FIXTURE), "--dry-run"]) == 0


def test_invalid_json_rejected(tmp_path):
    path = tmp_path / "invalid.jsonl"
    path.write_text("invalid-json")

    with pytest.raises(ValueError):
        list(iter_events(path))
