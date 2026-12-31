"""Suricata event normalization tests."""

from uuid import UUID

import pytest

from collectors.suricata_normalizer import normalize_suricata_event


@pytest.fixture
def document():
    return {
        "timestamp": "2026-12-30T12:00:00.123456+0000",
        "event_type": "alert",
        "flow_id": 10001,
        "src_ip": "192.0.2.10",
        "dest_ip": "192.0.2.20",
        "src_port": 45000,
        "dest_port": 80,
        "proto": "TCP",
        "alert": {
            "signature_id": 9900017,
            "signature": "Synthetic laboratory alert",
            "severity": 1,
        },
    }


def test_network_alert(document):
    event = normalize_suricata_event(document, "suricata-lab")

    assert isinstance(event.event_id, UUID)
    assert event.source == "suricata"
    assert event.hostname == "suricata-lab"
    assert event.event_type.value == "network_alert"
    assert str(event.source_ip) == "192.0.2.10"
    assert str(event.destination_ip) == "192.0.2.20"
    assert "9900017" in event.message


def test_stable_identity(document):
    first = normalize_suricata_event(document, "suricata-lab")
    second = normalize_suricata_event(document, "suricata-lab")

    assert first.event_id == second.event_id


def test_distinct_signature(document):
    first = normalize_suricata_event(document, "suricata-lab")

    document["alert"]["signature_id"] = 9900018

    second = normalize_suricata_event(document, "suricata-lab")

    assert first.event_id != second.event_id


def test_non_alert_ignored(document):
    document["event_type"] = "flow"

    assert normalize_suricata_event(document, "suricata-lab") is None


@pytest.mark.parametrize(
    "field,value",
    [
        ("src_ip", "invalid-ip"),
        ("dest_ip", "invalid-ip"),
        ("timestamp", "2026-12-30T12:00:00"),
        ("dest_port", 70000),
    ],
)
def test_invalid_document(document, field, value):
    document[field] = value

    with pytest.raises(ValueError):
        normalize_suricata_event(document, "suricata-lab")


def test_invalid_signature(document):
    document["alert"]["signature_id"] = -1

    with pytest.raises(ValueError):
        normalize_suricata_event(document, "suricata-lab")
