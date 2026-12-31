"""Wazuh authentication normalization tests."""

from uuid import uuid4

import pytest

from collectors.wazuh_normalizer import normalize_wazuh_event


@pytest.fixture
def document():
    return {
        "_index": ".ds-wazuh-events-v5-system-activity-000001",
        "_source": {
            "@timestamp": "2026-12-30T12:00:00Z",
            "event": {
                "category": ["authentication"],
                "outcome": "failure",
            },
            "wazuh": {
                "event": {"id": str(uuid4())},
                "agent": {"name": "Ubuntu-Lab"},
            },
            "source": {"ip": "192.0.2.50"},
            "user": {"name": "test-user"},
        },
    }


@pytest.mark.parametrize(
    "outcome, expected",
    [
        ("failure", "auth_failure"),
        ("success", "auth_success"),
    ],
)
def test_authentication_mapping(document, outcome, expected):
    document["_source"]["event"]["outcome"] = outcome

    result = normalize_wazuh_event(document)

    assert result.event_type.value == expected
    assert result.source == "wazuh"
    assert result.hostname == "ubuntu-lab"
    assert result.username == "test-user"
    assert str(result.source_ip) == "192.0.2.50"


def test_stable_event_identity(document):
    first = normalize_wazuh_event(document)
    second = normalize_wazuh_event(document)

    assert first.event_id == second.event_id


def test_unsupported_event(document):
    document["_source"]["event"]["category"] = ["process"]

    assert normalize_wazuh_event(document) is None


def test_finding_not_counted_as_event(document):
    document["_index"] = "wazuh-findings-v5-system-activity"

    assert normalize_wazuh_event(document) is None


def test_invalid_ip_rejected(document):
    document["_source"]["source"]["ip"] = "invalid-ip"

    with pytest.raises(ValueError):
        normalize_wazuh_event(document)


def test_missing_timezone_rejected(document):
    document["_source"]["@timestamp"] = "2026-12-30T12:00:00"

    with pytest.raises(ValueError):
        normalize_wazuh_event(document)
