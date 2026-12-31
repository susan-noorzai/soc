"""Wazuh file integrity monitoring normalization tests."""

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
                "action": "modified",
                "category": ["file"],
            },
            "wazuh": {
                "event": {"id": str(uuid4())},
                "agent": {"name": "Ubuntu-Lab"},
                "integration": {"name": "wazuh-fim"},
            },
            "file": {
                "path": "/opt/sentinelsoc-lab/test.conf",
            },
        },
    }


@pytest.mark.parametrize(
    "action",
    ["created", "modified", "deleted"],
)
def test_file_change_mapping(document, action):
    document["_source"]["event"]["action"] = action

    result = normalize_wazuh_event(document)

    assert result.event_type.value == "file_change"
    assert result.hostname == "ubuntu-lab"
    assert action in result.message
    assert "test.conf" in result.message


def test_optional_username(document):
    result = normalize_wazuh_event(document)

    assert result.username is None
    assert result.source_ip is None


def test_known_username(document):
    document["_source"]["user"] = {"name": "test-user"}

    result = normalize_wazuh_event(document)

    assert result.username == "test-user"


def test_relative_path_rejected(document):
    document["_source"]["file"]["path"] = "test.conf"

    with pytest.raises(ValueError):
        normalize_wazuh_event(document)


def test_missing_file_path_rejected(document):
    del document["_source"]["file"]["path"]

    with pytest.raises(ValueError):
        normalize_wazuh_event(document)


def test_unsupported_action(document):
    document["_source"]["event"]["action"] = "unknown"

    assert normalize_wazuh_event(document) is None
