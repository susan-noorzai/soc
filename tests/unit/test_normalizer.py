from datetime import datetime, timezone

import pytest

from backend.schemas.security_event import SecurityEvent
from backend.services.normalizer import EventNormalizer


def make_event(**updates):
    data = {
        "source": " LINUX-AUTH ",
        "hostname": " UBUNTU-LAB ",
        "event_type": "auth_failure",
        "source_ip": "192.0.2.25",
        "message": " Failed SSH authentication ",
        "timestamp": "2026-12-30T10:00:00-06:00",
    }
    data.update(updates)
    return SecurityEvent(**data)


def test_source_normalization():
    result = EventNormalizer().normalize(make_event())
    assert result.source == "linux-auth"


def test_hostname_normalization():
    result = EventNormalizer().normalize(make_event())
    assert result.hostname == "ubuntu-lab"


def test_message_normalization():
    result = EventNormalizer().normalize(make_event())
    assert result.message == "Failed SSH authentication"


def test_utc_conversion():
    result = EventNormalizer().normalize(make_event())
    assert result.timestamp.hour == 16
    assert result.timestamp.tzinfo == timezone.utc


def test_naive_timestamp_rejected():
    event = make_event(
        timestamp=datetime(2026, 12, 30, 10, 0)
    )
    with pytest.raises(ValueError):
        EventNormalizer().normalize(event)


@pytest.mark.parametrize(
    "field",
    ["source", "hostname", "message"],
)
def test_empty_fields_rejected(field):
    event = make_event(**{field: "   "})
    with pytest.raises(ValueError):
        EventNormalizer().normalize(event)


def test_event_id_preserved():
    event = make_event()
    result = EventNormalizer().normalize(event)
    assert result.event_id == event.event_id


def test_normalization_idempotent():
    normalizer = EventNormalizer()
    result = normalizer.normalize(make_event())
    assert normalizer.normalize(result) == result
