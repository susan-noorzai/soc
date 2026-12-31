"""Tests for MITRE-enriched security events."""

import pytest
from pydantic import ValidationError

from backend.schemas.security_event import (
    EventType,
    MitreTechnique,
    SecurityEvent,
)


def create_event(**kwargs):
    return SecurityEvent(
        source="linux-auth",
        hostname="ubuntu-lab",
        event_type=EventType.AUTH_FAILURE,
        message="Synthetic security event",
        **kwargs,
    )


def create_technique():
    return MitreTechnique(
        technique_id="T1110",
        name="Brute Force",
        tactic="Credential Access",
        url="https://attack.mitre.org/techniques/T1110/",
    )


def test_default_mitre_techniques():
    event = create_event()

    assert event.mitre_techniques == []


def test_default_detection_evidence():
    event = create_event()

    assert event.detection_evidence == []


def test_enriched_event():
    event = create_event(
        mitre_techniques=[create_technique()],
        detection_evidence=[
            "Synthetic repeated authentication failures"
        ],
    )

    assert event.mitre_techniques[0].technique_id == "T1110"
    assert len(event.detection_evidence) == 1


def test_invalid_technique_id():
    with pytest.raises(ValidationError):
        MitreTechnique(
            technique_id="INVALID",
            name="Invalid technique",
            tactic="Discovery",
            url="https://attack.mitre.org/",
        )


def test_subtechnique_id():
    technique = MitreTechnique(
        technique_id="T1110.003",
        name="Password Spraying",
        tactic="Credential Access",
        url="https://attack.mitre.org/techniques/T1110/003/",
    )

    assert technique.technique_id == "T1110.003"


def test_independent_default_lists():
    first = create_event()
    second = create_event()

    first.mitre_techniques.append(create_technique())
    first.detection_evidence.append("Synthetic evidence")

    assert second.mitre_techniques == []
    assert second.detection_evidence == []


def test_json_serialization():
    event = create_event(
        mitre_techniques=[create_technique()]
    )

    data = event.model_dump(mode="json")

    assert data["mitre_techniques"][0]["technique_id"] == "T1110"


def test_event_id_preserved():
    event = create_event()

    enriched = event.model_copy(
        update={
            "mitre_techniques": [create_technique()]
        }
    )

    assert enriched.event_id == event.event_id
    assert enriched.timestamp == event.timestamp
