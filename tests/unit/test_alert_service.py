"""Security alert construction tests."""

from datetime import datetime, timezone
from uuid import uuid4

import pytest

from alerts.service import AlertService, generate_fingerprint
from correlation.findings import CorrelationFinding


@pytest.fixture
def finding():
    now = datetime.now(timezone.utc)

    return CorrelationFinding(
        rule_id="AUTH-001",
        title="Suspected Brute Force",
        description="Repeated authentication failures",
        hostname="test-server",
        source_ip="192.0.2.10",
        username="alice",
        severity="high",
        risk_score=85,
        technique_ids=["T1110"],
        event_ids=[uuid4() for _ in range(5)],
        event_count=5,
        first_seen=now,
        last_seen=now,
        evidence=["Five failed authentication attempts"],
    )


def test_alert_creation(finding):
    alert = AlertService().create_alert(finding)

    assert alert.rule_id == "AUTH-001"
    assert alert.risk_score == 85
    assert alert.event_count == 5
    assert alert.status.value == "open"


def test_fingerprint_length(finding):
    assert len(generate_fingerprint(finding)) == 64


def test_fingerprint_deterministic(finding):
    assert generate_fingerprint(finding) == generate_fingerprint(finding)


def test_fingerprint_event_order(finding):
    reordered = finding.model_copy(
        update={"event_ids": list(reversed(finding.event_ids))}
    )

    assert generate_fingerprint(finding) == generate_fingerprint(reordered)


def test_different_rule_fingerprint(finding):
    changed = finding.model_copy(update={"rule_id": "AUTH-002"})

    assert generate_fingerprint(finding) != generate_fingerprint(changed)


def test_different_events_fingerprint(finding):
    changed = finding.model_copy(update={"event_ids": [uuid4()]})

    assert generate_fingerprint(finding) != generate_fingerprint(changed)


def test_mitre_enrichment(finding):
    alert = AlertService().create_alert(finding)

    assert len(alert.mitre_techniques) == 1
    assert alert.mitre_techniques[0].technique_id == "T1110"


def test_evidence_preserved(finding):
    alert = AlertService().create_alert(finding)

    assert alert.evidence == finding.evidence
    assert alert.event_ids == finding.event_ids


def test_unknown_mitre_technique(finding):
    changed = finding.model_copy(update={"technique_ids": ["T9999"]})

    alert = AlertService().create_alert(changed)

    assert alert.mitre_techniques == []
