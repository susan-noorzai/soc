"""Security alert construction and enrichment."""

import hashlib
import json

from backend.schemas.security_alert import SecurityAlert
from backend.schemas.security_event import MitreTechnique
from correlation.findings import CorrelationFinding
from integrations.mitre.attack import MitreAttackMapper


def generate_fingerprint(
    finding: CorrelationFinding,
) -> str:
    """Generate a deterministic alert fingerprint."""

    identity = {
        "rule_id": finding.rule_id,
        "hostname": finding.hostname,
        "source_ip": finding.source_ip,
        "username": finding.username,
        "event_ids": sorted({str(event_id) for event_id in finding.event_ids}),
    }

    encoded = json.dumps(
        identity,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")

    return hashlib.sha256(encoded).hexdigest()


class AlertService:
    """Convert correlation findings into security alerts."""

    def __init__(self):
        self.mapper = MitreAttackMapper()

    def create_alert(
        self,
        finding: CorrelationFinding,
    ) -> SecurityAlert:
        techniques = self.mapper.map_confirmed_techniques(finding.technique_ids)

        return SecurityAlert(
            rule_id=finding.rule_id,
            title=finding.title,
            description=finding.description,
            hostname=finding.hostname,
            source_ip=finding.source_ip,
            username=finding.username,
            severity=finding.severity,
            risk_score=finding.risk_score,
            fingerprint=generate_fingerprint(finding),
            event_ids=finding.event_ids,
            event_count=finding.event_count,
            first_seen=finding.first_seen,
            last_seen=finding.last_seen,
            evidence=finding.evidence,
            mitre_techniques=[
                MitreTechnique(
                    technique_id=technique.technique_id,
                    name=technique.name,
                    tactic=technique.tactic,
                    url=technique.url,
                )
                for technique in techniques
            ],
        )
