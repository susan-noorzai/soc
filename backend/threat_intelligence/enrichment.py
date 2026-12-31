"""Explainable reputation-based risk assessment."""

from datetime import UTC, datetime

from sqlalchemy.orm import Session

from database.repositories.threat_intelligence import (
    read_cache,
    read_indicator,
)


def assess_ip(
    db: Session,
    ip: str,
    base_risk: int,
) -> dict:
    if not 0 <= base_risk <= 100:
        raise ValueError("Invalid base risk")

    abuse = read_cache(db, "abuseipdb", ip)
    virus = read_cache(db, "virustotal", ip)
    indicator = read_indicator(db, ip)

    adjustment = 0
    evidence = []

    if (
        indicator is not None
        and indicator.active
        and indicator.expires_at > datetime.now(UTC)
        and indicator.confidence >= 80
    ):
        adjustment = max(adjustment, 20)
        evidence.append("Active high-confidence local IOC")

    if (
        abuse is not None
        and abuse.status == "ok"
        and abuse.abuse_score is not None
        and abuse.abuse_score >= 75
        and (abuse.total_reports or 0) >= 1
    ):
        adjustment = max(adjustment, 15)
        evidence.append("Elevated AbuseIPDB confidence")

    if (
        virus is not None
        and virus.status == "ok"
        and (virus.malicious or 0) >= 3
    ):
        adjustment = max(adjustment, 15)
        evidence.append("Multiple VirusTotal malicious assessments")

    return {
        "ip": ip,
        "base_risk": base_risk,
        "enriched_risk": min(100, base_risk + adjustment),
        "evidence": evidence,
        "requires_analyst_review": bool(evidence),
    }
