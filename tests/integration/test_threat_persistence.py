"""Threat intelligence persistence tests."""

from backend.threat_intelligence.enrichment import assess_ip
from backend.threat_intelligence.schemas import (
    IndicatorInput,
    ReputationResult,
)
from database.connection import SessionLocal
from database.repositories.threat_intelligence import (
    read_cache,
    save_indicator,
    write_cache,
)


def test_cache_upsert():
    with SessionLocal() as session:
        result = ReputationResult(
            provider="abuseipdb",
            ip="8.8.8.8",
            status="ok",
            abuse_score=80,
            total_reports=5,
        )

        write_cache(session, result)

        cached = read_cache(
            session, "abuseipdb", "8.8.8.8"
        )

        assert cached == result

        session.rollback()


def test_indicator_and_enrichment():
    with SessionLocal() as session:
        record = save_indicator(
            session,
            "8.8.8.8",
            IndicatorInput(
                label="Synthetic integration test",
                confidence=95,
            ),
        )

        assert record.active

        result = assess_ip(session, "8.8.8.8", 90)

        assert result["enriched_risk"] == 100
        assert result["requires_analyst_review"]

        session.rollback()
