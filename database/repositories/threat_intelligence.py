"""Transactional IP reputation and IOC persistence."""

from datetime import UTC, datetime, timedelta

from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from backend.threat_intelligence.schemas import (
    IndicatorInput,
    Provider,
    ReputationResult,
)
from database.threat_models import (
    ThreatIndicatorRecord,
    ThreatReputationRecord,
)


def read_cache(
    db: Session,
    provider: Provider,
    ip: str,
) -> ReputationResult | None:
    record = db.get(
        ThreatReputationRecord,
        {"provider": provider, "ip": ip},
    )

    if record is None or record.expires_at <= datetime.now(UTC):
        return None

    return ReputationResult.model_validate(record.payload)


def write_cache(db: Session, result: ReputationResult) -> None:
    if result.status not in {"ok", "not_found"}:
        return

    minutes = 60 if result.status == "ok" else 15

    values = {
        "provider": result.provider,
        "ip": result.ip,
        "payload": result.model_dump(mode="json"),
        "expires_at": datetime.now(UTC) + timedelta(minutes=minutes),
    }

    statement = insert(ThreatReputationRecord).values(**values)

    statement = statement.on_conflict_do_update(
        index_elements=["provider", "ip"],
        set_={
            "payload": statement.excluded.payload,
            "expires_at": statement.excluded.expires_at,
        },
    )

    db.execute(statement)


def read_indicator(
    db: Session, ip: str
) -> ThreatIndicatorRecord | None:
    return db.get(ThreatIndicatorRecord, ip)


def save_indicator(
    db: Session,
    ip: str,
    data: IndicatorInput,
) -> ThreatIndicatorRecord:
    now = datetime.now(UTC)

    values = {
        "ip": ip,
        "label": data.label,
        "confidence": data.confidence,
        "active": data.active,
        "updated_at": now,
        "expires_at": now + timedelta(days=30),
    }

    statement = insert(ThreatIndicatorRecord).values(**values)

    statement = statement.on_conflict_do_update(
        index_elements=["ip"],
        set_={
            name: value
            for name, value in values.items()
            if name != "ip"
        },
    )

    db.execute(statement)

    record = db.get(
        ThreatIndicatorRecord,
        ip,
        populate_existing=True,
    )

    if record is None:
        raise RuntimeError("Indicator persistence failed")

    return record
