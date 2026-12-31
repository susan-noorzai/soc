"""Protected threat intelligence and IOC endpoints."""

from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from backend.core.auth_dependencies import (
    DatabaseSession,
    require_permission,
)
from backend.core.permissions import Permission
from backend.threat_intelligence.enrichment import assess_ip
from backend.threat_intelligence.ip_policy import normalize_public_ip
from backend.threat_intelligence.schemas import (
    IndicatorInput,
    IndicatorView,
    Provider,
    ReputationResult,
)
from backend.threat_intelligence.service import LookupDenied, lookup_ip
from database.connection import Base
from database.repositories.threat_intelligence import (
    read_cache,
    read_indicator,
    save_indicator,
)

router = APIRouter(
    prefix="/api/v1/threat-intel",
    tags=["Threat Intelligence"],
)

reader = Depends(require_permission(Permission.READ_THREAT_INTEL))
manager = Depends(require_permission(Permission.MANAGE_THREAT_INTEL))
lookup_permission = Depends(require_permission(Permission.LOOKUP_THREAT_INTEL))


def public_ip(value: str) -> str:
    ip = normalize_public_ip(value)

    if ip is None:
        raise HTTPException(
            status_code=422,
            detail="Public IP address required",
        )

    return ip


@router.get("/ip/{ip}", dependencies=[reader])
def get_reputation(ip: str, db: DatabaseSession):
    address = public_ip(ip)
    indicator = read_indicator(db, address)

    return {
        "ip": address,
        "abuseipdb": read_cache(db, "abuseipdb", address),
        "virustotal": read_cache(db, "virustotal", address),
        "indicator": (
            IndicatorView.model_validate(indicator) if indicator is not None else None
        ),
    }


@router.post(
    "/ip/{ip}/lookup/{provider}",
    dependencies=[lookup_permission],
    response_model=ReputationResult,
)
def external_lookup(
    ip: str,
    provider: Provider,
    db: DatabaseSession,
):
    address = public_ip(ip)

    try:
        result = lookup_ip(db, provider, address)
        db.commit()
        return result

    except LookupDenied:
        db.rollback()
        raise HTTPException(
            status_code=403,
            detail="External lookup not authorized or configured",
        ) from None

    except ValueError:
        db.rollback()
        raise HTTPException(
            status_code=503,
            detail="Threat intelligence configuration unavailable",
        ) from None

    except SQLAlchemyError:
        db.rollback()
        raise HTTPException(
            status_code=503,
            detail="Threat intelligence storage unavailable",
        ) from None


@router.put(
    "/iocs/{ip}",
    dependencies=[manager],
    response_model=IndicatorView,
)
def update_indicator(
    ip: str,
    data: IndicatorInput,
    db: DatabaseSession,
):
    address = public_ip(ip)

    try:
        record = save_indicator(db, address, data)
        output = IndicatorView.model_validate(record)
        db.commit()
        return output

    except SQLAlchemyError:
        db.rollback()
        raise HTTPException(
            status_code=503,
            detail="Indicator storage unavailable",
        ) from None


@router.get(
    "/events/{event_id}/enrichment",
    dependencies=[
        reader,
        Depends(require_permission(Permission.READ_EVENTS)),
    ],
)
def get_event_enrichment(
    event_id: UUID,
    db: DatabaseSession,
):
    required = {"event_id", "source_ip", "risk_score"}

    tables = [
        table
        for table in Base.metadata.tables.values()
        if required <= set(table.c.keys())
    ]

    if len(tables) != 1:
        raise HTTPException(
            status_code=503,
            detail="Event storage mapping requires review",
        )

    table = tables[0]

    row = db.execute(
        select(table.c.source_ip, table.c.risk_score).where(
            table.c.event_id == event_id
        )
    ).one_or_none()

    if row is None:
        raise HTTPException(status_code=404, detail="Event not found")

    ip = normalize_public_ip(str(row.source_ip))
    risk = int(row.risk_score)

    if ip is None:
        return {
            "event_id": event_id,
            "base_risk": risk,
            "enriched_risk": risk,
            "evidence": [],
            "status": "ineligible_ip",
        }

    return {
        "event_id": event_id,
        **assess_ip(db, ip, risk),
    }
