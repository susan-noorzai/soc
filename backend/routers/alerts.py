"""Security alert retrieval endpoints."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from backend.core.auth_dependencies import require_permission
from backend.core.permissions import Permission
from backend.schemas.security_alert import AlertStatus, SecurityAlert
from backend.schemas.security_event import Severity
from database.alert_models import SecurityAlertRecord
from database.connection import get_db
from database.repositories.security_alerts import AlertRepository

router = APIRouter(
    prefix="/api/v1/alerts",
    tags=["Security Alerts"],
)

DatabaseSession = Annotated[Session, Depends(get_db)]


def serialize_alert(record: SecurityAlertRecord) -> SecurityAlert:
    """Convert a database record into an API response."""

    return SecurityAlert(
        alert_id=record.alert_id,
        created_at=record.created_at,
        rule_id=record.rule_id,
        title=record.title,
        description=record.description,
        hostname=record.hostname,
        source_ip=str(record.source_ip),
        username=record.username,
        severity=record.severity,
        risk_score=record.risk_score,
        status=record.status,
        fingerprint=record.fingerprint,
        event_ids=record.event_ids,
        event_count=record.event_count,
        first_seen=record.first_seen,
        last_seen=record.last_seen,
        mitre_techniques=record.mitre_techniques,
        evidence=record.evidence,
    )


@router.get(
    "",
    response_model=list[SecurityAlert],
    dependencies=[Depends(require_permission(Permission.READ_ALERTS))],
)
def list_alerts(
    db: DatabaseSession,
    severity: Severity | None = None,
    status: AlertStatus | None = None,
    hostname: str | None = None,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
):
    """Retrieve persistent security alerts."""

    repository = AlertRepository(db)

    records = repository.list_alerts(
        severity=severity.value if severity else None,
        status=status.value if status else None,
        hostname=hostname,
        limit=limit,
        offset=offset,
    )

    return [serialize_alert(record) for record in records]


@router.get(
    "/{alert_id}",
    response_model=SecurityAlert,
    dependencies=[Depends(require_permission(Permission.READ_ALERTS))],
)
def get_alert(
    alert_id: UUID,
    db: DatabaseSession,
):
    """Retrieve an individual security alert."""

    repository = AlertRepository(db)
    record = repository.get(alert_id)

    if record is None:
        raise HTTPException(
            status_code=404,
            detail="Security alert not found",
        )

    return serialize_alert(record)
