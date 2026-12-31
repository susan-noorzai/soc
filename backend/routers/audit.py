"""Authorized security audit retrieval API."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.exc import SQLAlchemyError

from backend.core.auth_dependencies import (
    DatabaseSession,
    require_permission,
)
from backend.core.permissions import Permission
from backend.schemas.security_audit import (
    AuditAction,
    AuditEventResponse,
    AuditOutcome,
)
from database.repositories.security_audit import AuditRepository

router = APIRouter(
    prefix="/api/v1/audit",
    tags=["Security Audit"],
    dependencies=[
        Depends(
            require_permission(Permission.READ_AUDIT_LOGS)
        )
    ],
)


@router.get("", response_model=list[AuditEventResponse])
def list_audit_events(
    db: DatabaseSession,
    action: AuditAction | None = None,
    outcome: AuditOutcome | None = None,
    actor_id: UUID | None = None,
    request_id: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
):
    try:
        records = AuditRepository(db).list_events(
            action=action,
            outcome=outcome,
            actor_id=actor_id,
            request_id=request_id,
            limit=limit,
            offset=offset,
        )

        return [
            AuditEventResponse.model_validate(record)
            for record in records
        ]

    except SQLAlchemyError:
        raise HTTPException(
            status_code=503,
            detail="Audit storage unavailable",
        ) from None
