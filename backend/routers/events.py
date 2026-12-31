"""Persistent security event API."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from backend.core.auth_dependencies import require_permission
from backend.core.permissions import Permission
from backend.schemas.security_event import (
    EventType,
    SecurityEvent,
    Severity,
)
from backend.services.ingestion import IngestionService
from database.connection import get_db
from database.repositories.security_events import (
    SecurityEventRepository,
)

router = APIRouter(
    prefix="/api/v1/events",
    tags=["Security Events"],
)

DatabaseSession = Annotated[Session, Depends(get_db)]


@router.post(
    "",
    response_model=SecurityEvent,
    dependencies=[Depends(require_permission(Permission.INGEST_EVENTS))],
)
def ingest_event(
    event: SecurityEvent,
    session: DatabaseSession,
):
    try:
        return IngestionService(session).ingest(event)
    except ValueError as error:
        raise HTTPException(
            status_code=422,
            detail="Invalid security event",
        ) from error
    except SQLAlchemyError as error:
        raise HTTPException(
            status_code=503,
            detail="Security event storage unavailable",
        ) from error


@router.get(
    "",
    response_model=list[SecurityEvent],
    dependencies=[Depends(require_permission(Permission.READ_EVENTS))],
)
def list_events(
    session: DatabaseSession,
    limit: Annotated[int, Query(ge=1, le=1000)] = 100,
    offset: Annotated[int, Query(ge=0)] = 0,
    severity: Severity | None = None,
    event_type: EventType | None = None,
    hostname: Annotated[
        str | None,
        Query(max_length=255),
    ] = None,
):
    repository = SecurityEventRepository(session)

    try:
        return repository.list_events(
            limit=limit,
            offset=offset,
            severity=severity.value if severity else None,
            event_type=event_type.value if event_type else None,
            hostname=hostname,
        )
    except SQLAlchemyError as error:
        raise HTTPException(
            status_code=503,
            detail="Security event storage unavailable",
        ) from error


@router.get(
    "/{event_id}",
    response_model=SecurityEvent,
    dependencies=[Depends(require_permission(Permission.READ_EVENTS))],
)
def get_event(
    event_id: UUID,
    session: DatabaseSession,
):
    repository = SecurityEventRepository(session)

    try:
        event = repository.get_by_id(event_id)
    except SQLAlchemyError as error:
        raise HTTPException(
            status_code=503,
            detail="Security event storage unavailable",
        ) from error

    if event is None:
        raise HTTPException(
            status_code=404,
            detail="Security event not found",
        )

    return event
