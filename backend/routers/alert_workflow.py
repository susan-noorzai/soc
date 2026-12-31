"""SOC analyst workflow API."""

from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from alerts.lifecycle import InvalidAlertTransition
from alerts.workflow import AlertNotFoundError, AlertWorkflowService
from backend.schemas.alert_lifecycle import (
    AlertActivity,
    AlertAssignment,
    AlertNoteCreate,
    AlertStatistics,
    AlertStatusUpdate,
    AlertWorkflowState,
)
from database.connection import get_db

router = APIRouter(
    prefix="/api/v1/alerts",
    tags=["SOC Analyst Workflows"],
)

DatabaseSession = Annotated[Session, Depends(get_db)]


def execute_workflow(operation, *args):
    try:
        return operation(*args)
    except AlertNotFoundError as error:
        raise HTTPException(
            status_code=404,
            detail="Security alert not found",
        ) from error
    except InvalidAlertTransition as error:
        raise HTTPException(
            status_code=409,
            detail=str(error),
        ) from error
    except SQLAlchemyError as error:
        raise HTTPException(
            status_code=503,
            detail="Alert workflow storage unavailable",
        ) from error


@router.get("/statistics", response_model=AlertStatistics)
def statistics(db: DatabaseSession):
    return execute_workflow(AlertWorkflowService(db).statistics)


@router.get(
    "/{alert_id}/workflow",
    response_model=AlertWorkflowState,
)
def get_workflow(alert_id: UUID, db: DatabaseSession):
    return execute_workflow(
        AlertWorkflowService(db).get_state,
        alert_id,
    )


@router.patch(
    "/{alert_id}/status",
    response_model=AlertWorkflowState,
)
def update_status(
    alert_id: UUID,
    request: AlertStatusUpdate,
    db: DatabaseSession,
):
    return execute_workflow(
        AlertWorkflowService(db).update_status,
        alert_id,
        request,
    )


@router.patch(
    "/{alert_id}/assignment",
    response_model=AlertWorkflowState,
)
def assign_alert(
    alert_id: UUID,
    request: AlertAssignment,
    db: DatabaseSession,
):
    return execute_workflow(
        AlertWorkflowService(db).assign,
        alert_id,
        request,
    )


@router.post(
    "/{alert_id}/notes",
    response_model=AlertWorkflowState,
    status_code=201,
)
def add_note(
    alert_id: UUID,
    request: AlertNoteCreate,
    db: DatabaseSession,
):
    return execute_workflow(
        AlertWorkflowService(db).add_note,
        alert_id,
        request,
    )


@router.get(
    "/{alert_id}/history",
    response_model=list[AlertActivity],
)
def get_history(
    alert_id: UUID,
    db: DatabaseSession,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
):
    return execute_workflow(
        AlertWorkflowService(db).history,
        alert_id,
        limit,
        offset,
    )
