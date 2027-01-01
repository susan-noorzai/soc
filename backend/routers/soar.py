from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from backend.core.auth_dependencies import (
    DatabaseSession,
    require_permission,
)
from backend.core.permissions import Permission, Role
from database.soar_models import (
    IncidentActivityRecord,
    IncidentNotificationRecord,
    IncidentRecord,
    ResponseActionRecord,
)
from response.phase21.incidents import (
    add_note,
    change_incident_status,
    create_incident,
    load_alert,
    sync_recent_alerts,
)
from response.phase21.playbooks import (
    PLAYBOOKS,
    approve_response,
    reject_response,
    request_response,
)

router = APIRouter(
    prefix="/api/v1/soar",
    tags=["Incident Response"],
)

ReadAccess = Annotated[
    object,
    Depends(require_permission(Permission.READ_ALERTS)),
]

WriteAccess = Annotated[
    object,
    Depends(require_permission(Permission.UPDATE_ALERTS)),
]


class AlertRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    alert_id: str = Field(min_length=1, max_length=100)


class NoteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    note: str = Field(min_length=1, max_length=2000)


class StatusRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["investigating", "resolved"]


class PlaybookRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    playbook: Literal["evidence_review", "isolate_lab_network"]

    reason: str = Field(min_length=1, max_length=1000)


def actor_id(access):
    return str(access.user_id)


def require_admin(access):
    role = Role(getattr(access.role, "value", access.role))

    if role != Role.ADMIN:
        raise HTTPException(403, "Administrator approval required")


def write(session, operation, *args, **kwargs):
    try:
        result = operation(session, *args, **kwargs)

        session.commit()

        return result

    except LookupError as exc:
        session.rollback()

        raise HTTPException(404, str(exc)) from exc

    except ValueError as exc:
        session.rollback()

        raise HTTPException(409, str(exc)) from exc

    except IntegrityError as exc:
        session.rollback()

        raise HTTPException(409, "Conflicting response operation") from exc


def incident_response(item):
    return {
        "id": item.id,
        "source_alert_id": item.source_alert_id,
        "hostname": item.hostname,
        "title": item.title,
        "severity": item.severity,
        "risk_score": item.risk_score,
        "status": item.status,
        "created_by": item.created_by,
        "created_at": item.created_at,
        "updated_at": item.updated_at,
    }


def action_response(item):
    return {
        "id": item.id,
        "incident_id": item.incident_id,
        "playbook": item.playbook,
        "reason": item.reason,
        "status": item.status,
        "requested_by": item.requested_by,
        "approved_by": item.approved_by,
        "approved_at": item.approved_at,
        "result": item.result,
        "created_at": item.created_at,
        "updated_at": item.updated_at,
    }


@router.get("/incidents")
def list_incidents(
    session: DatabaseSession,
    access: ReadAccess,
    limit: int = Query(100, ge=1, le=200),
    offset: int = Query(0, ge=0),
):
    records = session.scalars(
        select(IncidentRecord)
        .order_by(IncidentRecord.created_at.desc())
        .offset(offset)
        .limit(limit)
    )

    return [incident_response(item) for item in records]


@router.post("/incidents/from-alert")
def incident_from_alert(
    payload: AlertRequest,
    session: DatabaseSession,
    access: WriteAccess,
):
    def operation(db):
        alert = load_alert(db, payload.alert_id)

        return create_incident(db, alert, actor_id(access))

    incident, created = write(session, operation)

    return {
        **incident_response(incident),
        "newly_created": created,
    }


@router.post("/incidents/sync")
def sync_incidents(
    session: DatabaseSession,
    access: WriteAccess,
    hours: int = Query(24, ge=1, le=168),
):
    return write(
        session,
        sync_recent_alerts,
        actor_id(access),
        hours=hours,
    )


@router.get("/incidents/{incident_id}")
def get_incident(
    incident_id: int,
    session: DatabaseSession,
    access: ReadAccess,
):
    item = session.get(IncidentRecord, incident_id)

    if item is None:
        raise HTTPException(404, "Incident not found")

    return incident_response(item)


@router.post("/incidents/{incident_id}/notes")
def incident_note(
    incident_id: int,
    payload: NoteRequest,
    session: DatabaseSession,
    access: WriteAccess,
):
    incident = write(
        session,
        add_note,
        incident_id,
        actor_id(access),
        payload.note,
    )

    return incident_response(incident)


@router.post("/incidents/{incident_id}/status")
def incident_status(
    incident_id: int,
    payload: StatusRequest,
    session: DatabaseSession,
    access: WriteAccess,
):
    incident = write(
        session,
        change_incident_status,
        incident_id,
        actor_id(access),
        payload.status,
    )

    return incident_response(incident)


@router.get("/playbooks")
def list_playbooks(access: WriteAccess):
    return [{"name": name, **details} for name, details in PLAYBOOKS.items()]


@router.post("/incidents/{incident_id}/actions")
def create_action(
    incident_id: int,
    payload: PlaybookRequest,
    session: DatabaseSession,
    access: WriteAccess,
):
    action = write(
        session,
        request_response,
        incident_id,
        actor_id(access),
        payload.playbook,
        payload.reason,
    )

    return action_response(action)


@router.get("/incidents/{incident_id}/actions")
def list_actions(
    incident_id: int,
    session: DatabaseSession,
    access: WriteAccess,
    limit: int = Query(100, ge=1, le=200),
    offset: int = Query(0, ge=0),
):
    records = session.scalars(
        select(ResponseActionRecord)
        .where(ResponseActionRecord.incident_id == incident_id)
        .order_by(ResponseActionRecord.id.desc())
        .offset(offset)
        .limit(limit)
    )

    return [action_response(item) for item in records]


@router.post("/actions/{action_id}/approve")
def approve_action(
    action_id: int,
    session: DatabaseSession,
    access: WriteAccess,
):
    require_admin(access)

    action = write(
        session,
        approve_response,
        action_id,
        actor_id(access),
    )

    return action_response(action)


@router.post("/actions/{action_id}/reject")
def reject_action(
    action_id: int,
    session: DatabaseSession,
    access: WriteAccess,
):
    require_admin(access)

    action = write(
        session,
        reject_response,
        action_id,
        actor_id(access),
    )

    return action_response(action)


@router.get("/incidents/{incident_id}/history")
def incident_history(
    incident_id: int,
    session: DatabaseSession,
    access: WriteAccess,
    limit: int = Query(100, ge=1, le=200),
    offset: int = Query(0, ge=0),
):
    records = session.scalars(
        select(IncidentActivityRecord)
        .where(IncidentActivityRecord.incident_id == incident_id)
        .order_by(IncidentActivityRecord.id.desc())
        .offset(offset)
        .limit(limit)
    )

    return [
        {
            "id": item.id,
            "action_id": item.action_id,
            "actor": item.actor,
            "action": item.action,
            "details": item.details,
            "created_at": item.created_at,
        }
        for item in records
    ]


@router.get("/notifications")
def notifications(
    session: DatabaseSession,
    access: WriteAccess,
    limit: int = Query(100, ge=1, le=200),
    offset: int = Query(0, ge=0),
):
    records = session.scalars(
        select(IncidentNotificationRecord)
        .order_by(IncidentNotificationRecord.created_at.desc())
        .offset(offset)
        .limit(limit)
    )

    return [
        {
            "id": item.id,
            "incident_id": item.incident_id,
            "message": item.message,
            "severity": item.severity,
            "created_at": item.created_at,
        }
        for item in records
    ]
