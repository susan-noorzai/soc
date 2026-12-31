"""Restricted machine telemetry ingestion."""

from typing import Literal
from uuid import UUID, uuid5

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel
from sqlalchemy.exc import SQLAlchemyError

from backend.core.auth_dependencies import DatabaseSession
from backend.core.collector_dependencies import CurrentCollector
from backend.schemas.security_event import EventType, SecurityEvent
from backend.services.ingestion import IngestionService

router = APIRouter(
    prefix="/api/v1/collectors",
    tags=["Collector Ingestion"],
)


class CollectorEventReceipt(BaseModel):
    event_id: UUID
    status: Literal["accepted"] = "accepted"


@router.post("/events", response_model=CollectorEventReceipt)
def ingest_collector_event(
    event: SecurityEvent,
    collector: CurrentCollector,
    db: DatabaseSession,
):
    authentication_types = {
        EventType.AUTH_SUCCESS,
        EventType.AUTH_FAILURE,
    }

    allowed_types = {
        "ssh": authentication_types,
        "wazuh": authentication_types | {EventType.FILE_CHANGE},
        "suricata": {EventType.NETWORK_ALERT},
    }

    if (
        collector.collector_type not in allowed_types
        or event.source.strip().lower() != collector.source
        or event.hostname.strip().lower() != collector.hostname
        or event.event_type not in allowed_types[
            collector.collector_type
        ]
    ):
        raise HTTPException(
            status_code=403,
            detail="Event outside authorized collector scope",
        )

    if event.event_type in authentication_types and (
        event.source_ip is None
        or not (event.username and event.username.strip())
    ):
        raise HTTPException(
            status_code=422,
            detail="Authentication telemetry requires IP and username",
        )

    if collector.collector_type == "suricata" and (
        event.source_ip is None or event.destination_ip is None
    ):
        raise HTTPException(
            status_code=422,
            detail="Network telemetry requires source and destination IPs",
        )

    scoped_id = uuid5(
        collector.collector_id,
        str(event.event_id),
    )

    scoped_event = event.model_copy(
        update={
            "event_id": scoped_id,
            "hostname": collector.hostname,
            "source": collector.source,
        }
    )

    try:
        result = IngestionService(db).ingest(scoped_event)

        return CollectorEventReceipt(
            event_id=result.event_id
        )

    except ValueError:
        raise HTTPException(
            status_code=422,
            detail="Invalid collector event",
        ) from None

    except SQLAlchemyError:
        raise HTTPException(
            status_code=503,
            detail="Telemetry storage unavailable",
        ) from None
