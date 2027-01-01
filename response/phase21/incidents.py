from datetime import UTC, datetime, timedelta
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert

from database.alert_models import SecurityAlertRecord
from database.soar_models import (
    IncidentActivityRecord,
    IncidentNotificationRecord,
    IncidentRecord,
    ResponseActionRecord,
    utc_now,
)


def normalized(value):
    return str(getattr(value, "value", value)).lower()


def add_activity(
    session,
    incident_id,
    actor,
    action,
    details=None,
    action_id=None,
):
    session.add(
        IncidentActivityRecord(
            incident_id=incident_id,
            action_id=action_id,
            actor=actor,
            action=action,
            details=details or {},
        )
    )


def load_incident(session, incident_id):
    incident = session.scalar(
        select(IncidentRecord)
        .where(IncidentRecord.id == incident_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )

    if incident is None:
        raise LookupError("Incident not found")

    return incident


def load_alert(session, identifier):
    column = SecurityAlertRecord.__table__.c.alert_id

    try:
        value = UUID(identifier) if column.type.python_type is UUID else identifier
    except ValueError as exc:
        raise ValueError("Invalid alert identifier") from exc

    alert = session.scalar(
        select(SecurityAlertRecord).where(SecurityAlertRecord.alert_id == value)
    )

    if alert is None:
        raise LookupError("Security alert not found")

    return alert


def create_incident(session, alert, actor):
    identifier = str(alert.alert_id)
    severity = normalized(alert.severity)
    risk = int(alert.risk_score or 0)

    events = alert.event_ids or []

    snapshot = {
        "alert_id": identifier,
        "rule_id": str(alert.rule_id),
        "hostname": str(alert.hostname),
        "severity": severity,
        "risk_score": risk,
        "event_count": (len(events) if isinstance(events, (list, tuple)) else 0),
    }

    statement = (
        insert(IncidentRecord)
        .values(
            source_alert_id=identifier,
            hostname=str(alert.hostname),
            title=f"Security incident: {alert.rule_id}"[:255],
            severity=severity,
            risk_score=risk,
            status="open",
            created_by=actor,
            alert_snapshot=snapshot,
            created_at=utc_now(),
            updated_at=utc_now(),
        )
        .on_conflict_do_nothing(index_elements=["source_alert_id"])
        .returning(IncidentRecord.id)
    )

    incident_id = session.scalar(statement)

    if incident_id is None:
        existing = session.scalar(
            select(IncidentRecord).where(IncidentRecord.source_alert_id == identifier)
        )

        return existing, False

    incident = session.get(IncidentRecord, incident_id)

    add_activity(
        session,
        incident.id,
        actor,
        "incident_created",
        {"source_alert_id": identifier},
    )

    session.add(
        IncidentNotificationRecord(
            incident_id=incident.id,
            severity=severity,
            message=(f"New {severity} security incident requires investigation."),
        )
    )

    session.flush()

    return incident, True


def sync_recent_alerts(session, actor, hours=24):
    if not 1 <= hours <= 168:
        raise ValueError("Hours must be between 1 and 168")

    cutoff = datetime.now(UTC) - timedelta(hours=hours)

    alerts = list(
        session.scalars(
            select(SecurityAlertRecord)
            .where(SecurityAlertRecord.created_at >= cutoff)
            .order_by(SecurityAlertRecord.created_at)
            .limit(2001)
        )
    )

    if len(alerts) > 2000:
        raise ValueError("Select a shorter alert time range")

    created = 0

    for alert in alerts:
        severity = normalized(alert.severity)
        status = normalized(alert.status)
        risk = int(alert.risk_score or 0)

        if status in {
            "resolved",
            "closed",
            "dismissed",
            "false_positive",
        }:
            continue

        if severity in {"high", "critical"} or risk >= 80:
            _, was_created = create_incident(session, alert, actor)

            created += int(was_created)

    return {
        "alerts_reviewed": len(alerts),
        "incidents_created": created,
    }


def add_note(session, incident_id, actor, note):
    incident = load_incident(session, incident_id)

    note = note.strip()

    if not 1 <= len(note) <= 2000:
        raise ValueError("Invalid investigation note")

    if incident.status == "resolved":
        raise ValueError("Incident is already resolved")

    add_activity(
        session,
        incident_id,
        actor,
        "investigation_note",
        {"note": note},
    )

    incident.updated_at = utc_now()

    session.flush()

    return incident


def change_incident_status(session, incident_id, actor, new_status):
    incident = load_incident(session, incident_id)

    transitions = {
        "open": {"investigating"},
        "investigating": {"resolved"},
        "resolved": {"investigating"},
    }

    if new_status not in transitions.get(incident.status, set()):
        raise ValueError("Invalid incident status transition")

    if new_status == "resolved":
        actions = list(
            session.scalars(
                select(ResponseActionRecord).where(
                    ResponseActionRecord.incident_id == incident_id
                )
            )
        )

        for action in actions:
            if action.status in {
                "requested",
                "approved",
                "running",
                "rollback_running",
                "needs_reconciliation",
            }:
                raise ValueError("Incident has unfinished response actions")

            if (
                action.playbook == "isolate_lab_network"
                and action.status == "succeeded"
            ):
                raise ValueError("Laboratory containment must be rolled back")

    previous = incident.status
    incident.status = new_status
    incident.updated_at = utc_now()

    add_activity(
        session,
        incident_id,
        actor,
        "status_changed",
        {
            "previous": previous,
            "current": new_status,
        },
    )

    session.flush()

    return incident
