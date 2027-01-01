from datetime import timedelta

from sqlalchemy import select

from database.soar_models import (
    ResponseActionRecord,
    utc_now,
)
from response.phase21.incidents import (
    add_activity,
    load_incident,
)

PLAYBOOKS = {
    "evidence_review": {
        "description": "Record incident evidence for investigation",
        "external_effect": False,
        "rollback_supported": False,
    },
    "isolate_lab_network": {
        "description": "Isolate the dedicated SOAR Docker target",
        "external_effect": True,
        "rollback_supported": True,
    },
}

APPROVAL_MINUTES = 30


def load_action(session, action_id):
    existing = session.get(ResponseActionRecord, action_id)

    if existing is None:
        raise LookupError("Response action not found")

    incident = load_incident(session, existing.incident_id)

    action = session.scalar(
        select(ResponseActionRecord)
        .where(ResponseActionRecord.id == action_id)
        .with_for_update()
        .execution_options(populate_existing=True)
    )

    return incident, action


def request_response(session, incident_id, actor, playbook, reason):
    incident = load_incident(session, incident_id)

    if incident.status == "resolved":
        raise ValueError("Incident is already resolved")

    if playbook not in PLAYBOOKS:
        raise ValueError("Unsupported response playbook")

    reason = reason.strip()

    if not 1 <= len(reason) <= 1000:
        raise ValueError("Invalid response reason")

    active = {
        "requested",
        "approved",
        "running",
        "rollback_running",
        "needs_reconciliation",
    }

    if playbook == "isolate_lab_network":
        active.add("succeeded")

    existing = session.scalar(
        select(ResponseActionRecord)
        .where(
            ResponseActionRecord.incident_id == incident_id,
            ResponseActionRecord.playbook == playbook,
            ResponseActionRecord.status.in_(active),
        )
        .limit(1)
    )

    if existing is not None:
        raise ValueError("An active response already exists")

    action = ResponseActionRecord(
        incident_id=incident_id,
        playbook=playbook,
        reason=reason,
        requested_by=actor,
        status="requested",
    )

    session.add(action)
    session.flush()

    add_activity(
        session,
        incident_id,
        actor,
        "response_requested",
        {"playbook": playbook},
        action.id,
    )

    return action


def approve_response(session, action_id, actor):
    incident, action = load_action(session, action_id)

    if incident.status == "resolved":
        raise ValueError("Incident is already resolved")

    if action.status != "requested":
        raise ValueError("Response is not awaiting approval")

    if actor == action.requested_by:
        raise ValueError("Self-approval is prohibited")

    action.approved_by = actor
    action.approved_at = utc_now()
    action.updated_at = utc_now()
    action.status = "approved"

    add_activity(
        session,
        incident.id,
        actor,
        "response_approved",
        {},
        action.id,
    )

    session.flush()

    return action


def reject_response(session, action_id, actor):
    incident, action = load_action(session, action_id)

    if action.status not in {"requested", "approved"}:
        raise ValueError("Response cannot be rejected now")

    action.status = "rejected"
    action.updated_at = utc_now()

    add_activity(
        session,
        incident.id,
        actor,
        "response_rejected",
        {},
        action.id,
    )

    session.flush()

    return action


def start_execution(session, action_id, actor, target=None):
    incident, action = load_action(session, action_id)

    if incident.status == "resolved":
        raise ValueError("Incident is already resolved")

    if action.status != "approved":
        raise ValueError("Response has not been approved")

    if (
        not action.approved_by
        or action.approved_by == action.requested_by
        or action.approved_at is None
    ):
        raise ValueError("Invalid approval record")

    if utc_now() - action.approved_at > timedelta(minutes=APPROVAL_MINUTES):
        raise ValueError("Approval expired. Reject and request a new action.")

    if action.playbook == "isolate_lab_network" and not target:
        raise ValueError("Validated laboratory target required")

    action.target = target
    action.status = "running"
    action.last_operation = "execute"
    action.updated_at = utc_now()

    add_activity(
        session,
        incident.id,
        actor,
        "execution_started",
        {},
        action.id,
    )

    session.flush()

    return action


def start_rollback(session, action_id, actor):
    incident, action = load_action(session, action_id)

    if action.playbook != "isolate_lab_network":
        raise ValueError("Playbook does not support rollback")

    if action.status not in {
        "succeeded",
        "needs_reconciliation",
    }:
        raise ValueError("Response is not ready for rollback")

    if not action.target:
        raise ValueError("Original target identity unavailable")

    action.status = "rollback_running"
    action.last_operation = "rollback"
    action.updated_at = utc_now()

    add_activity(
        session,
        incident.id,
        actor,
        "rollback_started",
        {},
        action.id,
    )

    session.flush()

    return action


def finish_action(session, action_id, actor, status, result):
    incident, action = load_action(session, action_id)

    if action.status not in {
        "running",
        "rollback_running",
        "needs_reconciliation",
    }:
        raise ValueError("Response is not executing")

    allowed = {
        "execute": {
            "succeeded",
            "failed",
            "needs_reconciliation",
        },
        "rollback": {
            "rolled_back",
            "needs_reconciliation",
        },
    }

    if status not in allowed.get(action.last_operation, set()):
        raise ValueError("Invalid execution outcome")

    action.status = status
    action.result = result
    action.updated_at = utc_now()

    add_activity(
        session,
        incident.id,
        actor,
        f"response_{status}",
        result,
        action.id,
    )

    session.flush()

    return action
