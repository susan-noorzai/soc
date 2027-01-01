import getpass

from database.connection import SessionLocal
from database.soar_models import (
    IncidentRecord,
    ResponseActionRecord,
)
from response.phase21 import lab
from response.phase21.playbooks import (
    finish_action,
    start_execution,
    start_rollback,
)


def local_actor():
    return f"local-operator:{getpass.getuser()}"


def read_action(action_id):
    with SessionLocal() as session:
        action = session.get(ResponseActionRecord, action_id)

        if action is None:
            raise LookupError("Response action not found")

        return {
            "playbook": action.playbook,
            "status": action.status,
            "target": action.target,
            "last_operation": action.last_operation,
        }


def execute(action_id, allow_lab=False):
    actor = local_actor()
    current = read_action(action_id)

    if current["status"] != "approved":
        raise ValueError("Action is not approved")

    target = None

    if current["playbook"] == "isolate_lab_network":
        if not allow_lab:
            raise ValueError("Use --allow-lab-containment for this action")

        target, attached = lab.inspect_lab()

        if not attached:
            raise ValueError("Laboratory target is already isolated")

    with SessionLocal.begin() as session:
        action = start_execution(
            session,
            action_id,
            actor,
            target,
        )

        incident = session.get(
            IncidentRecord,
            action.incident_id,
        )

        evidence = dict(incident.alert_snapshot)

    try:
        if current["playbook"] == "evidence_review":
            result = {
                "evidence": evidence,
                "external_effect": False,
            }

        elif current["playbook"] == "isolate_lab_network":
            result = lab.isolate_lab(target)

        else:
            raise ValueError("Unsupported playbook")

    except Exception as exc:
        status = "needs_reconciliation" if target is not None else "failed"

        with SessionLocal.begin() as session:
            finish_action(
                session,
                action_id,
                actor,
                status,
                {"error_type": type(exc).__name__},
            )

        raise

    with SessionLocal.begin() as session:
        finish_action(
            session,
            action_id,
            actor,
            "succeeded",
            result,
        )

    return result


def rollback(action_id, allow_lab=False):
    if not allow_lab:
        raise ValueError("Rollback requires --allow-lab-containment")

    actor = local_actor()

    with SessionLocal.begin() as session:
        action = start_rollback(session, action_id, actor)

        target = dict(action.target)

    try:
        result = lab.restore_lab(target)

    except Exception as exc:
        with SessionLocal.begin() as session:
            finish_action(
                session,
                action_id,
                actor,
                "needs_reconciliation",
                {"error_type": type(exc).__name__},
            )

        raise

    with SessionLocal.begin() as session:
        finish_action(
            session,
            action_id,
            actor,
            "rolled_back",
            result,
        )

    return result


def reconcile(action_id, confirm_worker_stopped=False):
    if not confirm_worker_stopped:
        raise ValueError("Confirm that the original worker has stopped")

    actor = local_actor()
    current = read_action(action_id)

    if current["status"] not in {
        "running",
        "rollback_running",
        "needs_reconciliation",
    }:
        raise ValueError("Action does not require reconciliation")

    if current["playbook"] == "evidence_review":
        status = "failed"

        result = {
            "reason": "Interrupted evidence review",
            "external_effect": False,
        }

    else:
        _, attached = lab.inspect_lab(current["target"])

        if current["last_operation"] == "execute":
            status = "failed" if attached else "succeeded"
        else:
            status = "rolled_back" if attached else "needs_reconciliation"

        result = {
            "network_attached": attached,
            "reconciled": True,
        }

    with SessionLocal.begin() as session:
        finish_action(
            session,
            action_id,
            actor,
            status,
            result,
        )

    return result
