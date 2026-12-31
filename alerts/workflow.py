"""Transactional SOC analyst workflows."""

from datetime import datetime, timezone
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from alerts.lifecycle import validate_transition
from backend.schemas.alert_lifecycle import (
    AlertAssignment,
    AlertNoteCreate,
    AlertStatistics,
    AlertStatusUpdate,
    AlertWorkflowState,
)
from backend.schemas.security_alert import AlertStatus
from database.alert_models import (
    AlertActivityRecord,
    SecurityAlertRecord,
)


class AlertNotFoundError(LookupError):
    """The requested security alert does not exist."""


class AlertWorkflowService:
    """Manage analyst actions and persistent activity history."""

    def __init__(self, session: Session):
        self.session = session

    def _get_alert(
        self,
        alert_id: UUID,
        *,
        lock: bool = False,
    ) -> SecurityAlertRecord:
        query = select(SecurityAlertRecord).where(
            SecurityAlertRecord.alert_id == alert_id
        )

        if lock:
            query = query.with_for_update()

        record = self.session.scalars(query).one_or_none()

        if record is None:
            raise AlertNotFoundError("Security alert not found")

        return record

    def _state(
        self,
        record: SecurityAlertRecord,
    ) -> AlertWorkflowState:
        return AlertWorkflowState(
            alert_id=record.alert_id,
            status=record.status,
            assigned_to=record.assigned_to,
            updated_at=record.updated_at,
        )

    def _record_activity(
        self,
        record: SecurityAlertRecord,
        actor: str,
        action: str,
        previous_value: str | None = None,
        new_value: str | None = None,
        reason: str | None = None,
    ) -> AlertActivityRecord:
        now = datetime.now(timezone.utc)

        activity = AlertActivityRecord(
            alert_id=record.alert_id,
            actor=actor,
            action=action,
            previous_value=previous_value,
            new_value=new_value,
            reason=reason,
            created_at=now,
        )

        record.updated_at = now
        self.session.add(activity)
        return activity

    def get_state(self, alert_id: UUID) -> AlertWorkflowState:
        return self._state(self._get_alert(alert_id))

    def update_status(
        self,
        alert_id: UUID,
        request: AlertStatusUpdate,
    ) -> AlertWorkflowState:
        try:
            record = self._get_alert(alert_id, lock=True)
            current = AlertStatus(record.status)

            validate_transition(current, request.status)

            record.status = request.status.value

            self._record_activity(
                record,
                request.actor,
                "status_changed",
                current.value,
                request.status.value,
                request.reason,
            )

            result = self._state(record)
            self.session.commit()
            return result

        except Exception:
            self.session.rollback()
            raise

    def assign(
        self,
        alert_id: UUID,
        request: AlertAssignment,
    ) -> AlertWorkflowState:
        try:
            record = self._get_alert(alert_id, lock=True)
            previous = record.assigned_to

            if previous != request.assignee:
                record.assigned_to = request.assignee

                self._record_activity(
                    record,
                    request.actor,
                    "assignment_changed",
                    previous,
                    request.assignee,
                )

            result = self._state(record)
            self.session.commit()
            return result

        except Exception:
            self.session.rollback()
            raise

    def add_note(
        self,
        alert_id: UUID,
        request: AlertNoteCreate,
    ) -> AlertWorkflowState:
        try:
            record = self._get_alert(alert_id, lock=True)

            self._record_activity(
                record,
                request.actor,
                "note_added",
                reason=request.content,
            )

            result = self._state(record)
            self.session.commit()
            return result

        except Exception:
            self.session.rollback()
            raise

    def history(
        self,
        alert_id: UUID,
        limit: int = 100,
        offset: int = 0,
    ) -> list[AlertActivityRecord]:
        self._get_alert(alert_id)

        query = (
            select(AlertActivityRecord)
            .where(AlertActivityRecord.alert_id == alert_id)
            .order_by(
                AlertActivityRecord.created_at.asc(),
                AlertActivityRecord.activity_id.asc(),
            )
            .limit(limit)
            .offset(offset)
        )

        return list(self.session.scalars(query).all())

    def statistics(self) -> AlertStatistics:
        model = SecurityAlertRecord

        statuses = dict(
            self.session.execute(
                select(model.status, func.count()).group_by(model.status)
            ).all()
        )

        severities = dict(
            self.session.execute(
                select(model.severity, func.count()).group_by(model.severity)
            ).all()
        )

        unassigned = self.session.scalar(
            select(func.count()).select_from(model).where(model.assigned_to.is_(None))
        )

        return AlertStatistics(
            total=sum(statuses.values()),
            by_status=statuses,
            by_severity=severities,
            unassigned=unassigned or 0,
        )
