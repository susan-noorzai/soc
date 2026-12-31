"""Persistent security audit repository."""

from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from backend.schemas.security_audit import (
    AuditAction,
    AuditEvent,
    AuditOutcome,
)
from database.audit_models import SecurityAuditRecord


class AuditRepository:
    """Append and retrieve validated audit records."""

    def __init__(self, session: Session):
        self.session = session

    def append(self, event: AuditEvent) -> SecurityAuditRecord:
        record = SecurityAuditRecord(
            **event.model_dump(
                mode="json",
                exclude={
                    "request_id",
                    "actor_id",
                    "target_user_id",
                },
            ),
            request_id=event.request_id,
            actor_id=event.actor_id,
            target_user_id=event.target_user_id,
        )

        self.session.add(record)
        self.session.flush()

        return record

    def list_events(
        self,
        *,
        limit: int = 100,
        offset: int = 0,
        action: AuditAction | None = None,
        outcome: AuditOutcome | None = None,
        actor_id: UUID | None = None,
        request_id: UUID | None = None,
    ) -> list[SecurityAuditRecord]:
        if not 1 <= limit <= 500 or offset < 0:
            raise ValueError("Invalid audit pagination")

        statement = select(SecurityAuditRecord)

        if action is not None:
            statement = statement.where(SecurityAuditRecord.action == action.value)

        if outcome is not None:
            statement = statement.where(SecurityAuditRecord.outcome == outcome.value)

        if actor_id is not None:
            statement = statement.where(SecurityAuditRecord.actor_id == actor_id)

        if request_id is not None:
            statement = statement.where(SecurityAuditRecord.request_id == request_id)

        statement = (
            statement.order_by(
                SecurityAuditRecord.occurred_at.desc(),
                SecurityAuditRecord.audit_id.desc(),
            )
            .limit(limit)
            .offset(offset)
        )

        return list(self.session.scalars(statement).all())
