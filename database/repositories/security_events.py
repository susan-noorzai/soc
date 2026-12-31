"""Persistent security event repository."""

from uuid import UUID

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from backend.schemas.security_event import SecurityEvent
from database.models import SecurityEventRecord


class SecurityEventRepository:
    """Store and retrieve normalized security events."""

    def __init__(self, session: Session):
        self.session = session

    @staticmethod
    def to_schema(record: SecurityEventRecord) -> SecurityEvent:
        return SecurityEvent.model_validate(
            record,
            from_attributes=True,
        )

    def insert_event(
        self,
        event: SecurityEvent,
    ) -> tuple[SecurityEvent, bool]:
        """Insert an event without committing the transaction."""
        data = event.model_dump(mode="json")
        data["event_id"] = event.event_id
        data["timestamp"] = event.timestamp

        statement = (
            insert(SecurityEventRecord)
            .values(**data)
            .on_conflict_do_nothing(index_elements=["event_id"])
            .returning(SecurityEventRecord.event_id)
        )

        inserted_id = self.session.execute(statement).scalar_one_or_none()

        stored = self.get_by_id(event.event_id)

        if stored is None:
            raise RuntimeError("Stored event could not be retrieved")

        return stored, inserted_id is not None

    def create(self, event: SecurityEvent) -> SecurityEvent:
        """Store an event using a managed transaction."""
        try:
            stored, _ = self.insert_event(event)
            self.session.commit()
            return stored
        except Exception:
            self.session.rollback()
            raise

    def get_by_id(self, event_id: UUID) -> SecurityEvent | None:
        record = self.session.get(SecurityEventRecord, event_id)

        if record is None:
            return None

        return self.to_schema(record)

    def list_events(
        self,
        limit: int = 100,
        offset: int = 0,
        severity: str | None = None,
        event_type: str | None = None,
        hostname: str | None = None,
    ) -> list[SecurityEvent]:
        if not 1 <= limit <= 1000 or offset < 0:
            raise ValueError("Invalid pagination parameters")

        statement = select(SecurityEventRecord)

        if severity is not None:
            statement = statement.where(SecurityEventRecord.severity == severity)

        if event_type is not None:
            statement = statement.where(SecurityEventRecord.event_type == event_type)

        if hostname is not None:
            statement = statement.where(SecurityEventRecord.hostname == hostname)

        statement = (
            statement.order_by(
                SecurityEventRecord.timestamp.desc(),
                SecurityEventRecord.event_id.desc(),
            )
            .limit(limit)
            .offset(offset)
        )

        records = self.session.scalars(statement).all()

        return [self.to_schema(record) for record in records]
