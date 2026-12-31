"""PostgreSQL-backed security alert repository."""

from uuid import UUID

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from backend.schemas.security_alert import SecurityAlert
from database.alert_models import SecurityAlertRecord


class AlertRepository:
    """Manage persistent security alerts."""

    def __init__(self, session: Session):
        self.session = session

    def save(
        self,
        alert: SecurityAlert,
    ) -> SecurityAlertRecord:
        values = alert.model_dump(mode="json")

        values["alert_id"] = alert.alert_id
        values["created_at"] = alert.created_at
        values["first_seen"] = alert.first_seen
        values["last_seen"] = alert.last_seen

        statement = (
            insert(SecurityAlertRecord)
            .values(**values)
            .on_conflict_do_nothing(index_elements=["fingerprint"])
        )

        self.session.execute(statement)

        query = select(SecurityAlertRecord).where(
            SecurityAlertRecord.fingerprint == alert.fingerprint
        )

        return self.session.execute(query).scalar_one()

    def get(
        self,
        alert_id: UUID,
    ) -> SecurityAlertRecord | None:
        return self.session.get(
            SecurityAlertRecord,
            alert_id,
        )

    def list_alerts(
        self,
        *,
        severity: str | None = None,
        status: str | None = None,
        hostname: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[SecurityAlertRecord]:
        if not 1 <= limit <= 500 or offset < 0:
            raise ValueError("Invalid pagination")

        query = select(SecurityAlertRecord)

        if severity is not None:
            query = query.where(SecurityAlertRecord.severity == severity)

        if status is not None:
            query = query.where(SecurityAlertRecord.status == status)

        if hostname is not None:
            query = query.where(SecurityAlertRecord.hostname == hostname)

        query = (
            query.order_by(
                SecurityAlertRecord.created_at.desc(),
                SecurityAlertRecord.alert_id.desc(),
            )
            .limit(limit)
            .offset(offset)
        )

        return list(self.session.scalars(query).all())
