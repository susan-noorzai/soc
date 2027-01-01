from datetime import UTC, datetime

from sqlalchemy import (
    JSON,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from database.connection import Base


def utc_now():
    return datetime.now(UTC)


class IncidentRecord(Base):
    __tablename__ = "soar_incidents"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)

    source_alert_id: Mapped[str] = mapped_column(String(100), unique=True, index=True)

    hostname: Mapped[str] = mapped_column(String(255), index=True)

    title: Mapped[str] = mapped_column(String(255))
    severity: Mapped[str] = mapped_column(String(20))
    risk_score: Mapped[int] = mapped_column(Integer)

    status: Mapped[str] = mapped_column(String(30), default="open", index=True)

    created_by: Mapped[str] = mapped_column(String(255))
    alert_snapshot: Mapped[dict] = mapped_column(JSON)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )


class ResponseActionRecord(Base):
    __tablename__ = "soar_actions"

    __table_args__ = (
        Index(
            "uq_soar_active_lab_isolation",
            "playbook",
            unique=True,
            postgresql_where=text(
                "playbook = 'isolate_lab_network' "
                "AND status IN "
                "('running', 'succeeded', "
                "'rollback_running', 'needs_reconciliation')"
            ),
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)

    incident_id: Mapped[int] = mapped_column(
        ForeignKey("soar_incidents.id"), index=True
    )

    playbook: Mapped[str] = mapped_column(String(100))
    reason: Mapped[str] = mapped_column(Text)

    status: Mapped[str] = mapped_column(String(30), default="requested", index=True)

    requested_by: Mapped[str] = mapped_column(String(255))

    approved_by: Mapped[str | None] = mapped_column(String(255))

    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))

    last_operation: Mapped[str | None] = mapped_column(String(30))

    target: Mapped[dict | None] = mapped_column(JSON)
    result: Mapped[dict | None] = mapped_column(JSON)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )


class IncidentActivityRecord(Base):
    __tablename__ = "soar_activity"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)

    incident_id: Mapped[int] = mapped_column(
        ForeignKey("soar_incidents.id"), index=True
    )

    action_id: Mapped[int | None] = mapped_column(
        ForeignKey("soar_actions.id"), index=True
    )

    actor: Mapped[str] = mapped_column(String(255))
    action: Mapped[str] = mapped_column(String(100))
    details: Mapped[dict] = mapped_column(JSON)

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )


class IncidentNotificationRecord(Base):
    __tablename__ = "soar_notifications"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)

    incident_id: Mapped[int] = mapped_column(
        ForeignKey("soar_incidents.id"), index=True
    )

    message: Mapped[str] = mapped_column(Text)
    severity: Mapped[str] = mapped_column(String(20))

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=utc_now
    )
