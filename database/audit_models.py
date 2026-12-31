"""Persistent security audit logging models."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import CheckConstraint, DateTime, String, func
from sqlalchemy.dialects.postgresql import INET
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from database.connection import Base


class SecurityAuditRecord(Base):
    """Record security-sensitive platform activity."""

    __tablename__ = "security_audit_logs"

    __table_args__ = (
        CheckConstraint(
            "outcome IN ('success', 'failure', 'denied')",
            name="ck_security_audit_outcome",
        ),
    )

    audit_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
    )

    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False,
        index=True,
    )

    request_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        nullable=False,
        index=True,
    )

    actor_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        index=True,
    )

    target_user_id: Mapped[UUID | None] = mapped_column(
        PG_UUID(as_uuid=True),
        index=True,
    )

    action: Mapped[str] = mapped_column(
        String(80),
        nullable=False,
        index=True,
    )

    outcome: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        index=True,
    )

    source_ip: Mapped[str | None] = mapped_column(
        INET,
    )

    reason_code: Mapped[str | None] = mapped_column(
        String(80),
    )
