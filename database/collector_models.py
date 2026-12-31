"""Persistent machine identities for telemetry collectors."""

from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import CheckConstraint, DateTime, String, func
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from database.connection import Base


class CollectorCredentialRecord(Base):
    """Scoped and revocable collector credentials."""

    __tablename__ = "collector_credentials"

    __table_args__ = (
        CheckConstraint(
            "collector_type IN ('ssh', 'wazuh', 'suricata')",
            name="ck_collector_type",
        ),
        CheckConstraint(
            "length(key_digest) = 64",
            name="ck_collector_key_digest_length",
        ),
    )

    collector_id: Mapped[UUID] = mapped_column(
        PG_UUID(as_uuid=True),
        primary_key=True,
        default=uuid4,
    )

    name: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
        unique=True,
    )

    collector_type: Mapped[str] = mapped_column(
        String(30),
        nullable=False,
    )

    key_digest: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
    )

    source: Mapped[str] = mapped_column(
        String(100),
        nullable=False,
    )

    hostname: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        index=True,
    )

    revoked_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
