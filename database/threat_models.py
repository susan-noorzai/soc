"""Persistent threat intelligence cache and IP indicators."""

from datetime import datetime

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    DateTime,
    Integer,
    String,
)
from sqlalchemy.orm import Mapped, mapped_column

from database.connection import Base


class ThreatReputationRecord(Base):
    __tablename__ = "threat_reputation_cache"

    provider: Mapped[str] = mapped_column(
        String(20), primary_key=True
    )

    ip: Mapped[str] = mapped_column(
        String(45), primary_key=True
    )

    payload: Mapped[dict] = mapped_column(
        JSON, nullable=False
    )

    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )


class ThreatIndicatorRecord(Base):
    __tablename__ = "threat_ip_indicators"

    __table_args__ = (
        CheckConstraint(
            "confidence >= 0 AND confidence <= 100",
            name="ck_threat_indicator_confidence",
        ),
    )

    ip: Mapped[str] = mapped_column(
        String(45), primary_key=True
    )

    label: Mapped[str] = mapped_column(
        String(120), nullable=False
    )

    confidence: Mapped[int] = mapped_column(
        Integer, nullable=False
    )

    active: Mapped[bool] = mapped_column(
        Boolean, nullable=False
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )

    expires_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
