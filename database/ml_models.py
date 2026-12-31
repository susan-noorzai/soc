from datetime import UTC, datetime

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    Integer,
    String,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column

from database.connection import Base


def utc_now():
    return datetime.now(UTC)


class MLAssessmentRecord(Base):
    __tablename__ = "ml_security_assessments"

    __table_args__ = (
        UniqueConstraint(
            "model_id",
            "hostname",
            "window_start",
            name="uq_ml_assessment_window",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)

    model_id: Mapped[str] = mapped_column(String(64), index=True)

    training_source: Mapped[str] = mapped_column(String(50))

    hostname: Mapped[str] = mapped_column(String(255), index=True)

    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)

    window_end: Mapped[datetime] = mapped_column(DateTime(timezone=True))

    anomaly_score: Mapped[float] = mapped_column(Float)
    threshold: Mapped[float] = mapped_column(Float)

    is_anomaly: Mapped[bool] = mapped_column(Boolean, index=True)

    predicted_class: Mapped[str] = mapped_column(String(50))

    class_score: Mapped[float] = mapped_column(Float)
    rule_flag: Mapped[bool] = mapped_column(Boolean)

    features: Mapped[dict] = mapped_column(JSON)
    explanations: Mapped[list] = mapped_column(JSON)

    evaluated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=utc_now,
    )
