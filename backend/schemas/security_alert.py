"""Security alert schemas."""

from datetime import datetime, timezone
from enum import Enum
from uuid import UUID, uuid4

from pydantic import BaseModel, Field

from backend.schemas.security_event import (
    MitreTechnique,
    Severity,
)


class AlertStatus(str, Enum):
    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    ESCALATED = "escalated"
    INVESTIGATING = "investigating"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class SecurityAlert(BaseModel):
    """Persistent behavioral security alert."""

    alert_id: UUID = Field(default_factory=uuid4)

    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    rule_id: str = Field(min_length=1, max_length=50)
    title: str = Field(min_length=1, max_length=255)
    description: str

    hostname: str
    source_ip: str
    username: str | None = None

    severity: Severity
    risk_score: int = Field(ge=0, le=100)

    status: AlertStatus = AlertStatus.OPEN

    fingerprint: str = Field(pattern=r"^[a-f0-9]{64}$")

    event_ids: list[UUID] = Field(min_length=1)
    event_count: int = Field(ge=1)

    first_seen: datetime
    last_seen: datetime

    mitre_techniques: list[MitreTechnique] = Field(default_factory=list)

    evidence: list[str] = Field(default_factory=list)
