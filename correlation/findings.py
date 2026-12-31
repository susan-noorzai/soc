"""Structured findings produced by correlation rules."""

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, Field

from backend.schemas.security_event import Severity


class CorrelationFinding(BaseModel):
    """Evidence-backed behavioral security finding."""

    rule_id: str
    title: str
    description: str

    hostname: str
    source_ip: str
    username: str | None = None

    severity: Severity
    risk_score: int = Field(ge=0, le=100)

    technique_ids: list[str]

    event_ids: list[UUID]
    event_count: int = Field(ge=1)

    first_seen: datetime
    last_seen: datetime

    evidence: list[str] = Field(default_factory=list)
