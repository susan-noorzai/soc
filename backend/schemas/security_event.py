from datetime import datetime, timezone
from enum import Enum
from ipaddress import IPv4Address, IPv6Address
from uuid import UUID, uuid4

from pydantic import BaseModel, Field


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class EventType(str, Enum):
    AUTH_SUCCESS = "auth_success"
    AUTH_FAILURE = "auth_failure"
    NETWORK_ALERT = "network_alert"
    FILE_CHANGE = "file_change"
    MALWARE_ALERT = "malware_alert"
    SYSTEM_EVENT = "system_event"


class MitreTechnique(BaseModel):
    """MITRE ATT&CK technique metadata."""

    technique_id: str = Field(
        pattern=r"^T[0-9]{4}(\.[0-9]{3})?$"
    )
    name: str = Field(min_length=1, max_length=255)
    tactic: str = Field(min_length=1, max_length=100)
    url: str = Field(min_length=1, max_length=500)


class SecurityEvent(BaseModel):
    event_id: UUID = Field(default_factory=uuid4)

    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    source: str = Field(min_length=1, max_length=100)
    hostname: str = Field(min_length=1, max_length=255)

    event_type: EventType
    severity: Severity = Severity.INFO

    source_ip: IPv4Address | IPv6Address | None = None
    destination_ip: IPv4Address | IPv6Address | None = None

    username: str | None = Field(default=None, max_length=255)

    message: str = Field(min_length=1, max_length=4096)

    risk_score: int = Field(default=0, ge=0, le=100)

    mitre_techniques: list[MitreTechnique] = Field(
        default_factory=list
    )

    detection_evidence: list[str] = Field(
        default_factory=list
    )
