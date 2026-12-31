"""Validated threat intelligence data structures."""

from datetime import UTC, datetime
from typing import Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

Provider = Literal["abuseipdb", "virustotal"]

LookupStatus = Literal[
    "ok",
    "not_found",
    "unavailable",
    "rate_limited",
]


class ReputationResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    provider: Provider
    ip: str
    status: LookupStatus

    abuse_score: int | None = Field(
        default=None, ge=0, le=100, strict=True
    )

    total_reports: int | None = Field(
        default=None, ge=0, strict=True
    )

    malicious: int | None = Field(
        default=None, ge=0, strict=True
    )

    suspicious: int | None = Field(
        default=None, ge=0, strict=True
    )

    checked_at: AwareDatetime = Field(
        default_factory=lambda: datetime.now(UTC)
    )


class IndicatorInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    label: str = Field(min_length=1, max_length=120)
    confidence: int = Field(ge=0, le=100, strict=True)
    active: bool = Field(default=True, strict=True)


class IndicatorView(IndicatorInput):
    model_config = ConfigDict(from_attributes=True)

    ip: str
    updated_at: AwareDatetime
    expires_at: AwareDatetime
