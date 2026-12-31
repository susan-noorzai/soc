"""SOC analyst workflow schemas."""

from datetime import datetime
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from backend.schemas.security_alert import AlertStatus


class WorkflowRequest(BaseModel):
    model_config = ConfigDict(
        str_strip_whitespace=True,
        extra="forbid",
    )

    actor: str = Field(min_length=1, max_length=255)


class AlertStatusUpdate(WorkflowRequest):
    status: AlertStatus
    reason: str = Field(min_length=1, max_length=2000)


class AlertAssignment(WorkflowRequest):
    assignee: str | None = Field(
        default=None,
        min_length=1,
        max_length=255,
    )


class AlertNoteCreate(WorkflowRequest):
    content: str = Field(min_length=1, max_length=5000)


class AlertActivity(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    activity_id: UUID
    alert_id: UUID
    actor: str
    action: str
    previous_value: str | None
    new_value: str | None
    reason: str | None
    created_at: datetime


class AlertWorkflowState(BaseModel):
    alert_id: UUID
    status: AlertStatus
    assigned_to: str | None
    updated_at: datetime | None


class AlertStatistics(BaseModel):
    total: int
    by_status: dict[str, int]
    by_severity: dict[str, int]
    unassigned: int


class PublicWorkflowRequest(BaseModel):
    """Client request without caller-controlled identity."""

    model_config = ConfigDict(
        str_strip_whitespace=True,
        extra="forbid",
    )


class AlertStatusUpdateRequest(PublicWorkflowRequest):
    status: AlertStatus
    reason: str = Field(min_length=1, max_length=2000)


class AlertAssignmentRequest(PublicWorkflowRequest):
    assignee: str | None = Field(
        default=None,
        min_length=1,
        max_length=255,
    )


class AlertNoteRequest(PublicWorkflowRequest):
    content: str = Field(min_length=1, max_length=5000)
