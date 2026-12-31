"""Controlled security audit event schemas."""

from datetime import datetime
from enum import StrEnum
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress


class AuditAction(StrEnum):
    LOGIN = "login"
    LOGOUT = "logout"
    PASSWORD_CHANGE = "password_change"
    PASSWORD_RESET = "password_reset"
    USER_CREATE = "user_create"
    USER_ROLE_CHANGE = "user_role_change"
    USER_STATUS_CHANGE = "user_status_change"
    AUTHORIZATION_DENIED = "authorization_denied"
    AUDIT_READ = "audit_read"


class AuditOutcome(StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"
    DENIED = "denied"


class AuditReason(StrEnum):
    INVALID_CREDENTIALS = "invalid_credentials"
    RATE_LIMITED = "rate_limited"
    INVALID_SESSION = "invalid_session"
    INSUFFICIENT_PERMISSION = "insufficient_permission"
    POLICY_CONFLICT = "policy_conflict"
    INVALID_REQUEST = "invalid_request"
    STORAGE_UNAVAILABLE = "storage_unavailable"
    USER_NOT_FOUND = "user_not_found"


class AuditEvent(BaseModel):
    """Validated internal audit event."""

    model_config = ConfigDict(
        extra="forbid",
        hide_input_in_errors=True,
    )

    request_id: UUID = Field(default_factory=uuid4)
    actor_id: UUID | None = None
    target_user_id: UUID | None = None

    action: AuditAction
    outcome: AuditOutcome

    source_ip: IPvAnyAddress | None = None
    reason_code: AuditReason | None = None


class AuditEventResponse(AuditEvent):
    """Public audit metadata for authorized readers."""

    model_config = ConfigDict(from_attributes=True)

    audit_id: UUID
    occurred_at: datetime
