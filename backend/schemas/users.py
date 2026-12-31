"""Secure user management API schemas."""

import re
from datetime import datetime
from uuid import UUID

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    field_validator,
)

from backend.core.permissions import Role


class UserCreateRequest(BaseModel):
    """Request to create a persistent user."""

    model_config = ConfigDict(
        extra="forbid",
        hide_input_in_errors=True,
    )

    username: str = Field(
        min_length=3,
        max_length=100,
    )

    email: str = Field(
        min_length=3,
        max_length=255,
    )

    password: SecretStr = Field(
        min_length=15,
        max_length=128,
    )

    role: Role = Role.VIEWER

    @field_validator("username", mode="before")
    @classmethod
    def normalize_username(cls, value):
        if not isinstance(value, str):
            raise ValueError("Invalid username")

        value = value.strip().lower()

        if not re.fullmatch(
            r"[a-z0-9][a-z0-9_.-]{2,99}",
            value,
        ):
            raise ValueError("Invalid username")

        return value

    @field_validator("email", mode="before")
    @classmethod
    def normalize_email(cls, value):
        if not isinstance(value, str):
            raise ValueError("Invalid email address")

        value = value.strip().lower()

        if len(value) > 255 or not re.fullmatch(
            r"[^@\s]+@[^@\s]+\.[^@\s]+",
            value,
        ):
            raise ValueError("Invalid email address")

        return value


class UserRoleUpdateRequest(BaseModel):
    """Request to change a user's role."""

    model_config = ConfigDict(extra="forbid")

    role: Role


class UserStatusUpdateRequest(BaseModel):
    """Request to activate or deactivate a user."""

    model_config = ConfigDict(extra="forbid")

    is_active: bool = Field(strict=True)


class UserPasswordResetRequest(BaseModel):
    """Request to reset a user's password."""

    model_config = ConfigDict(
        extra="forbid",
        hide_input_in_errors=True,
    )

    password: SecretStr = Field(
        min_length=15,
        max_length=128,
    )


class ManagedUserResponse(BaseModel):
    """User information without sensitive credentials."""

    model_config = ConfigDict(from_attributes=True)

    user_id: UUID
    username: str
    email: str
    role: Role
    is_active: bool
    created_at: datetime
    updated_at: datetime
    last_login_at: datetime | None


class UserListResponse(BaseModel):
    """Paginated user management response."""

    items: list[ManagedUserResponse]
    total: int = Field(ge=0)
    limit: int = Field(ge=1, le=100)
    offset: int = Field(ge=0)
