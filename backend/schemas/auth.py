"""Authentication API request and response schemas."""

from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, SecretStr

from backend.core.permissions import Role


class LoginRequest(BaseModel):
    """Credentials submitted during authentication."""

    model_config = ConfigDict(
        extra="forbid",
        hide_input_in_errors=True,
    )

    username: str = Field(min_length=1, max_length=100)
    password: SecretStr = Field(min_length=1, max_length=128)


class TokenResponse(BaseModel):
    """Successful authentication response."""

    access_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_in: int = Field(gt=0)


class UserResponse(BaseModel):
    """Public user information without sensitive credentials."""

    model_config = ConfigDict(from_attributes=True)

    user_id: UUID
    username: str
    email: str
    role: Role
    is_active: bool
