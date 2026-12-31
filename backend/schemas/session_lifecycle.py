"""Password and session lifecycle validation."""

from pydantic import BaseModel, ConfigDict, Field, SecretStr


class PasswordChangeRequest(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        hide_input_in_errors=True,
    )

    current_password: SecretStr = Field(
        min_length=1,
        max_length=128,
    )

    new_password: SecretStr = Field(
        min_length=15,
        max_length=128,
    )


class AdminPasswordResetRequest(BaseModel):
    model_config = ConfigDict(
        extra="forbid",
        hide_input_in_errors=True,
    )

    administrator_password: SecretStr = Field(
        min_length=1,
        max_length=128,
    )

    password: SecretStr = Field(
        min_length=15,
        max_length=128,
    )
