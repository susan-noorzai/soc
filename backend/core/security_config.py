"""Security configuration for SentinelSOC."""

import os
from dataclasses import dataclass

from dotenv import load_dotenv

load_dotenv()


@dataclass(frozen=True)
class SecuritySettings:
    """Authentication and token configuration."""

    secret_key: str
    algorithm: str = "HS256"
    access_token_minutes: int = 15
    issuer: str = "sentinelsoc"
    audience: str = "sentinelsoc-api"

    def __post_init__(self):
        if len(self.secret_key.encode("utf-8")) < 32:
            raise ValueError("JWT secret must contain at least 32 bytes")

        if self.algorithm != "HS256":
            raise ValueError("Unsupported JWT algorithm")

        if not 1 <= self.access_token_minutes <= 60:
            raise ValueError("Invalid access token lifetime")

        if not self.issuer or not self.audience:
            raise ValueError("Issuer and audience are required")


def get_security_settings() -> SecuritySettings:
    """Load security settings from the environment."""

    return SecuritySettings(
        secret_key=os.getenv("JWT_SECRET_KEY", ""),
        access_token_minutes=int(os.getenv("JWT_ACCESS_TOKEN_MINUTES", "15")),
    )
