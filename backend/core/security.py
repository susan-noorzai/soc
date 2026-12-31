"""Password hashing and JWT security utilities."""

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import jwt
from pwdlib import PasswordHash
from pwdlib.exceptions import UnknownHashError

from backend.core.security_config import (
    SecuritySettings,
    get_security_settings,
)

password_hasher = PasswordHash.recommended()


class TokenValidationError(ValueError):
    """Raised when an access token is invalid."""


def hash_password(password: str) -> str:
    """Hash a password using Argon2id."""

    if not 12 <= len(password) <= 128:
        raise ValueError("Password must contain 12 to 128 characters")

    return password_hasher.hash(password)


def verify_password(password: str, hashed_password: str) -> bool:
    """Verify a password against its stored hash."""

    if not password or len(password) > 128:
        return False

    try:
        return password_hasher.verify(password, hashed_password)
    except (ValueError, UnknownHashError):
        return False


def create_access_token(
    subject: str,
    settings: SecuritySettings | None = None,
    *,
    auth_version: int = 0,
) -> str:
    """Create a signed, short-lived access token."""

    settings = settings or get_security_settings()

    if not isinstance(subject, str) or not subject.strip():
        raise ValueError("Token subject is required")

    now = datetime.now(UTC)

    payload = {
        "sub": subject,
        "auth_version": auth_version,
        "iat": now,
        "nbf": now,
        "exp": now + timedelta(minutes=settings.access_token_minutes),
        "iss": settings.issuer,
        "aud": settings.audience,
        "jti": str(uuid4()),
        "token_type": "access",
    }

    return jwt.encode(
        payload,
        settings.secret_key,
        algorithm=settings.algorithm,
    )


def decode_access_token(
    token: str,
    settings: SecuritySettings | None = None,
) -> dict:
    """Validate a token and return its verified claims."""

    settings = settings or get_security_settings()

    try:
        payload = jwt.decode(
            token,
            settings.secret_key,
            algorithms=[settings.algorithm],
            issuer=settings.issuer,
            audience=settings.audience,
            options={
                "require": [
                    "sub",
                    "iat",
                    "nbf",
                    "exp",
                    "iss",
                    "aud",
                    "jti",
                    "token_type",
                ]
            },
        )

        if payload["token_type"] != "access":
            raise TokenValidationError("Invalid token type")

        if not isinstance(payload["sub"], str):
            raise TokenValidationError("Invalid token subject")

        if not payload["sub"].strip():
            raise TokenValidationError("Invalid token subject")

        version = payload.get("auth_version", 0)

        if type(version) is not int or version < 0:
            raise TokenValidationError("Invalid authentication version")

        payload["auth_version"] = version

        return payload

    except jwt.InvalidTokenError as error:
        raise TokenValidationError("Invalid or expired access token") from error
