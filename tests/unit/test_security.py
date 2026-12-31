"""Tests for password and JWT security."""

from datetime import UTC, datetime, timedelta

import jwt
import pytest

from backend.core.security import (
    TokenValidationError,
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)
from backend.core.security_config import SecuritySettings


@pytest.fixture
def settings():
    return SecuritySettings(secret_key="test-only-signing-key-" * 4)


def test_password_hashing():
    password = "Example-password-123!"
    hashed = hash_password(password)

    assert hashed != password
    assert hashed.startswith("$argon2id$")
    assert verify_password(password, hashed)


def test_incorrect_password():
    hashed = hash_password("Example-password-123!")
    assert not verify_password("incorrect", hashed)


def test_random_password_salt():
    password = "Example-password-123!"
    assert hash_password(password) != hash_password(password)


@pytest.mark.parametrize("password", ["", "short", "a" * 129])
def test_invalid_password_length(password):
    with pytest.raises(ValueError):
        hash_password(password)


def test_invalid_password_hash():
    assert not verify_password("example-password", "invalid")


def test_valid_access_token(settings):
    token = create_access_token("user-123", settings)
    payload = decode_access_token(token, settings)

    assert payload["sub"] == "user-123"
    assert payload["token_type"] == "access"
    assert payload["iss"] == settings.issuer
    assert payload["aud"] == settings.audience


def test_unique_token_identifiers(settings):
    first = decode_access_token(create_access_token("user-123", settings), settings)
    second = decode_access_token(create_access_token("user-123", settings), settings)
    assert first["jti"] != second["jti"]


def test_invalid_token(settings):
    with pytest.raises(TokenValidationError):
        decode_access_token("invalid-token", settings)


def test_wrong_signing_key(settings):
    token = create_access_token("user-123", settings)

    other = SecuritySettings(secret_key="different-key-" * 4)

    with pytest.raises(TokenValidationError):
        decode_access_token(token, other)


def test_expired_token(settings):
    payload = decode_access_token(create_access_token("user-123", settings), settings)

    payload["exp"] = datetime.now(UTC) - timedelta(minutes=1)

    token = jwt.encode(payload, settings.secret_key, algorithm="HS256")

    with pytest.raises(TokenValidationError):
        decode_access_token(token, settings)


def test_missing_claim(settings):
    token = jwt.encode(
        {"sub": "user-123"},
        settings.secret_key,
        algorithm="HS256",
    )

    with pytest.raises(TokenValidationError):
        decode_access_token(token, settings)


def test_empty_subject(settings):
    with pytest.raises(ValueError):
        create_access_token("", settings)


def test_weak_signing_secret():
    with pytest.raises(ValueError):
        SecuritySettings(secret_key="weak")


def test_unsupported_algorithm():
    with pytest.raises(ValueError):
        SecuritySettings(
            secret_key="test-key-" * 8,
            algorithm="none",
        )


@pytest.mark.parametrize("minutes", [0, -1, 61])
def test_invalid_token_lifetime(minutes):
    with pytest.raises(ValueError):
        SecuritySettings(
            secret_key="test-key-" * 8,
            access_token_minutes=minutes,
        )
