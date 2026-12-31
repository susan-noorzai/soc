"""Administrator provisioning security tests."""

import secrets
from uuid import uuid4

import pytest
from sqlalchemy import delete

from backend.core.security import verify_password
from database.connection import SessionLocal
from database.repositories.users import UserRepository
from database.user_models import UserRecord
from scripts.create_admin import (
    provision_admin,
    validate_email,
    validate_username,
)


@pytest.fixture
def admin_credentials():
    identifier = uuid4().hex

    username = f"admin-test-{identifier}"
    email = f"{identifier}@example.invalid"
    password = secrets.token_urlsafe(32)

    yield username, email, password

    with SessionLocal() as session:
        session.execute(
            delete(UserRecord).where(
                UserRecord.username == username
            )
        )
        session.commit()


@pytest.mark.parametrize(
    "username",
    ["", "ab", "invalid user", "a" * 101, "../admin"],
)
def test_invalid_username(username):
    with pytest.raises(ValueError):
        validate_username(username)


def test_username_normalization():
    assert validate_username(" Admin-Test ") == "admin-test"


@pytest.mark.parametrize(
    "email",
    ["", "invalid", "user@", "user@example", "a b@example.com"],
)
def test_invalid_email(email):
    with pytest.raises(ValueError):
        validate_email(email)


def test_email_normalization():
    assert validate_email(
        " Admin@Example.com "
    ) == "admin@example.com"


@pytest.mark.parametrize(
    "password",
    ["", "x" * 14, "x" * 129],
)
def test_invalid_admin_password(admin_credentials, password):
    username, email, _ = admin_credentials

    with pytest.raises(
        ValueError,
        match="Administrator password must contain",
    ):
        provision_admin(username, email, password)

    with SessionLocal() as session:
        assert UserRepository(session).get_by_username(
            username
        ) is None


def test_admin_persistence(admin_credentials):
    username, email, password = admin_credentials

    user_id = provision_admin(username, email, password)

    with SessionLocal() as session:
        user = UserRepository(session).get_by_id(user_id)

        assert user is not None
        assert user.username == username
        assert user.email == email
        assert user.role == "admin"
        assert user.is_active is True
        assert user.last_login_at is None
        assert user.password_hash != password
        assert user.password_hash.startswith("$argon2id$")
        assert verify_password(password, user.password_hash)


def test_duplicate_username(admin_credentials):
    username, email, password = admin_credentials

    user_id = provision_admin(username, email, password)

    with pytest.raises(ValueError, match="Username already exists"):
        provision_admin(
            username,
            f"{uuid4().hex}@example.invalid",
            password,
        )

    with SessionLocal() as session:
        user = UserRepository(session).get_by_username(username)
        assert user.user_id == user_id


def test_duplicate_email(admin_credentials):
    username, email, password = admin_credentials

    user_id = provision_admin(username, email, password)
    second_username = f"admin-test-{uuid4().hex}"

    try:
        with pytest.raises(ValueError, match="Email already exists"):
            provision_admin(second_username, email, password)

        with SessionLocal() as session:
            repository = UserRepository(session)

            assert repository.get_by_username(
                second_username
            ) is None

            assert repository.get_by_email(email).user_id == user_id

    finally:
        with SessionLocal() as session:
            session.execute(
                delete(UserRecord).where(
                    UserRecord.username == second_username
                )
            )
            session.commit()
