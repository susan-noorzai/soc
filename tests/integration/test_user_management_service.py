"""Persistent user management security tests."""

import secrets
from uuid import uuid4

import pytest
from sqlalchemy import delete

from backend.core.permissions import Role
from backend.core.security import hash_password, verify_password
from backend.schemas.users import UserCreateRequest
from backend.services.user_management import (
    UserConflictError,
    UserManagementService,
    UserNotFoundError,
    UserPermissionError,
)
from database.connection import SessionLocal
from database.user_models import UserRecord


@pytest.fixture
def accounts():
    created_ids = []

    def create(role="viewer", active=True):
        identifier = uuid4()

        with SessionLocal() as session:
            session.add(
                UserRecord(
                    user_id=identifier,
                    username=f"um-test-{identifier.hex}",
                    email=f"{identifier.hex}@example.invalid",
                    password_hash=hash_password(
                        secrets.token_urlsafe(32)
                    ),
                    role=role,
                    is_active=active,
                )
            )
            session.commit()

        created_ids.append(identifier)
        return identifier

    try:
        yield create, created_ids

    finally:
        with SessionLocal() as session:
            for identifier in created_ids:
                session.execute(
                    delete(UserRecord).where(
                        UserRecord.user_id == identifier
                    )
                )
            session.commit()


@pytest.fixture
def service():
    with SessionLocal() as session:
        yield UserManagementService(session)


def make_request(role=Role.VIEWER):
    identifier = uuid4().hex

    return UserCreateRequest(
        username=f"um-test-{identifier}",
        email=f"{identifier}@example.invalid",
        password=secrets.token_urlsafe(32),
        role=role,
    )


@pytest.mark.parametrize(
    "role, active",
    [
        ("analyst", True),
        ("viewer", True),
        ("admin", False),
    ],
)
def test_unauthorized_user_management(
    service, accounts, role, active
):
    create, _ = accounts
    actor = create(role, active)
    target = create()

    operations = [
        lambda: service.list_users(actor),
        lambda: service.get_user(actor, target),
        lambda: service.create_user(actor, make_request()),
        lambda: service.update_role(
            actor, target, Role.ADMIN
        ),
        lambda: service.update_status(
            actor, target, False
        ),
    ]

    for operation in operations:
        with pytest.raises(UserPermissionError):
            operation()

    with SessionLocal() as session:
        user = session.get(UserRecord, target)
        assert user.role == "viewer"
        assert user.is_active is True


def test_unknown_actor(service):
    with pytest.raises(UserPermissionError):
        service.list_users(uuid4())


def test_admin_can_list_users(service, accounts):
    create, _ = accounts
    admin = create("admin")

    result = service.list_users(admin, limit=10)

    assert result.total >= 1
    assert len(result.items) <= 10
    assert result.limit == 10
    assert result.offset == 0


def test_admin_can_read_user(service, accounts):
    create, _ = accounts
    admin = create("admin")
    target = create("analyst")

    result = service.get_user(admin, target)

    assert result.user_id == target
    assert result.role == Role.ANALYST


def test_unknown_target(service, accounts):
    create, _ = accounts
    admin = create("admin")

    with pytest.raises(UserNotFoundError):
        service.get_user(admin, uuid4())


@pytest.mark.parametrize(
    "role",
    [Role.ADMIN, Role.ANALYST, Role.VIEWER],
)
def test_create_persistent_user(
    service, accounts, role
):
    create, created_ids = accounts
    admin = create("admin")
    request = make_request(role)

    result = service.create_user(admin, request)
    created_ids.append(result.user_id)

    with SessionLocal() as session:
        user = session.get(UserRecord, result.user_id)

        assert user is not None
        assert user.role == role.value
        assert user.is_active is True
        assert user.username == request.username
        assert user.email == request.email
        assert user.password_hash.startswith("$argon2id$")

        password = request.password.get_secret_value()

        assert user.password_hash != password
        assert verify_password(password, user.password_hash)


def test_no_credentials_in_response(service, accounts):
    create, _ = accounts
    admin = create("admin")

    result = service.get_user(admin, admin)
    payload = result.model_dump()

    assert "password" not in payload
    assert "password_hash" not in payload
    assert "access_token" not in payload


def test_duplicate_username(service, accounts):
    create, created_ids = accounts
    admin = create("admin")
    request = make_request()

    result = service.create_user(admin, request)
    created_ids.append(result.user_id)

    duplicate = make_request().model_copy(
        update={"username": request.username}
    )

    with pytest.raises(
        UserConflictError,
        match="Username already exists",
    ):
        service.create_user(admin, duplicate)


def test_duplicate_email(service, accounts):
    create, created_ids = accounts
    admin = create("admin")
    request = make_request()

    result = service.create_user(admin, request)
    created_ids.append(result.user_id)

    duplicate = make_request().model_copy(
        update={"email": request.email}
    )

    with pytest.raises(
        UserConflictError,
        match="Email already exists",
    ):
        service.create_user(admin, duplicate)


def test_role_update(service, accounts):
    create, _ = accounts
    admin = create("admin")
    target = create()

    result = service.update_role(
        admin, target, Role.ANALYST
    )

    assert result.role == Role.ANALYST

    with SessionLocal() as session:
        assert session.get(
            UserRecord, target
        ).role == "analyst"


def test_deactivate_and_reactivate(service, accounts):
    create, _ = accounts
    admin = create("admin")
    target = create()

    result = service.update_status(
        admin, target, False
    )

    assert result.is_active is False

    with SessionLocal() as session:
        assert session.get(
            UserRecord, target
        ).is_active is False

    result = service.update_status(
        admin, target, True
    )

    assert result.is_active is True

    with SessionLocal() as session:
        assert session.get(
            UserRecord, target
        ).is_active is True


def test_admin_cannot_demote_self(service, accounts):
    create, _ = accounts
    admin = create("admin")

    with pytest.raises(UserConflictError):
        service.update_role(
            admin, admin, Role.VIEWER
        )

    assert service.get_user(
        admin, admin
    ).role == Role.ADMIN


def test_admin_cannot_deactivate_self(service, accounts):
    create, _ = accounts
    admin = create("admin")

    with pytest.raises(UserConflictError):
        service.update_status(
            admin, admin, False
        )

    assert service.get_user(
        admin, admin
    ).is_active is True


@pytest.mark.parametrize(
    "limit, offset",
    [(0, 0), (101, 0), (10, -1)],
)
def test_invalid_pagination(
    service, accounts, limit, offset
):
    create, _ = accounts
    admin = create("admin")

    with pytest.raises(ValueError):
        service.list_users(
            admin,
            limit=limit,
            offset=offset,
        )


def test_transaction_recovery(service, accounts):
    create, _ = accounts
    admin = create("admin")
    target = create()

    with pytest.raises(UserNotFoundError):
        service.update_role(
            admin, uuid4(), Role.ANALYST
        )

    result = service.update_role(
        admin, target, Role.ANALYST
    )

    assert result.role == Role.ANALYST
