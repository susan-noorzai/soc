"""Concurrent administrator security verification."""

import secrets
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from uuid import uuid4

import pytest
from sqlalchemy import delete, text

from backend.core.permissions import Role
from backend.core.security import hash_password
from backend.services.user_management import (
    UserManagementService,
    UserPermissionError,
)
from database.connection import SessionLocal
from database.user_models import UserRecord


@pytest.fixture
def administrators():
    identifiers = [uuid4(), uuid4()]

    with SessionLocal() as session:
        for identifier in identifiers:
            session.add(
                UserRecord(
                    user_id=identifier,
                    username=f"race-test-{identifier.hex}",
                    email=f"{identifier.hex}@example.invalid",
                    password_hash=hash_password(
                        secrets.token_urlsafe(32)
                    ),
                    role="admin",
                    is_active=True,
                )
            )

        session.commit()

    try:
        yield identifiers

    finally:
        with SessionLocal() as session:
            session.execute(
                delete(UserRecord).where(
                    UserRecord.user_id.in_(identifiers)
                )
            )
            session.commit()


@pytest.mark.parametrize(
    "operation",
    ["deactivate", "demote"],
)
def test_concurrent_admin_mutations(
    administrators, operation
):
    first, second = administrators
    barrier = Barrier(2, timeout=10)

    def mutate(actor_id, target_id):
        with SessionLocal() as session:
            session.execute(
                text("SET LOCAL lock_timeout = '5s'")
            )

            session.execute(
                text("SET LOCAL statement_timeout = '10s'")
            )

            service = UserManagementService(session)

            barrier.wait()

            try:
                if operation == "deactivate":
                    service.update_status(
                        actor_id, target_id, False
                    )
                else:
                    service.update_role(
                        actor_id, target_id, Role.VIEWER
                    )

                return "success"

            except UserPermissionError:
                return "denied"

    with ThreadPoolExecutor(max_workers=2) as executor:
        future_a = executor.submit(
            mutate, first, second
        )

        future_b = executor.submit(
            mutate, second, first
        )

        results = [
            future_a.result(timeout=20),
            future_b.result(timeout=20),
        ]

    assert sorted(results) == ["denied", "success"]

    with SessionLocal() as session:
        users = [
            session.get(UserRecord, identifier)
            for identifier in administrators
        ]

        active_admins = [
            user for user in users
            if user.is_active and user.role == "admin"
        ]

        assert len(active_admins) == 1


def test_stale_admin_identity_rejected(
    administrators,
):
    first, second = administrators

    with SessionLocal() as stale_session:
        cached_user = stale_session.get(
            UserRecord, second
        )

        assert cached_user.role == "admin"

        with SessionLocal() as fresh_session:
            service = UserManagementService(
                fresh_session
            )

            service.update_role(
                first, second, Role.VIEWER
            )

        stale_service = UserManagementService(
            stale_session
        )

        with pytest.raises(UserPermissionError):
            stale_service.update_status(
                second, first, False
            )

    with SessionLocal() as session:
        user = session.get(UserRecord, first)

        assert user.is_active is True
        assert user.role == "admin"
