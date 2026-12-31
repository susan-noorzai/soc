"""Authenticated integration test fixtures."""

import secrets
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete

from backend.core.security import (
    create_access_token,
    hash_password,
)
from backend.main import app
from database.connection import SessionLocal
from database.user_models import UserRecord


@pytest.fixture
def user_factory():
    """Create temporary database-backed test identities."""

    created_ids = []

    def create_user(role="analyst"):
        identifier = uuid4()

        with SessionLocal() as session:
            user = UserRecord(
                user_id=identifier,
                username=f"test-{identifier.hex}",
                email=f"{identifier.hex}@example.invalid",
                password_hash=hash_password(
                    secrets.token_urlsafe(32)
                ),
                role=role,
                is_active=True,
            )

            session.add(user)
            session.commit()

        created_ids.append(identifier)
        return identifier

    yield create_user

    with SessionLocal() as session:
        for identifier in created_ids:
            session.execute(
                delete(UserRecord).where(
                    UserRecord.user_id == identifier
                )
            )

        session.commit()


@pytest.fixture
def client_factory(user_factory):
    """Create clients with valid JWT authentication."""

    clients = []

    def create_client(role="analyst"):
        user_id = user_factory(role)
        token = create_access_token(str(user_id))

        client = TestClient(
            app,
            headers={
                "Authorization": f"Bearer {token}",
            },
        )

        clients.append(client)
        return client, user_id

    yield create_client

    for client in clients:
        client.close()


@pytest.fixture
def admin_client(client_factory):
    client, _ = client_factory("admin")
    return client


@pytest.fixture
def analyst_client(client_factory):
    client, _ = client_factory("analyst")
    return client


@pytest.fixture
def viewer_client(client_factory):
    client, _ = client_factory("viewer")
    return client
