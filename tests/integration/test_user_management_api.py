"""User management API security integration tests."""

import secrets
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete

from backend.core.security import hash_password
from backend.main import app
from database.connection import SessionLocal
from database.user_models import UserRecord

BASE = "/api/v1/users"
LOGIN = "/api/v1/auth/login"


@pytest.fixture
def client():
    assert not app.dependency_overrides

    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def accounts():
    created_ids = []

    def create(role="viewer"):
        identifier = uuid4()
        password = secrets.token_urlsafe(32)
        username = f"api-test-{identifier.hex}"

        with SessionLocal() as session:
            session.add(
                UserRecord(
                    user_id=identifier,
                    username=username,
                    email=f"{identifier.hex}@example.invalid",
                    password_hash=hash_password(password),
                    role=role,
                    is_active=True,
                )
            )
            session.commit()

        created_ids.append(identifier)

        return {
            "user_id": identifier,
            "username": username,
            "password": password,
        }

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


def authenticate(client, account):
    response = client.post(
        LOGIN,
        json={
            "username": account["username"],
            "password": account["password"],
        },
    )

    assert response.status_code == 200

    return {
        "Authorization": (
            f"Bearer {response.json()['access_token']}"
        )
    }


def new_user_payload():
    identifier = uuid4().hex

    return {
        "username": f"api-test-{identifier}",
        "email": f"{identifier}@example.invalid",
        "password": secrets.token_urlsafe(32),
        "role": "viewer",
    }


def operations(user_id):
    return [
        ("GET", BASE, None),
        ("POST", BASE, new_user_payload()),
        ("GET", f"{BASE}/{user_id}", None),
        (
            "PATCH",
            f"{BASE}/{user_id}/role",
            {"role": "admin"},
        ),
        (
            "PATCH",
            f"{BASE}/{user_id}/status",
            {"is_active": False},
        ),
    ]


def test_unauthenticated_access(client, accounts):
    create, _ = accounts
    target = create()

    for method, path, payload in operations(
        target["user_id"]
    ):
        response = client.request(
            method, path, json=payload
        )
        assert response.status_code == 401


@pytest.mark.parametrize("role", ["viewer", "analyst"])
def test_non_admin_access(client, accounts, role):
    create, _ = accounts

    actor = create(role)
    target = create()
    headers = authenticate(client, actor)

    for method, path, payload in operations(
        target["user_id"]
    ):
        response = client.request(
            method,
            path,
            json=payload,
            headers=headers,
        )
        assert response.status_code == 403

    with SessionLocal() as session:
        user = session.get(
            UserRecord, target["user_id"]
        )
        assert user.role == "viewer"
        assert user.is_active is True


def test_admin_can_list_users(client, accounts):
    create, _ = accounts
    headers = authenticate(client, create("admin"))

    response = client.get(
        BASE,
        params={"limit": 10, "offset": 0},
        headers=headers,
    )

    assert response.status_code == 200

    result = response.json()

    assert result["limit"] == 10
    assert result["offset"] == 0
    assert len(result["items"]) <= 10

    for user in result["items"]:
        assert "password" not in user
        assert "password_hash" not in user

    assert response.headers["Cache-Control"] == "no-store"


def test_admin_can_create_user(client, accounts):
    create, created_ids = accounts
    headers = authenticate(client, create("admin"))
    payload = new_user_payload()

    response = client.post(
        BASE, json=payload, headers=headers
    )

    assert response.status_code == 201

    result = response.json()
    identifier = result["user_id"]

    from uuid import UUID

    created_ids.append(UUID(identifier))

    assert result["username"] == payload["username"]
    assert result["role"] == "viewer"
    assert result["is_active"] is True
    assert "password" not in result
    assert "password_hash" not in result
    assert payload["password"] not in response.text

    with SessionLocal() as session:
        user = session.get(
            UserRecord, UUID(identifier)
        )
        assert user is not None
        assert user.password_hash.startswith("$argon2id$")
        assert user.password_hash != payload["password"]


def test_admin_can_read_user(client, accounts):
    create, _ = accounts
    headers = authenticate(client, create("admin"))
    target = create()

    response = client.get(
        f"{BASE}/{target['user_id']}",
        headers=headers,
    )

    assert response.status_code == 200
    assert response.json()["username"] == target["username"]
    assert "password_hash" not in response.json()


def test_unknown_user(client, accounts):
    create, _ = accounts
    headers = authenticate(client, create("admin"))

    response = client.get(
        f"{BASE}/{uuid4()}",
        headers=headers,
    )

    assert response.status_code == 404


def test_duplicate_username(client, accounts):
    create, _ = accounts
    headers = authenticate(client, create("admin"))
    target = create()

    payload = new_user_payload()
    payload["username"] = target["username"]

    response = client.post(
        BASE, json=payload, headers=headers
    )

    assert response.status_code == 409


def test_admin_can_update_role(client, accounts):
    create, _ = accounts
    headers = authenticate(client, create("admin"))
    target = create()

    response = client.patch(
        f"{BASE}/{target['user_id']}/role",
        json={"role": "analyst"},
        headers=headers,
    )

    assert response.status_code == 200
    assert response.json()["role"] == "analyst"

    with SessionLocal() as session:
        user = session.get(
            UserRecord, target["user_id"]
        )
        assert user.role == "analyst"


def test_deactivation_blocks_access(client, accounts):
    create, _ = accounts
    headers = authenticate(client, create("admin"))
    target = create()
    target_headers = authenticate(client, target)

    response = client.patch(
        f"{BASE}/{target['user_id']}/status",
        json={"is_active": False},
        headers=headers,
    )

    assert response.status_code == 200
    assert response.json()["is_active"] is False

    profile = client.get(
        "/api/v1/auth/me",
        headers=target_headers,
    )

    assert profile.status_code == 401


def test_admin_cannot_demote_self(client, accounts):
    create, _ = accounts
    admin = create("admin")
    headers = authenticate(client, admin)

    response = client.patch(
        f"{BASE}/{admin['user_id']}/role",
        json={"role": "viewer"},
        headers=headers,
    )

    assert response.status_code == 409


def test_admin_cannot_deactivate_self(client, accounts):
    create, _ = accounts
    admin = create("admin")
    headers = authenticate(client, admin)

    response = client.patch(
        f"{BASE}/{admin['user_id']}/status",
        json={"is_active": False},
        headers=headers,
    )

    assert response.status_code == 409


@pytest.mark.parametrize(
    "params",
    [
        {"limit": 0},
        {"limit": 101},
        {"offset": -1},
    ],
)
def test_invalid_pagination(client, accounts, params):
    create, _ = accounts
    headers = authenticate(client, create("admin"))

    response = client.get(
        BASE, params=params, headers=headers
    )

    assert response.status_code == 422


def test_invalid_role(client, accounts):
    create, _ = accounts
    headers = authenticate(client, create("admin"))
    target = create()

    response = client.patch(
        f"{BASE}/{target['user_id']}/role",
        json={"role": "superuser"},
        headers=headers,
    )

    assert response.status_code == 422


def test_role_payload_injection(client, accounts):
    create, _ = accounts
    headers = authenticate(client, create("admin"))
    target = create()

    response = client.patch(
        f"{BASE}/{target['user_id']}/role",
        json={
            "role": "analyst",
            "is_active": False,
        },
        headers=headers,
    )

    assert response.status_code == 422

    with SessionLocal() as session:
        user = session.get(
            UserRecord, target["user_id"]
        )
        assert user.role == "viewer"
        assert user.is_active is True
