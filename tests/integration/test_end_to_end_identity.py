"""End-to-end authentication and workflow identity tests."""

import secrets
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete

from backend.core.security import hash_password
from backend.main import app
from database.connection import SessionLocal
from database.user_models import UserRecord
from tests.integration.test_alert_workflow import (
    alert_id as alert_id_fixture,  # noqa: F401
)

BASE = "/api/v1/alerts"
LOGIN = "/api/v1/auth/login"

OPERATIONS = [
    (
        "PATCH",
        "status",
        {
            "status": "investigating",
            "reason": "End-to-end identity verification",
        },
        200,
    ),
    (
        "PATCH",
        "assignment",
        {"assignee": "e2e-security-analyst"},
        200,
    ),
    (
        "POST",
        "notes",
        {"content": "End-to-end investigation note"},
        201,
    ),
]


@pytest.fixture(name="alert_id")
def provide_alert_id(request):
    return request.getfixturevalue("alert_id_fixture")


@pytest.fixture
def real_account_factory():
    created_ids = []

    def create_account(role):
        identifier = uuid4()
        password = secrets.token_urlsafe(32)
        username = f"e2e-{identifier.hex}"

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
            "role": role,
        }

    try:
        yield create_account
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
def real_client():
    assert not app.dependency_overrides

    with TestClient(app) as client:
        yield client


def login_headers(client, account):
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


@pytest.mark.parametrize("role", ["admin", "analyst"])
@pytest.mark.parametrize(
    "method, endpoint, payload, expected",
    OPERATIONS,
)
def test_real_login_workflow_identity(
    real_client,
    real_account_factory,
    alert_id,
    role,
    method,
    endpoint,
    payload,
    expected,
):
    account = real_account_factory(role)
    headers = login_headers(real_client, account)

    response = real_client.request(
        method,
        f"{BASE}/{alert_id}/{endpoint}",
        json=payload,
        headers=headers,
    )

    assert response.status_code == expected

    history = real_client.get(
        f"{BASE}/{alert_id}/history",
        headers=headers,
    )

    assert history.status_code == 200

    activities = history.json()

    assert len(activities) == 1
    assert activities[0]["actor"] == str(
        account["user_id"]
    )
    assert activities[0]["alert_id"] == str(alert_id)


@pytest.mark.parametrize(
    "method, endpoint, payload, expected",
    OPERATIONS,
)
def test_real_viewer_cannot_mutate(
    real_client,
    real_account_factory,
    alert_id,
    method,
    endpoint,
    payload,
    expected,
):
    account = real_account_factory("viewer")
    headers = login_headers(real_client, account)

    before = real_client.get(
        f"{BASE}/{alert_id}/workflow",
        headers=headers,
    )

    assert before.status_code == 200

    response = real_client.request(
        method,
        f"{BASE}/{alert_id}/{endpoint}",
        json=payload,
        headers=headers,
    )

    assert response.status_code == 403

    after = real_client.get(
        f"{BASE}/{alert_id}/workflow",
        headers=headers,
    )

    assert after.status_code == 200
    assert after.json() == before.json()

    history = real_client.get(
        f"{BASE}/{alert_id}/history",
        headers=headers,
    )

    assert history.status_code == 200
    assert history.json() == []


@pytest.mark.parametrize(
    "method, endpoint, payload, expected",
    OPERATIONS,
)
def test_real_login_actor_spoofing_rejected(
    real_client,
    real_account_factory,
    alert_id,
    method,
    endpoint,
    payload,
    expected,
):
    analyst = real_account_factory("analyst")
    admin = real_account_factory("admin")

    headers = login_headers(real_client, analyst)

    before = real_client.get(
        f"{BASE}/{alert_id}/workflow",
        headers=headers,
    )

    assert before.status_code == 200

    response = real_client.request(
        method,
        f"{BASE}/{alert_id}/{endpoint}",
        json={
            **payload,
            "actor": str(admin["user_id"]),
        },
        headers=headers,
    )

    assert response.status_code == 422

    assert any(
        error["type"] == "extra_forbidden"
        and error["loc"][-1] == "actor"
        for error in response.json()["detail"]
    )

    after = real_client.get(
        f"{BASE}/{alert_id}/workflow",
        headers=headers,
    )

    assert after.status_code == 200
    assert after.json() == before.json()

    history = real_client.get(
        f"{BASE}/{alert_id}/history",
        headers=headers,
    )

    assert history.status_code == 200
    assert history.json() == []


def test_distinct_authenticated_actors(
    real_client,
    real_account_factory,
    alert_id,
):
    first = real_account_factory("analyst")
    second = real_account_factory("analyst")

    for account in (first, second):
        headers = login_headers(real_client, account)

        response = real_client.post(
            f"{BASE}/{alert_id}/notes",
            json={"content": "Verified analyst activity"},
            headers=headers,
        )

        assert response.status_code == 201

    history = real_client.get(
        f"{BASE}/{alert_id}/history",
        headers=headers,
    )

    assert history.status_code == 200

    activities = history.json()

    assert len(activities) == 2

    assert {activity["actor"] for activity in activities} == {
        str(first["user_id"]),
        str(second["user_id"]),
    }
