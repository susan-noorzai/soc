"""Security tests for authenticated workflow identities."""

import pytest
from fastapi.testclient import TestClient

from backend.main import app
from tests.integration.test_alert_workflow import alert_id as alert_id_fixture  # noqa: F401


@pytest.fixture(name="alert_id")
def provide_alert_id(request):
    return request.getfixturevalue("alert_id_fixture")

BASE = "/api/v1/alerts"

OPERATIONS = [
    (
        "PATCH",
        "status",
        {
            "status": "investigating",
            "reason": "Security verification",
        },
        200,
    ),
    (
        "PATCH",
        "assignment",
        {"assignee": "security-test-analyst"},
        200,
    ),
    (
        "POST",
        "notes",
        {"content": "Identity verification note"},
        201,
    ),
]


def assert_unchanged(client, alert_id, before):
    state = client.get(f"{BASE}/{alert_id}/workflow")
    history = client.get(f"{BASE}/{alert_id}/history")

    assert state.status_code == 200
    assert history.status_code == 200
    assert state.json() == before
    assert history.json() == []


@pytest.mark.parametrize(
    "method, endpoint, payload, expected",
    OPERATIONS,
)
def test_forged_actor_rejected(
    analyst_client,
    alert_id,
    method,
    endpoint,
    payload,
    expected,
):
    before = analyst_client.get(
        f"{BASE}/{alert_id}/workflow"
    )
    assert before.status_code == 200

    response = analyst_client.request(
        method,
        f"{BASE}/{alert_id}/{endpoint}",
        json={**payload, "actor": "forged-admin"},
    )

    assert response.status_code == 422

    assert any(
        error["type"] == "extra_forbidden"
        and error["loc"][-1] == "actor"
        for error in response.json()["detail"]
    )

    assert_unchanged(
        analyst_client, alert_id, before.json()
    )


@pytest.mark.parametrize(
    "method, endpoint, payload, expected",
    OPERATIONS,
)
def test_anonymous_mutation_rejected(
    analyst_client,
    alert_id,
    method,
    endpoint,
    payload,
    expected,
):
    before = analyst_client.get(
        f"{BASE}/{alert_id}/workflow"
    )
    assert before.status_code == 200

    with TestClient(app) as client:
        response = client.request(
            method,
            f"{BASE}/{alert_id}/{endpoint}",
            json=payload,
        )

    assert response.status_code == 401

    assert_unchanged(
        analyst_client, alert_id, before.json()
    )


@pytest.mark.parametrize(
    "method, endpoint, payload, expected",
    OPERATIONS,
)
def test_viewer_mutation_rejected(
    viewer_client,
    alert_id,
    method,
    endpoint,
    payload,
    expected,
):
    before = viewer_client.get(
        f"{BASE}/{alert_id}/workflow"
    )
    assert before.status_code == 200

    response = viewer_client.request(
        method,
        f"{BASE}/{alert_id}/{endpoint}",
        json=payload,
    )

    assert response.status_code == 403

    assert_unchanged(
        viewer_client, alert_id, before.json()
    )


@pytest.mark.parametrize(
    "method, endpoint, payload, expected",
    OPERATIONS,
)
def test_verified_actor_recorded(
    client_factory,
    alert_id,
    method,
    endpoint,
    payload,
    expected,
):
    client, user_id = client_factory("analyst")

    response = client.request(
        method,
        f"{BASE}/{alert_id}/{endpoint}",
        json=payload,
    )

    assert response.status_code == expected

    history = client.get(
        f"{BASE}/{alert_id}/history"
    )

    assert history.status_code == 200

    activities = history.json()

    assert len(activities) == 1
    assert activities[0]["actor"] == str(user_id)
    assert activities[0]["alert_id"] == str(alert_id)
