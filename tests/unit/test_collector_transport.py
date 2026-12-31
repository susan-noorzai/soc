"""Authenticated SSH collector transport tests."""

import json
from uuid import uuid4

import httpx
import pytest

from collectors.ssh_collector import (
    SubmissionError,
    prepare_event,
    submit_event,
)

LOG = (
    "2026-12-30T12:00:00Z Failed publickey for test-user "
    "from 192.0.2.25 port 12345 ssh2"
)


def test_stable_event_id():
    first = prepare_event(LOG)
    second = prepare_event(LOG)

    assert first["event_id"] == second["event_id"]


def test_timestamp_required():
    assert prepare_event(
        "Failed publickey for test-user from 192.0.2.25"
    ) is None


def test_authenticated_transport():
    identifier = uuid4()

    def handler(request):
        assert request.url.path == "/api/v1/collectors/events"
        assert request.headers["X-Collector-Key"] == "test-material"

        return httpx.Response(
            200,
            json={
                "event_id": str(identifier),
                "status": "accepted",
            },
        )

    with httpx.Client(
        transport=httpx.MockTransport(handler)
    ) as client:
        result = submit_event(
            client,
            prepare_event(LOG),
            "test-material",
        )

    assert result == identifier


def test_retry_preserves_event_identity():
    identifiers = []
    receipt_id = uuid4()

    def handler(request):
        payload = json.loads(request.content)
        identifiers.append(payload["event_id"])

        if len(identifiers) == 1:
            return httpx.Response(503)

        return httpx.Response(
            200,
            json={
                "event_id": str(receipt_id),
                "status": "accepted",
            },
        )

    with httpx.Client(
        transport=httpx.MockTransport(handler)
    ) as client:
        result = submit_event(
            client,
            prepare_event(LOG),
            "test-material",
            pause=lambda _: None,
        )

    assert result == receipt_id
    assert len(identifiers) == 2
    assert len(set(identifiers)) == 1


def test_unauthorized_request_not_retried():
    calls = []

    def handler(request):
        calls.append(request)
        return httpx.Response(401)

    with httpx.Client(
        transport=httpx.MockTransport(handler)
    ) as client:
        with pytest.raises(SubmissionError):
            submit_event(
                client,
                prepare_event(LOG),
                "test-material",
            )

    assert len(calls) == 1
