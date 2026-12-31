"""Transaction failure and workflow error handling tests."""

from types import SimpleNamespace
from unittest.mock import MagicMock
from uuid import uuid4

import pytest
from fastapi import HTTPException
from sqlalchemy.exc import SQLAlchemyError

from alerts.workflow import AlertWorkflowService
from backend.routers.alert_workflow import execute_workflow
from backend.schemas.alert_lifecycle import (
    AlertAssignment,
    AlertNoteCreate,
    AlertStatusUpdate,
)


@pytest.mark.parametrize(
    ("method", "request_data"),
    [
        (
            "update_status",
            AlertStatusUpdate(
                actor="analyst",
                status="investigating",
                reason="Transaction test",
            ),
        ),
        (
            "assign",
            AlertAssignment(
                actor="supervisor",
                assignee="analyst",
            ),
        ),
        (
            "add_note",
            AlertNoteCreate(
                actor="analyst",
                content="Transaction test",
            ),
        ),
    ],
)
def test_workflow_rollback(method, request_data):
    session = MagicMock()
    identifier = uuid4()

    record = SimpleNamespace(
        alert_id=identifier,
        status="open",
        assigned_to=None,
        updated_at=None,
    )

    session.scalars.return_value.one_or_none.return_value = record
    session.commit.side_effect = SQLAlchemyError("Simulated database failure")

    service = AlertWorkflowService(session)

    with pytest.raises(SQLAlchemyError):
        getattr(service, method)(identifier, request_data)

    session.commit.assert_called_once()
    session.rollback.assert_called_once()


def test_database_error_returns_503():
    operation = MagicMock(side_effect=SQLAlchemyError("Storage unavailable"))

    with pytest.raises(HTTPException) as error:
        execute_workflow(operation)

    assert error.value.status_code == 503
    assert error.value.detail == ("Alert workflow storage unavailable")
