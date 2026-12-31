"""Security tests for event analysis and ingestion permissions."""

import pytest

from backend.core.permissions import (
    Permission,
    Role,
    has_permission,
)


@pytest.mark.parametrize(
    "role,permission,expected",
    [
        (Role.ADMIN, Permission.ANALYZE_EVENTS, True),
        (Role.ADMIN, Permission.INGEST_EVENTS, True),
        (Role.ANALYST, Permission.ANALYZE_EVENTS, True),
        (Role.ANALYST, Permission.INGEST_EVENTS, False),
        (Role.VIEWER, Permission.ANALYZE_EVENTS, False),
        (Role.VIEWER, Permission.INGEST_EVENTS, False),
    ],
)
def test_event_permissions(role, permission, expected):
    assert has_permission(role, permission) is expected
