"""Tests for role-based access control."""

import pytest

from backend.core.permissions import (
    Permission,
    Role,
    has_permission,
)


@pytest.mark.parametrize("permission", list(Permission))
def test_admin_permissions(permission):
    assert has_permission(Role.ADMIN, permission)


@pytest.mark.parametrize(
    "permission",
    [
        Permission.READ_EVENTS,
        Permission.READ_ALERTS,
        Permission.READ_STATISTICS,
        Permission.UPDATE_ALERTS,
        Permission.ASSIGN_ALERTS,
        Permission.ADD_NOTES,
    ],
)
def test_analyst_permissions(permission):
    assert has_permission(Role.ANALYST, permission)


@pytest.mark.parametrize(
    "permission",
    [
        Permission.MANAGE_USERS,
        Permission.READ_AUDIT_LOGS,
    ],
)
def test_analyst_restrictions(permission):
    assert not has_permission(Role.ANALYST, permission)


@pytest.mark.parametrize(
    "permission",
    [
        Permission.READ_EVENTS,
        Permission.READ_ALERTS,
        Permission.READ_STATISTICS,
    ],
)
def test_viewer_permissions(permission):
    assert has_permission(Role.VIEWER, permission)


@pytest.mark.parametrize(
    "permission",
    [
        Permission.UPDATE_ALERTS,
        Permission.ASSIGN_ALERTS,
        Permission.ADD_NOTES,
        Permission.MANAGE_USERS,
        Permission.READ_AUDIT_LOGS,
    ],
)
def test_viewer_restrictions(permission):
    assert not has_permission(Role.VIEWER, permission)


def test_unknown_role_denied():
    assert not has_permission("unknown", Permission.READ_EVENTS)
