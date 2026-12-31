"""Role-based access control for SentinelSOC."""

from enum import StrEnum
from types import MappingProxyType


class Role(StrEnum):
    ADMIN = "admin"
    ANALYST = "analyst"
    VIEWER = "viewer"


class Permission(StrEnum):
    READ_EVENTS = "events:read"
    ANALYZE_EVENTS = "events:analyze"
    INGEST_EVENTS = "events:ingest"
    READ_ALERTS = "alerts:read"
    READ_STATISTICS = "statistics:read"
    UPDATE_ALERTS = "alerts:update"
    ASSIGN_ALERTS = "alerts:assign"
    ADD_NOTES = "alerts:notes"
    MANAGE_USERS = "users:manage"
    READ_AUDIT_LOGS = "audit:read"
    READ_THREAT_INTEL = "threat_intel:read"
    MANAGE_THREAT_INTEL = "threat_intel:manage"
    LOOKUP_THREAT_INTEL = "threat_intel:lookup"


VIEWER_PERMISSIONS = frozenset(
    {
        Permission.READ_EVENTS,
        Permission.READ_ALERTS,
        Permission.READ_STATISTICS,
    }
)

ANALYST_PERMISSIONS = VIEWER_PERMISSIONS | frozenset(
    {
        Permission.ANALYZE_EVENTS,
        Permission.UPDATE_ALERTS,
        Permission.ASSIGN_ALERTS,
        Permission.ADD_NOTES,
        Permission.READ_THREAT_INTEL,
    }
)

ROLE_PERMISSIONS = MappingProxyType(
    {
        Role.ADMIN: frozenset(Permission),
        Role.ANALYST: ANALYST_PERMISSIONS,
        Role.VIEWER: VIEWER_PERMISSIONS,
    }
)


def has_permission(
    role: Role,
    permission: Permission,
) -> bool:
    """Check whether a role has a specific permission."""

    return permission in ROLE_PERMISSIONS.get(role, frozenset())
