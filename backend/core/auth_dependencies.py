"""Authentication and authorization dependencies."""

from typing import Annotated
from uuid import UUID

from fastapi import Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from backend.core.permissions import Permission, Role, has_permission
from backend.core.security import TokenValidationError, decode_access_token
from database.connection import get_db
from database.repositories.users import UserRepository
from database.user_models import RevokedAccessToken, UserRecord

bearer_scheme = HTTPBearer(auto_error=False)

DatabaseSession = Annotated[Session, Depends(get_db)]

BearerCredentials = Annotated[
    HTTPAuthorizationCredentials | None,
    Depends(bearer_scheme),
]


def unauthorized() -> HTTPException:
    """Return a generic authentication failure."""

    return HTTPException(
        status_code=401,
        detail="Invalid or missing authentication credentials",
        headers={"WWW-Authenticate": "Bearer"},
    )


def get_current_user(
    credentials: BearerCredentials,
    db: DatabaseSession,
    request: Request,
) -> UserRecord:
    """Validate the access token and load the current user."""

    if credentials is None:
        raise unauthorized()

    try:
        claims = decode_access_token(credentials.credentials)
        user_id = UUID(claims["sub"])
        token_id = UUID(claims["jti"])

    except (TokenValidationError, ValueError) as error:
        raise unauthorized() from error

    try:
        user = UserRepository(db).get_by_id(user_id)
        revoked = db.get(RevokedAccessToken, token_id)

    except SQLAlchemyError as error:
        raise HTTPException(
            status_code=503,
            detail="Authentication service unavailable",
        ) from error

    if (
        user is None
        or not user.is_active
        or user.auth_version != claims["auth_version"]
        or revoked is not None
    ):
        raise unauthorized()

    request.state.audit_actor_id = user.user_id
    return user


CurrentUser = Annotated[UserRecord, Depends(get_current_user)]


def require_permission(permission: Permission):
    """Require a specific permission for an API endpoint."""

    def authorize(user: CurrentUser) -> UserRecord:
        try:
            role = Role(user.role)

        except ValueError as error:
            raise HTTPException(
                status_code=403,
                detail="Insufficient permissions",
            ) from error

        if not has_permission(role, permission):
            raise HTTPException(
                status_code=403,
                detail="Insufficient permissions",
            )

        return user

    return authorize
