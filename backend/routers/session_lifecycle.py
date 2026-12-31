"""Authenticated logout and password lifecycle endpoints."""

from collections.abc import Callable
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy.exc import SQLAlchemyError

from backend.core.auth_dependencies import (
    BearerCredentials,
    CurrentUser,
    DatabaseSession,
    require_permission,
    unauthorized,
)
from backend.core.login_rate_limit import get_login_rate_limiter
from backend.core.permissions import Permission
from backend.core.security import TokenValidationError, decode_access_token
from backend.schemas.session_lifecycle import (
    AdminPasswordResetRequest,
    PasswordChangeRequest,
)
from backend.services.session_management import (
    AccountMissingError,
    PasswordConflictError,
    PasswordRejectedError,
    SessionInvalidError,
    SessionManagementService,
)

router = APIRouter(
    prefix="/api/v1",
    tags=["Session Lifecycle"],
)


def verified_claims(credentials):
    if credentials is None:
        raise unauthorized()

    try:
        return decode_access_token(credentials.credentials)

    except TokenValidationError:
        raise unauthorized() from None


def limit_sensitive_operation(request, username):
    ip = request.client.host if request.client else "unknown"

    retry = get_login_rate_limiter(request).check(
        username, ip
    )

    if retry is not None:
        raise HTTPException(
            status_code=429,
            detail="Too many attempts. Try again later.",
            headers={"Retry-After": str(retry)},
        )


def execute_operation(operation: Callable[[], None]) -> Response:
    try:
        operation()

    except SessionInvalidError:
        raise unauthorized() from None

    except PasswordRejectedError:
        raise HTTPException(
            status_code=403,
            detail="Credential verification failed",
        ) from None

    except PasswordConflictError:
        raise HTTPException(
            status_code=409,
            detail="Password operation conflicts with security policy",
        ) from None

    except AccountMissingError:
        raise HTTPException(
            status_code=404,
            detail="User not found",
        ) from None

    except SQLAlchemyError:
        raise HTTPException(
            status_code=503,
            detail="Session service unavailable",
        ) from None

    return Response(status_code=204)


@router.post("/auth/logout", status_code=204)
def logout(
    user: CurrentUser,
    credentials: BearerCredentials,
    db: DatabaseSession,
):
    claims = verified_claims(credentials)

    return execute_operation(
        lambda: SessionManagementService(db).logout(claims)
    )


@router.post("/auth/password/change", status_code=204)
def change_password(
    payload: PasswordChangeRequest,
    request: Request,
    user: CurrentUser,
    credentials: BearerCredentials,
    db: DatabaseSession,
):
    claims = verified_claims(credentials)
    limit_sensitive_operation(request, user.username)

    return execute_operation(
        lambda: SessionManagementService(db).change_password(
            claims, payload
        )
    )


@router.post(
    "/users/{user_id}/password/reset",
    status_code=204,
    dependencies=[
        Depends(require_permission(Permission.MANAGE_USERS))
    ],
)
def reset_password(
    user_id: UUID,
    payload: AdminPasswordResetRequest,
    request: Request,
    user: CurrentUser,
    credentials: BearerCredentials,
    db: DatabaseSession,
):
    claims = verified_claims(credentials)
    limit_sensitive_operation(request, user.username)

    return execute_operation(
        lambda: SessionManagementService(db).reset_password(
            claims, user_id, payload
        )
    )
