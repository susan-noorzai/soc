"""Authentication endpoints for SentinelSOC."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from backend.core.auth_dependencies import CurrentUser
from backend.core.login_rate_limit import get_login_rate_limiter
from backend.schemas.auth import (
    LoginRequest,
    TokenResponse,
    UserResponse,
)
from backend.services.authentication import (
    AuthenticationError,
    AuthenticationService,
)
from database.connection import get_db

router = APIRouter(
    prefix="/api/v1/auth",
    tags=["Authentication"],
)

DatabaseSession = Annotated[Session, Depends(get_db)]


@router.post("/login", response_model=TokenResponse)
def login(
    request: LoginRequest,
    http_request: Request,
    response: Response,
    db: DatabaseSession,
):
    """Authenticate a user and issue an access token."""

    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"

    client_ip = (
        http_request.client.host
        if http_request.client
        else "unknown"
    )

    retry = get_login_rate_limiter(http_request).check(
        request.username,
        client_ip,
    )

    if retry is not None:
        raise HTTPException(
            status_code=429,
            detail="Too many login attempts. Try again later.",
            headers={
                "Retry-After": str(retry),
                "Cache-Control": "no-store",
            },
        )

    service = AuthenticationService(db)

    try:
        result = service.authenticate(request)

        http_request.state.audit_actor_id = service.attempted_user_id
        http_request.state.audit_target_user_id = service.attempted_user_id

        return result

    except AuthenticationError as error:
        http_request.state.audit_target_user_id = service.attempted_user_id
        raise HTTPException(
            status_code=401,
            detail="Invalid username or password",
            headers={"WWW-Authenticate": "Bearer"},
        ) from error

    except SQLAlchemyError as error:
        raise HTTPException(
            status_code=503,
            detail="Authentication service unavailable",
        ) from error


@router.get("/me", response_model=UserResponse)
def current_identity(user: CurrentUser):
    """Return the authenticated user's public profile."""

    return UserResponse.model_validate(user)
