"""Secure administrative user management endpoints."""

from collections.abc import Callable
from typing import Annotated, TypeVar
from uuid import UUID

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Query,
    Request,
    Response,
)
from sqlalchemy.exc import SQLAlchemyError

from backend.core.auth_dependencies import (
    DatabaseSession,
    require_permission,
)
from backend.core.permissions import Permission
from backend.schemas.users import (
    ManagedUserResponse,
    UserCreateRequest,
    UserListResponse,
    UserRoleUpdateRequest,
    UserStatusUpdateRequest,
)
from backend.services.user_management import (
    UserConflictError,
    UserManagementService,
    UserNotFoundError,
    UserPermissionError,
)
from database.user_models import UserRecord

router = APIRouter(
    prefix="/api/v1/users",
    tags=["User Management"],
)

Administrator = Annotated[
    UserRecord,
    Depends(
        require_permission(Permission.MANAGE_USERS)
    ),
]

T = TypeVar("T")


def execute_operation(
    operation: Callable[[], T],
) -> T:
    """Translate service errors into safe API responses."""

    try:
        return operation()

    except UserPermissionError:
        raise HTTPException(
            status_code=403,
            detail="Insufficient permissions",
        ) from None

    except UserNotFoundError:
        raise HTTPException(
            status_code=404,
            detail="User not found",
        ) from None

    except UserConflictError as error:
        raise HTTPException(
            status_code=409,
            detail=str(error),
        ) from None

    except SQLAlchemyError:
        raise HTTPException(
            status_code=503,
            detail="User management service unavailable",
        ) from None


def prevent_caching(response: Response) -> None:
    """Prevent caching of administrative user information."""

    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"


@router.post(
    "",
    response_model=ManagedUserResponse,
    status_code=201,
)
def create_user(
    request: UserCreateRequest,
    http_request: Request,
    response: Response,
    administrator: Administrator,
    db: DatabaseSession,
) -> ManagedUserResponse:
    """Create a persistent user account."""

    prevent_caching(response)

    result = execute_operation(
        lambda: UserManagementService(db).create_user(
            administrator.user_id,
            request,
        )
    )

    http_request.state.audit_target_user_id = result.user_id

    return result


@router.get(
    "",
    response_model=UserListResponse,
)
def list_users(
    response: Response,
    administrator: Administrator,
    db: DatabaseSession,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> UserListResponse:
    """List persistent user accounts with pagination."""

    prevent_caching(response)

    return execute_operation(
        lambda: UserManagementService(db).list_users(
            administrator.user_id,
            limit=limit,
            offset=offset,
        )
    )


@router.get(
    "/{user_id}",
    response_model=ManagedUserResponse,
)
def get_user(
    user_id: UUID,
    response: Response,
    administrator: Administrator,
    db: DatabaseSession,
) -> ManagedUserResponse:
    """Retrieve a persistent user account."""

    prevent_caching(response)

    return execute_operation(
        lambda: UserManagementService(db).get_user(
            administrator.user_id,
            user_id,
        )
    )


@router.patch(
    "/{user_id}/role",
    response_model=ManagedUserResponse,
)
def update_user_role(
    user_id: UUID,
    request: UserRoleUpdateRequest,
    response: Response,
    administrator: Administrator,
    db: DatabaseSession,
) -> ManagedUserResponse:
    """Update a user's role under security constraints."""

    prevent_caching(response)

    return execute_operation(
        lambda: UserManagementService(db).update_role(
            administrator.user_id,
            user_id,
            request.role,
        )
    )


@router.patch(
    "/{user_id}/status",
    response_model=ManagedUserResponse,
)
def update_user_status(
    user_id: UUID,
    request: UserStatusUpdateRequest,
    response: Response,
    administrator: Administrator,
    db: DatabaseSession,
) -> ManagedUserResponse:
    """Activate or deactivate a persistent user account."""

    prevent_caching(response)

    return execute_operation(
        lambda: UserManagementService(db).update_status(
            administrator.user_id,
            user_id,
            request.is_active,
        )
    )
