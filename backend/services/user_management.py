"""Secure administrative user management."""

from collections.abc import Iterator
from contextlib import contextmanager
from uuid import UUID

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from backend.core.permissions import Permission, Role, has_permission
from backend.core.security import hash_password
from backend.schemas.users import (
    ManagedUserResponse,
    UserCreateRequest,
    UserListResponse,
)
from database.repositories.users import UserRepository
from database.user_models import UserRecord


class UserManagementError(Exception):
    """Base user management error."""


class UserPermissionError(UserManagementError):
    """Administrative permission denied."""


class UserNotFoundError(UserManagementError):
    """Requested user does not exist."""


class UserConflictError(UserManagementError):
    """User operation conflicts with security constraints."""


class UserManagementService:
    """Enforce secure persistent user management."""

    def __init__(self, session: Session):
        self.session = session
        self.repository = UserRepository(session)

    def _require_admin(self, actor_id: UUID) -> UserRecord:
        actor = self.session.get(
            UserRecord,
            actor_id,
            populate_existing=True,
        )

        if actor is None or not actor.is_active:
            raise UserPermissionError("Access denied")

        try:
            role = Role(actor.role)
        except ValueError:
            raise UserPermissionError("Access denied") from None

        if not has_permission(role, Permission.MANAGE_USERS):
            raise UserPermissionError("Access denied")

        return actor

    def _get_user(self, user_id: UUID) -> UserRecord:
        user = self.session.get(
            UserRecord,
            user_id,
            populate_existing=True,
        )

        if user is None:
            raise UserNotFoundError("User not found")

        return user

    @contextmanager
    def _transaction(
        self,
        actor_id: UUID,
    ) -> Iterator[None]:
        try:
            self.repository.lock_user_management()
            self._require_admin(actor_id)

            yield

            self.session.commit()

        except IntegrityError:
            self.session.rollback()
            raise UserConflictError(
                "User operation conflicts with an existing record"
            ) from None

        except Exception:
            self.session.rollback()
            raise

    def _protect_last_admin(
        self,
        user: UserRecord,
    ) -> None:
        if (
            user.role == Role.ADMIN.value
            and user.is_active
            and self.repository.count_active_admins() <= 1
        ):
            raise UserConflictError(
                "Cannot remove the last active administrator"
            )

    def list_users(
        self,
        actor_id: UUID,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> UserListResponse:
        self._require_admin(actor_id)

        users = self.repository.list_users(
            limit=limit,
            offset=offset,
        )

        return UserListResponse(
            items=[
                ManagedUserResponse.model_validate(user)
                for user in users
            ],
            total=self.repository.count_users(),
            limit=limit,
            offset=offset,
        )

    def get_user(
        self,
        actor_id: UUID,
        user_id: UUID,
    ) -> ManagedUserResponse:
        self._require_admin(actor_id)

        return ManagedUserResponse.model_validate(
            self._get_user(user_id)
        )

    def create_user(
        self,
        actor_id: UUID,
        request: UserCreateRequest,
    ) -> ManagedUserResponse:
        with self._transaction(actor_id):
            if self.repository.get_by_username(
                request.username
            ) is not None:
                raise UserConflictError(
                    "Username already exists"
                )

            if self.repository.get_by_email(
                request.email
            ) is not None:
                raise UserConflictError(
                    "Email already exists"
                )

            user = self.repository.create(
                username=request.username,
                email=request.email,
                password_hash=hash_password(
                    request.password.get_secret_value()
                ),
                role=request.role.value,
            )

            self.session.refresh(user)
            response = ManagedUserResponse.model_validate(user)

        return response

    def update_role(
        self,
        actor_id: UUID,
        user_id: UUID,
        role: Role,
    ) -> ManagedUserResponse:
        with self._transaction(actor_id):
            user = self._get_user(user_id)

            if user.role != role.value:
                if role != Role.ADMIN:
                    self._protect_last_admin(user)

                if actor_id == user_id:
                    raise UserConflictError(
                        "Administrators cannot change their own role"
                    )

                self.repository.set_role(user, role.value)

            self.session.refresh(user)
            response = ManagedUserResponse.model_validate(user)

        return response

    def update_status(
        self,
        actor_id: UUID,
        user_id: UUID,
        is_active: bool,
    ) -> ManagedUserResponse:
        with self._transaction(actor_id):
            user = self._get_user(user_id)

            if not is_active:
                self._protect_last_admin(user)

                if actor_id == user_id:
                    raise UserConflictError(
                        "Administrators cannot deactivate themselves"
                    )

            self.repository.set_active(user, is_active)

            self.session.refresh(user)
            response = ManagedUserResponse.model_validate(user)

        return response
