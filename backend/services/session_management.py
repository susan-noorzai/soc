"""Persistent session revocation and password security."""

from contextlib import contextmanager
from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import delete
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from backend.core.permissions import Role
from backend.core.security import hash_password, verify_password
from database.repositories.users import UserRepository
from database.user_models import RevokedAccessToken, UserRecord


class SessionInvalidError(Exception):
    pass


class PasswordRejectedError(Exception):
    pass


class PasswordConflictError(Exception):
    pass


class AccountMissingError(Exception):
    pass


class SessionManagementService:
    def __init__(self, session: Session):
        self.session = session
        self.repository = UserRepository(session)

    @contextmanager
    def transaction(self, claims):
        """Revalidate identity inside a serialized transaction."""

        try:
            self.repository.lock_user_management()

            user = self.session.get(
                UserRecord,
                UUID(claims["sub"]),
                populate_existing=True,
            )

            revoked = self.session.get(
                RevokedAccessToken,
                UUID(claims["jti"]),
            )

            if (
                user is None
                or not user.is_active
                or user.auth_version != claims["auth_version"]
                or revoked is not None
                or claims["exp"] <= datetime.now(UTC).timestamp()
            ):
                raise SessionInvalidError()

            yield user

            self.session.commit()

        except Exception:
            self.session.rollback()
            raise

    def logout(self, claims):
        """Revoke the current token until its expiration."""

        with self.transaction(claims) as user:
            self.session.execute(
                delete(RevokedAccessToken).where(
                    RevokedAccessToken.expires_at
                    <= datetime.now(UTC)
                )
            )

            statement = insert(RevokedAccessToken).values(
                token_id=UUID(claims["jti"]),
                user_id=user.user_id,
                expires_at=datetime.fromtimestamp(
                    claims["exp"], UTC
                ),
            )

            self.session.execute(
                statement.on_conflict_do_nothing(
                    index_elements=["token_id"]
                )
            )

    def change_password(self, claims, request):
        with self.transaction(claims) as user:
            current = request.current_password.get_secret_value()
            new = request.new_password.get_secret_value()

            if not verify_password(current, user.password_hash):
                raise PasswordRejectedError()

            if current == new:
                raise PasswordConflictError()

            self.repository.set_password_hash(
                user,
                hash_password(new),
            )

    def reset_password(self, claims, user_id, request):
        with self.transaction(claims) as administrator:
            if administrator.role != Role.ADMIN.value:
                raise PasswordRejectedError()

            if administrator.user_id == user_id:
                raise PasswordConflictError()

            if not verify_password(
                request.administrator_password.get_secret_value(),
                administrator.password_hash,
            ):
                raise PasswordRejectedError()

            target = self.session.get(
                UserRecord,
                user_id,
                populate_existing=True,
            )

            if target is None:
                raise AccountMissingError()

            new = request.password.get_secret_value()

            if verify_password(new, target.password_hash):
                raise PasswordConflictError()

            self.repository.set_password_hash(
                target,
                hash_password(new),
            )
