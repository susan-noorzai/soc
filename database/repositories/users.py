"""Database operations for SentinelSOC user identities."""

from datetime import UTC, datetime
from uuid import UUID

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from database.user_models import UserRecord


class UserRepository:
    """Manage persistent user identities."""

    def __init__(self, session: Session):
        self.session = session

    def get_by_id(self, user_id: UUID) -> UserRecord | None:
        return self.session.get(UserRecord, user_id)

    def get_by_username(self, username: str) -> UserRecord | None:
        statement = select(UserRecord).where(
            UserRecord.username == username.strip().lower()
        )
        return self.session.scalar(statement)

    def get_by_email(self, email: str) -> UserRecord | None:
        statement = select(UserRecord).where(UserRecord.email == email.strip().lower())
        return self.session.scalar(statement)

    def create(
        self,
        *,
        username: str,
        email: str,
        password_hash: str,
        role: str = "viewer",
    ) -> UserRecord:
        user = UserRecord(
            username=username.strip().lower(),
            email=email.strip().lower(),
            password_hash=password_hash,
            role=role,
            is_active=True,
        )

        self.session.add(user)
        self.session.flush()

        return user

    def set_active(
        self,
        user: UserRecord,
        active: bool,
    ) -> UserRecord:
        if user.is_active != active:
            user.auth_version += 1

        user.is_active = active
        self.session.flush()
        return user

    def record_login(self, user: UserRecord) -> None:
        user.last_login_at = datetime.now(UTC)
        self.session.flush()

    def list_users(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
    ) -> list[UserRecord]:
        """Return a deterministic, paginated list of users."""

        if not 1 <= limit <= 100:
            raise ValueError("Invalid pagination limit")

        if offset < 0:
            raise ValueError("Invalid pagination offset")

        statement = (
            select(UserRecord)
            .order_by(
                UserRecord.created_at,
                UserRecord.user_id,
            )
            .limit(limit)
            .offset(offset)
        )

        return list(self.session.scalars(statement).all())

    def count_users(self) -> int:
        """Count all persistent user identities."""

        statement = select(func.count()).select_from(
            UserRecord
        )

        return int(self.session.scalar(statement) or 0)

    def count_active_admins(self) -> int:
        """Count active administrator accounts."""

        statement = (
            select(func.count())
            .select_from(UserRecord)
            .where(
                UserRecord.role == "admin",
                UserRecord.is_active.is_(True),
            )
        )

        return int(self.session.scalar(statement) or 0)

    def lock_user_management(self) -> None:
        """Serialize sensitive user management transactions."""

        self.session.execute(
            text(
                "SELECT pg_advisory_xact_lock(:lock_key)"
            ),
            {"lock_key": 734190213},
        )

    def set_role(
        self,
        user: UserRecord,
        role: str,
    ) -> UserRecord:
        """Update a persistent user's role."""

        if role not in {"admin", "analyst", "viewer"}:
            raise ValueError("Invalid user role")

        user.role = role
        self.session.flush()

        return user

    def set_password_hash(
        self,
        user: UserRecord,
        password_hash: str,
    ) -> UserRecord:
        """Replace a user's stored password hash."""

        if (
            not password_hash.startswith("$argon2id$")
            or len(password_hash) > 512
        ):
            raise ValueError("Invalid password hash")

        user.password_hash = password_hash
        user.auth_version += 1
        self.session.flush()

        return user

