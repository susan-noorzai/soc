"""Authentication service for SentinelSOC."""

from sqlalchemy.orm import Session

from backend.core.security import (
    create_access_token,
    hash_password,
    verify_password,
)
from backend.core.security_config import (
    SecuritySettings,
    get_security_settings,
)
from backend.schemas.auth import LoginRequest, TokenResponse
from database.repositories.users import UserRepository

# Reduce timing differences between known and unknown accounts.
DUMMY_PASSWORD_HASH = hash_password(
    "sentinelsoc-dummy-password-not-a-credential"
)


class AuthenticationError(Exception):
    """Raised when authentication fails."""


class AuthenticationService:
    """Authenticate persistent SentinelSOC users."""

    def __init__(
        self,
        session: Session,
        settings: SecuritySettings | None = None,
    ):
        self.session = session
        self.repository = UserRepository(session)
        self.settings = settings or get_security_settings()
        self.attempted_user_id = None

    def authenticate(self, request: LoginRequest) -> TokenResponse:
        """Validate credentials and issue an access token."""

        username = request.username.strip().lower()
        password = request.password.get_secret_value()

        try:
            user = self.repository.get_by_username(username)

            self.attempted_user_id = (
                user.user_id if user is not None else None
            )

            stored_hash = (
                user.password_hash
                if user is not None
                else DUMMY_PASSWORD_HASH
            )

            password_valid = verify_password(password, stored_hash)

            if (
                user is None
                or not password_valid
                or not user.is_active
            ):
                raise AuthenticationError("Invalid credentials")

            token = create_access_token(
                subject=str(user.user_id),
                settings=self.settings,
                auth_version=user.auth_version,
            )

            response = TokenResponse(
                access_token=token,
                expires_in=self.settings.access_token_minutes * 60,
            )

            self.repository.record_login(user)
            self.session.commit()

            return response

        except Exception:
            self.session.rollback()
            raise
