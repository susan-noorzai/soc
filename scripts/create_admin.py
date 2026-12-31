"""Secure local administrator provisioning for SentinelSOC."""

import re
import sys
from getpass import getpass

from sqlalchemy.exc import IntegrityError, SQLAlchemyError

from backend.core.permissions import Role
from backend.core.security import hash_password
from database.connection import SessionLocal
from database.repositories.users import UserRepository


def validate_username(username: str) -> str:
    username = username.strip().lower()

    if not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{2,99}", username):
        raise ValueError(
            "Username must contain 3 to 100 valid characters."
        )

    return username


def validate_email(email: str) -> str:
    email = email.strip().lower()

    if len(email) > 255 or not re.fullmatch(
        r"[^@\s]+@[^@\s]+\.[^@\s]+", email
    ):
        raise ValueError("Invalid email address.")

    return email


def provision_admin(
    username: str,
    email: str,
    password: str,
):
    """Create a persistent administrator without exposing credentials."""

    username = validate_username(username)
    email = validate_email(email)
    if not 15 <= len(password) <= 128:
        raise ValueError(
            "Administrator password must contain "
            "15 to 128 characters."
        )

    password_hash = hash_password(password)

    with SessionLocal() as session:
        repository = UserRepository(session)

        try:
            if repository.get_by_username(username) is not None:
                raise ValueError("Username already exists.")

            if repository.get_by_email(email) is not None:
                raise ValueError("Email already exists.")

            user = repository.create(
                username=username,
                email=email,
                password_hash=password_hash,
                role=Role.ADMIN.value,
            )

            user_id = user.user_id

            session.commit()

            return user_id

        except IntegrityError:
            session.rollback()
            raise ValueError(
                "Account conflicts with an existing database record."
            ) from None

        except Exception:
            session.rollback()
            raise


def main() -> int:
    print("SentinelSOC Administrator Provisioning")
    print("--------------------------------------")

    if not sys.stdin.isatty() or not sys.stderr.isatty():
        print("Error: An interactive terminal is required.")
        return 1

    try:
        username = validate_username(input("Username: "))
        email = validate_email(input("Email: "))

        password = getpass("Password: ")
        confirmation = getpass("Confirm password: ")

        if password != confirmation:
            raise ValueError("Passwords do not match.")

        if not 15 <= len(password) <= 128:
            raise ValueError(
                "Administrator password must contain "
                "15 to 128 characters."
            )

        user_id = provision_admin(
            username=username,
            email=email,
            password=password,
        )

        print("Administrator created successfully.")
        print(f"User ID: {user_id}")
        print(f"Username: {username}")
        print("Role: admin")

        return 0

    except ValueError as error:
        print(f"Error: {error}")
        return 1

    except SQLAlchemyError:
        print("Error: Database operation failed.")
        return 1

    except (KeyboardInterrupt, EOFError):
        print("Provisioning cancelled.")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
