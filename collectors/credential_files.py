"""Private local collector credential storage."""

import os
import re
import stat
from pathlib import Path

KEY_ROOT = Path(__file__).resolve().parents[1] / "secrets"


def credential_path(filename: str, create=False) -> Path:
    if not re.fullmatch(
        r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,99}\.key",
        filename,
    ):
        raise ValueError("Invalid credential filename")

    for directory in (KEY_ROOT, KEY_ROOT / "collectors"):
        if create:
            directory.mkdir(mode=0o700, exist_ok=True)

        info = directory.lstat()

        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_mode & 0o077
        ):
            raise ValueError("Credential directory is not private")

    return KEY_ROOT / "collectors" / filename


def validate_key(key: str) -> str:
    if (
        not key
        or len(key) > 4096
        or not key.isascii()
        or any(character.isspace() for character in key)
    ):
        raise ValueError("Invalid credential material")

    return key


def write_key(filename: str, key: str) -> Path:
    key = validate_key(key)
    path = credential_path(filename, create=True)

    descriptor = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
        0o600,
    )

    try:
        with os.fdopen(descriptor, "w", encoding="ascii") as file:
            os.fchmod(file.fileno(), 0o600)
            file.write(key + "\n")
            file.flush()
            os.fsync(file.fileno())
    except Exception:
        path.unlink(missing_ok=True)
        raise

    return path


def read_key(filename: str) -> str:
    path = credential_path(filename)

    descriptor = os.open(
        path,
        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
    )

    with os.fdopen(descriptor, "r", encoding="ascii") as file:
        info = os.fstat(file.fileno())

        if (
            not stat.S_ISREG(info.st_mode)
            or info.st_uid != os.getuid()
            or info.st_mode & 0o077
        ):
            raise ValueError("Credential file is not private")

        if info.st_size > 4097:
            raise ValueError("Credential file is too large")

        return validate_key(file.read(4097).strip())
