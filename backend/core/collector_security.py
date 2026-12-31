"""Cryptographically secure machine credentials."""

import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass, field
from uuid import UUID, uuid4

KEY_PATTERN = re.compile(
    r"ssc1_([0-9a-f]{32})\.([A-Za-z0-9_-]{43})"
)


class CollectorCredentialError(ValueError):
    """Invalid collector credential."""


@dataclass(frozen=True)
class CollectorKeyMaterial:
    collector_id: UUID
    key: str = field(repr=False)
    digest: str = field(repr=False)


def parse_collector_key(key: str) -> UUID:
    """Extract the identity from a correctly formatted key."""

    if not isinstance(key, str) or len(key) != 81:
        raise CollectorCredentialError("Invalid collector credential")

    match = KEY_PATTERN.fullmatch(key)

    if match is None:
        raise CollectorCredentialError("Invalid collector credential")

    return UUID(hex=match.group(1))


def digest_collector_key(key: str) -> str:
    """Derive a persistent digest without storing the plaintext key."""

    parse_collector_key(key)

    return hashlib.sha256(key.encode("ascii")).hexdigest()


def generate_collector_key(
    collector_id: UUID | None = None,
) -> CollectorKeyMaterial:
    """Generate a high-entropy collector credential."""

    identifier = collector_id or uuid4()
    secret = secrets.token_urlsafe(32)

    key = f"ssc1_{identifier.hex}.{secret}"

    return CollectorKeyMaterial(
        collector_id=identifier,
        key=key,
        digest=digest_collector_key(key),
    )


def verify_collector_key(key: str, expected_digest: str) -> bool:
    """Verify a machine credential using constant-time comparison."""

    try:
        calculated = digest_collector_key(key)
    except CollectorCredentialError:
        return False

    if not isinstance(expected_digest, str):
        return False

    if re.fullmatch(r"[0-9a-f]{64}", expected_digest) is None:
        return False

    return hmac.compare_digest(
        calculated,
        expected_digest,
    )
