"""Provision and authenticate scoped machine identities."""

import re
from datetime import UTC, datetime, timedelta
from uuid import UUID

from sqlalchemy.orm import Session

from backend.core.collector_security import (
    CollectorCredentialError,
    generate_collector_key,
    parse_collector_key,
    verify_collector_key,
)
from database.repositories.collectors import CollectorRepository


class CollectorCredentialService:
    def __init__(self, session: Session):
        self.session = session
        self.repository = CollectorRepository(session)

    @staticmethod
    def expiration(valid_days: int):
        if type(valid_days) is not int or not 1 <= valid_days <= 90:
            raise ValueError("Credential lifetime must be 1 to 90 days")

        return datetime.now(UTC) + timedelta(days=valid_days)

    def issue_ssh(
        self,
        name: str,
        hostname: str,
        valid_days: int = 30,
    ):
        return self._issue(
            name,
            hostname,
            valid_days,
            collector_type="ssh",
            source="linux-auth",
        )

    def issue_wazuh(
        self,
        name: str,
        hostname: str,
        valid_days: int = 30,
    ):
        return self._issue(
            name,
            hostname,
            valid_days,
            collector_type="wazuh",
            source="wazuh",
        )

    def issue_suricata(
        self,
        name: str,
        hostname: str,
        valid_days: int = 30,
    ):
        return self._issue(
            name,
            hostname,
            valid_days,
            collector_type="suricata",
            source="suricata",
        )

    def _issue(
        self,
        name: str,
        hostname: str,
        valid_days: int,
        *,
        collector_type: str,
        source: str,
    ):
        name = name.strip().lower()
        hostname = hostname.strip().lower()

        if not re.fullmatch(r"[a-z0-9][a-z0-9_.-]{2,99}", name):
            raise ValueError("Invalid collector name")

        if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{0,254}", hostname):
            raise ValueError("Invalid collector hostname")

        expires_at = self.expiration(valid_days)

        if self.repository.get_by_name(name) is not None:
            raise ValueError("Collector name already exists")

        material = generate_collector_key()

        self.repository.create(
            collector_id=material.collector_id,
            name=name,
            collector_type=collector_type,
            source=source,
            hostname=hostname,
            key_digest=material.digest,
            expires_at=expires_at,
        )

        return material

    def authenticate(self, key: str):
        identifier = parse_collector_key(key)

        record = self.repository.get_for_authentication(
            identifier
        )

        expected = (
            record.key_digest
            if record is not None
            else "0" * 64
        )

        valid = verify_collector_key(key, expected)

        if (
            record is None
            or not valid
            or record.revoked_at is not None
            or record.expires_at <= datetime.now(UTC)
        ):
            raise CollectorCredentialError(
                "Invalid collector credential"
            )

        return record

    def rotate(
        self,
        collector_id: UUID,
        valid_days: int = 30,
    ):
        expires_at = self.expiration(valid_days)

        record = self.repository.get_for_update(collector_id)

        if record is None or record.revoked_at is not None:
            raise CollectorCredentialError(
                "Collector unavailable for rotation"
            )

        material = generate_collector_key(collector_id)

        record.key_digest = material.digest
        record.expires_at = expires_at

        self.session.flush()

        return material

    def revoke(self, collector_id: UUID):
        record = self.repository.get_for_update(collector_id)

        if record is None:
            raise CollectorCredentialError("Collector not found")

        if record.revoked_at is None:
            record.revoked_at = datetime.now(UTC)

        self.session.flush()
