"""Persistent machine credential security tests."""

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest
from sqlalchemy import delete

from backend.core.collector_security import (
    CollectorCredentialError,
    generate_collector_key,
)
from backend.services.collector_credentials import (
    CollectorCredentialService,
)
from database.collector_models import CollectorCredentialRecord
from database.connection import SessionLocal


@pytest.fixture
def credential():
    with SessionLocal() as session:
        material = CollectorCredentialService(session).issue_ssh(
            name=f"collector-test-{uuid4().hex}",
            hostname="ubuntu-lab",
        )
        session.commit()

    yield material

    with SessionLocal() as session:
        session.execute(
            delete(CollectorCredentialRecord).where(
                CollectorCredentialRecord.collector_id
                == material.collector_id
            )
        )
        session.commit()


def test_credential_persistence(credential):
    with SessionLocal() as session:
        record = session.get(
            CollectorCredentialRecord,
            credential.collector_id,
        )

        assert record is not None
        assert record.key_digest == credential.digest
        assert record.key_digest != credential.key
        assert record.collector_type == "ssh"
        assert record.source == "linux-auth"
        assert record.hostname == "ubuntu-lab"


def test_valid_credential(credential):
    with SessionLocal() as session:
        record = CollectorCredentialService(session).authenticate(
            credential.key
        )

        assert record.collector_id == credential.collector_id


def test_wrong_credential_rejected(credential):
    wrong = generate_collector_key(credential.collector_id)

    with SessionLocal() as session:
        with pytest.raises(CollectorCredentialError):
            CollectorCredentialService(session).authenticate(
                wrong.key
            )


def test_unknown_collector_rejected():
    unknown = generate_collector_key()

    with SessionLocal() as session:
        with pytest.raises(CollectorCredentialError):
            CollectorCredentialService(session).authenticate(
                unknown.key
            )


def test_expired_credential_rejected(credential):
    with SessionLocal() as session:
        record = session.get(
            CollectorCredentialRecord,
            credential.collector_id,
        )

        record.expires_at = datetime.now(UTC) - timedelta(days=1)
        session.commit()

    with SessionLocal() as session:
        with pytest.raises(CollectorCredentialError):
            CollectorCredentialService(session).authenticate(
                credential.key
            )


def test_credential_rotation(credential):
    with SessionLocal() as session:
        replacement = CollectorCredentialService(session).rotate(
            credential.collector_id
        )
        session.commit()

    with SessionLocal() as session:
        service = CollectorCredentialService(session)

        with pytest.raises(CollectorCredentialError):
            service.authenticate(credential.key)

        record = service.authenticate(replacement.key)

        assert record.collector_id == credential.collector_id


def test_revoked_credential_rejected(credential):
    with SessionLocal() as session:
        CollectorCredentialService(session).revoke(
            credential.collector_id
        )
        session.commit()

    with SessionLocal() as session:
        service = CollectorCredentialService(session)

        with pytest.raises(CollectorCredentialError):
            service.authenticate(credential.key)

    with SessionLocal() as session:
        with pytest.raises(CollectorCredentialError):
            CollectorCredentialService(session).rotate(
                credential.collector_id
            )


def test_rotation_rollback(credential):
    with SessionLocal() as session:
        replacement = CollectorCredentialService(session).rotate(
            credential.collector_id
        )
        session.rollback()

    with SessionLocal() as session:
        service = CollectorCredentialService(session)

        assert service.authenticate(credential.key) is not None

        with pytest.raises(CollectorCredentialError):
            service.authenticate(replacement.key)


@pytest.mark.parametrize("days", [0, 91, -1])
def test_invalid_credential_lifetime(days):
    with pytest.raises(ValueError):
        CollectorCredentialService.expiration(days)
