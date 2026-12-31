"""Wazuh collector credential security tests."""

from uuid import uuid4

import pytest
from sqlalchemy import delete

from backend.services.collector_credentials import (
    CollectorCredentialService,
)
from database.collector_models import CollectorCredentialRecord
from database.connection import SessionLocal


@pytest.fixture
def wazuh_credential():
    hostname = f"wazuh-test-{uuid4().hex}"

    with SessionLocal() as session:
        material = CollectorCredentialService(session).issue_wazuh(
            name=hostname,
            hostname=hostname,
        )
        session.commit()

    try:
        yield material, hostname
    finally:
        with SessionLocal() as session:
            session.execute(
                delete(CollectorCredentialRecord).where(
                    CollectorCredentialRecord.collector_id
                    == material.collector_id
                )
            )
            session.commit()


def test_wazuh_credential_scope(wazuh_credential):
    material, hostname = wazuh_credential

    with SessionLocal() as session:
        record = CollectorCredentialService(session).authenticate(
            material.key
        )

        assert record.collector_id == material.collector_id
        assert record.collector_type == "wazuh"
        assert record.source == "wazuh"
        assert record.hostname == hostname


def test_wazuh_key_stored_as_digest(wazuh_credential):
    material, _ = wazuh_credential

    with SessionLocal() as session:
        record = session.get(
            CollectorCredentialRecord,
            material.collector_id,
        )

        assert record.key_digest == material.digest
        assert record.key_digest != material.key


def test_invalid_wazuh_credential_lifetime():
    with SessionLocal() as session:
        with pytest.raises(ValueError):
            CollectorCredentialService(session).issue_wazuh(
                name="wazuh-test",
                hostname="ubuntu-lab",
                valid_days=0,
            )
