"""Local collector credential management integration tests."""

from uuid import uuid4

import pytest
from sqlalchemy import delete

from backend.core.collector_security import CollectorCredentialError
from backend.services.collector_credentials import (
    CollectorCredentialService,
)
from collectors import credential_files
from database.collector_models import CollectorCredentialRecord
from database.connection import SessionLocal
from scripts.manage_collectors import main


def test_collector_cli_lifecycle(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(
        credential_files,
        "KEY_ROOT",
        tmp_path / "secrets",
    )

    name = f"cli-test-{uuid4().hex}"

    try:
        assert (
            main(
                [
                    "issue-ssh",
                    "--name",
                    name,
                    "--hostname",
                    name,
                    "--key-file",
                    "first.key",
                ]
            )
            == 0
        )

        first = credential_files.read_key("first.key")

        assert first not in capsys.readouterr().out

        with SessionLocal() as session:
            record = CollectorCredentialService(session).authenticate(first)
            identifier = str(record.collector_id)

        assert (
            main(
                [
                    "rotate",
                    identifier,
                    "--key-file",
                    "second.key",
                ]
            )
            == 0
        )

        second = credential_files.read_key("second.key")

        assert first != second
        assert second not in capsys.readouterr().out

        with SessionLocal() as session:
            service = CollectorCredentialService(session)

            with pytest.raises(CollectorCredentialError):
                service.authenticate(first)

            assert service.authenticate(second) is not None

        assert main(["revoke", identifier]) == 0

        with SessionLocal() as session:
            with pytest.raises(CollectorCredentialError):
                CollectorCredentialService(session).authenticate(second)

    finally:
        with SessionLocal() as session:
            session.execute(
                delete(CollectorCredentialRecord).where(
                    CollectorCredentialRecord.name == name
                )
            )
            session.commit()
