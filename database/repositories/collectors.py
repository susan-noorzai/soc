"""Persistent collector credential repository."""

from uuid import UUID

from sqlalchemy import select
from sqlalchemy.orm import Session

from database.collector_models import CollectorCredentialRecord


class CollectorRepository:
    def __init__(self, session: Session):
        self.session = session

    def get_by_name(self, name: str):
        statement = select(CollectorCredentialRecord).where(
            CollectorCredentialRecord.name == name
        )

        return self.session.scalar(statement)

    def get_for_authentication(self, collector_id: UUID):
        return self.session.get(
            CollectorCredentialRecord,
            collector_id,
            populate_existing=True,
            with_for_update={"read": True},
        )

    def get_for_update(self, collector_id: UUID):
        return self.session.get(
            CollectorCredentialRecord,
            collector_id,
            populate_existing=True,
            with_for_update=True,
        )

    def create(self, **values):
        record = CollectorCredentialRecord(**values)

        self.session.add(record)
        self.session.flush()

        return record
